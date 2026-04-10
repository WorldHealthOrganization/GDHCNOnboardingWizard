import os
import secrets
import base64
import datetime
import json
import sys
import typing as t
from pathlib import Path

from flask import (
    Blueprint,
    request,
    send_file,
    session,
    redirect,
    render_template,
    abort,
    current_app,
    flash,
    url_for,
)
from guardian import mark_flow_step, require_flow_steps
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from flask_wtf.csrf import validate_csrf
from cryptography.x509.oid import NameOID

bp = Blueprint(
    "dsc",
    __name__,
    url_prefix="/dsc",
    template_folder="templates",
    static_folder="static",
)
__all__ = ["bp", "configure_dsc"]


# --- Live logs (shared with main app) -----------------------------------------


def _wizard_data_base() -> Path:
    """Return the shared wizard data directory (same place as command_log.jsonl)."""
    env_data = (os.environ.get("WIZARD_DATA_DIR") or "").strip()
    if env_data:
        base = Path(env_data)
    else:
        base = Path.home() / ".who-wizard-data"
    try:
        base.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(base, 0o700)
        except OSError:
            pass
    except OSError:
        pass
    return base


def _append_command_log(entry: dict) -> None:
    """Append a single JSONL entry to the shared command log."""
    try:
        log_file = _wizard_data_base() / "command_log.jsonl"
        # soft cap ~2MB to avoid unbounded growth
        try:
            if log_file.exists() and log_file.stat().st_size > 2_000_000:
                lines = log_file.read_text(
                    encoding="utf-8", errors="ignore"
                ).splitlines()[-800:]
                log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        except OSError:
            pass
        with log_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _live_log(level: str, message: str, **fields) -> None:
    """Write a structured live log entry (visible in the UI Logs modal)."""
    try:
        entry = {
            "ts": datetime.datetime.now(datetime.timezone.utc)
            .isoformat()
            .replace("+00:00", "Z"),
            "ts_local": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "type": "live",
            "level": (level or "INFO").upper(),
            "message": str(message or ""),
        }
        if fields:
            entry.update(fields)
        _append_command_log(entry)
    except Exception as e:
        sys.stderr.write(f"[views] live_log error: {e}\n")


VAL_DAYS_DSC = int(os.environ.get("VAL_DAYS_DSC", "730"))  # 2 years
ALLOWED_EXTS = {"pem", "key", "der", "b64", "enc"}

# -------------------------------------------------------------------
# Common constants for filenames and templates
# -------------------------------------------------------------------
DSC_DIR_NAME = "DSC"

DSC_PEM_NAME = "DSC.pem"
DSC_DER_NAME = "DSC.der"
DSC_CMS_DER_NAME = "DSC_cms.der"
DSC_CMS_B64_NAME = "DSC_cms.b64"
DSC_KEY_NAME = "DSC.key"
DSC_KEY_ENC_NAME = "DSC.key.enc"
PASS_FILE_NAME = "pass.txt"  # nosec B105

SCA_PEM_NAME = "SCA.pem"
SCA_KEY_NAME = "SCA.key"
UP_PEM_NAME = "UP.pem"
UP_KEY_NAME = "UP.key"
CHAIN_PEM_NAME = "chain.pem"

TEMPLATE_STEP1 = "dsc_step1.html"
TEMPLATE_STEP2_DN = "dsc_step2_dn.html"
TEMPLATE_STEP2_VIEW = "dsc_step2_view.html"
TEMPLATE_STEP2 = "dsc_step2.html"
TEMPLATE_STEP3 = "dsc_step3.html"
TEMPLATE_STEP4 = "dsc_step4.html"
TEMPLATE_STEP5 = "dsc_step5.html"

ENDPOINT_STEP1_GET = "dsc.dsc_step1_get"
ENDPOINT_STEP1 = "dsc.dsc_step1"
ENDPOINT_DN_STEP2 = "dsc.dn_step2"
ENDPOINT_STEP2_VIEW = "dsc.dsc_step2_view"
ENDPOINT_STEP5 = "dsc.dsc_step5"

NOT_FOUND_MSG = "Not found"

# DSC artifact names allowed to be returned via /raw for in-app preview/copy.
RAW_ALLOWED_FILES = {
    DSC_PEM_NAME,
    DSC_DER_NAME,
    "DSC.b64",
    DSC_CMS_DER_NAME,
    DSC_CMS_B64_NAME,
    CHAIN_PEM_NAME,
    SCA_PEM_NAME,
    UP_PEM_NAME,
}

# In-memory DSC secrets (per-session, process memory only)
_DSC_EPHEMERAL: dict[str, dict] = {}



def forget_dsc_ephemeral(sid: str | None = None) -> None:
    """Remove in-memory DSC secrets for one session or all sessions."""
    try:
        if sid:
            _DSC_EPHEMERAL.pop(sid, None)
        else:
            _DSC_EPHEMERAL.clear()
    except Exception as e:
        sys.stderr.write(f"[views] forget_dsc_ephemeral error: {e}\n")


def _require_post_csrf() -> None:
    token = (request.headers.get("X-CSRFToken") or request.form.get("csrf_token") or "").strip()
    try:
        validate_csrf(token)
    except Exception:
        abort(400, "Invalid CSRF token")


def _allowed_secret_download_name(name: str) -> str:
    safe_name = os.path.basename(name)
    if safe_name != name or "/" in safe_name or "\\" in safe_name:
        abort(400, "Invalid filename")
    if safe_name not in {DSC_KEY_NAME, DSC_KEY_ENC_NAME}:
        abort(404, NOT_FOUND_MSG)
    return safe_name


class _SCABaseError(Exception):
    """Base error for SCA loading in DN step."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class _SCAMissingError(_SCABaseError):
    """SCA pem/key missing in session."""


class _SCACertReadError(_SCABaseError):
    """Failed to read SCA.pem."""


class _SCAKeyEncryptedError(_SCABaseError):
    """SCA.key is encrypted but no password available."""


class _SCAKeyReadError(_SCABaseError):
    """Failed to read SCA.key for other reasons."""


def _utcnow() -> datetime.datetime:
    """Return the current UTC time with timezone information."""
    return datetime.datetime.now(datetime.timezone.utc)


def _get_dsc_ctx(create: bool = False) -> dict | None:
    """Return ephemeral DSC context for the current session."""
    sid = session.get("sid")
    if not sid:
        if not create:
            return None
        sid = secrets.token_hex(16)
        session["sid"] = sid
    if create:
        return _DSC_EPHEMERAL.setdefault(sid, {})
    return _DSC_EPHEMERAL.get(sid)


def _set_sca_password(pw: str | None) -> None:
    ctx = _get_dsc_ctx(True)
    if ctx is not None:
        if pw is None:
            ctx["sca_password"] = None
        else:
            ctx["sca_password"] = pw.strip() or None


def _get_sca_password() -> str | None:
    ctx = _get_dsc_ctx(False)
    if not ctx:
        return None
    pw = ctx.get("sca_password")
    if isinstance(pw, str):
        pw = pw.strip()
    return pw or None


def _set_up_password(pw: str | None) -> None:
    ctx = _get_dsc_ctx(True)
    if ctx is not None:
        if pw is None:
            ctx["up_password"] = None
        else:
            ctx["up_password"] = pw.strip() or None


def _get_up_password() -> str | None:
    ctx = _get_dsc_ctx(False)
    if not ctx:
        return None
    pw = ctx.get("up_password")
    if isinstance(pw, str):
        pw = pw.strip()
    return pw or None


def _decode_secret_header(header_name: str) -> str | None:
    raw = (request.headers.get(header_name) or "").strip()
    if not raw:
        return None
    try:
        decoded = base64.b64decode(raw.encode("ascii"), validate=True)
        return decoded.decode("utf-8").strip() or None
    except Exception:
        return None


def _request_password(form_key: str, header_name: str) -> str:
    form_value = (request.form.get(form_key) or "").strip()
    if form_value:
        return form_value
    return _decode_secret_header(header_name) or ""


def _keys_match(cert: x509.Certificate, pkey) -> bool:
    try:
        cert_pub = cert.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        key_pub = pkey.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return cert_pub == key_pub
    except Exception:
        return False


def _subject_from_form(sca_cert: x509.Certificate | None) -> x509.Name:
    form = request.form

    def get(field_name: str) -> str | None:
        v = (form.get(field_name) or "").strip()
        return v if v else None

    c = get("dn_c")
    st = get("dn_st")
    l_ = get("dn_l")
    o = get("dn_o")
    ou = get("dn_ou")
    cn = get("dn_cn")

    attrs: list[x509.NameAttribute] = []

    def add(oid, val):
        if val:
            attrs.append(x509.NameAttribute(oid, val))

    add(NameOID.COUNTRY_NAME, c)
    add(NameOID.STATE_OR_PROVINCE_NAME, st)
    add(NameOID.LOCALITY_NAME, l_)
    add(NameOID.ORGANIZATION_NAME, o)
    add(NameOID.ORGANIZATIONAL_UNIT_NAME, ou)
    add(NameOID.COMMON_NAME, cn)

    if not attrs and sca_cert is not None:
        return sca_cert.subject

    if not any(a.oid == NameOID.COMMON_NAME for a in attrs):
        attrs.append(
            x509.NameAttribute(NameOID.COMMON_NAME, "Document Signer Certificate")
        )
    return x509.Name(attrs)


def configure_dsc(app=None) -> None:
    app = app or current_app

    @app.route("/dsc-health")
    def dsc_health() -> t.Any:
        return {"status": "ok", "module": "dsc", "valid_days": VAL_DAYS_DSC}


def _is_writable_dir(p: Path) -> bool:
    try:
        p.mkdir(parents=True, exist_ok=True)
        test = p / ".write_test"
        test.write_bytes(b"1")
        try:
            test.unlink()
        except FileNotFoundError:
            pass
        return True
    except OSError:
        return False


def _find_writable_dsc_dir() -> Path:
    candidates: list[Path] = []

    env_dsc = (os.environ.get("WIZARD_DSC_DIR") or "").strip()
    if env_dsc:
        candidates.append(Path(env_dsc))

    env_data = (os.environ.get("WIZARD_DATA_DIR") or "").strip()
    if env_data:
        candidates.append(Path(env_data) / "dsc")

    candidates.append(Path.home() / ".who-wizard-data" / "dsc")
    candidates.append(Path.home() / ".who-wizard-dsc")

    inst = getattr(current_app, "instance_path", None)
    if inst:
        candidates.append(Path(inst) / "dsc")

    for c in candidates:
        if _is_writable_dir(c):
            return c

    # Fallback
    fallback = Path.cwd() / ".who-wizard-dsc"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def sess_dir() -> str:
    base_path = _find_writable_dsc_dir()

    try:
        os.chmod(base_path, 0o700)
    except OSError:
        pass

    session.permanent = True
    sid = session.get("sid")
    if not sid:
        sid = secrets.token_hex(16)
        session["sid"] = sid

    root = base_path / sid
    root.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass

    return str(root)


def _save_upload(file, path: str) -> None:
    file.save(path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _mask_pem_edges(text: str, n: int = 2) -> str:
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) <= n * 2:
        return text
    head = "\n".join(lines[:n])
    tail = "\n".join(lines[-n:])
    return head + "\n... *** MASKED *** ...\n" + tail


def _load_pem_cert(path: str) -> x509.Certificate:
    with open(path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read())


def _load_pem_key(path: str, password: bytes | None = None):
    with open(path, "rb") as f:
        data = f.read()
    return serialization.load_pem_private_key(data, password=password)


def _step1_uploaded_files() -> dict:
    subdir = sess_dir()
    sca_pem = os.path.join(subdir, SCA_PEM_NAME)
    sca_key = os.path.join(subdir, SCA_KEY_NAME)
    sca_pem_uploaded = os.path.exists(sca_pem)
    sca_key_uploaded = os.path.exists(sca_key)
    return {
        "sca_pem_uploaded": sca_pem_uploaded,
        "sca_key_uploaded": sca_key_uploaded,
        "sca_pem_display_name": SCA_PEM_NAME if sca_pem_uploaded else "",
        "sca_key_display_name": SCA_KEY_NAME if sca_key_uploaded else "",
    }


def _step4_uploaded_files() -> dict:
    subdir = sess_dir()
    up_pem = os.path.join(subdir, UP_PEM_NAME)
    up_key = os.path.join(subdir, UP_KEY_NAME)
    up_pem_uploaded = os.path.exists(up_pem)
    up_key_uploaded = os.path.exists(up_key)
    return {
        "up_pem_uploaded": up_pem_uploaded,
        "up_key_uploaded": up_key_uploaded,
        "up_pem_display_name": UP_PEM_NAME if up_pem_uploaded else "",
        "up_key_display_name": UP_KEY_NAME if up_key_uploaded else "",
    }


def _render_step1(**context):
    ctx = _step1_uploaded_files()
    ctx.update(context)
    return render_template(TEMPLATE_STEP1, **ctx)


def _render_step4(**context):
    ctx = _step4_uploaded_files()
    ctx.update(context)
    return render_template(TEMPLATE_STEP2, **ctx)


def _render_step1_error(message: str, status: int = 400):
    return _render_step1(error=message), status


def _render_step4_error(message: str, status: int = 400):
    return _render_step4(error=message), status


def _ensure_sca_present(subdir: str, sca_source: str):
    sca_pem = os.path.join(subdir, SCA_PEM_NAME)
    sca_key = os.path.join(subdir, SCA_KEY_NAME)

    if sca_source == "upload":
        up_pem = request.files.get("SCA_pem")
        up_key = request.files.get("SCA_key")
        if up_pem and up_pem.filename:
            _save_upload(up_pem, sca_pem)
        if up_key and up_key.filename:
            _save_upload(up_key, sca_key)
        if not (os.path.exists(sca_pem) and os.path.exists(sca_key)):
            msg = f"Please upload both {SCA_PEM_NAME} and {SCA_KEY_NAME}"
            return None, None, _render_step1_error(msg)
    else:
        if not (os.path.exists(sca_pem) and os.path.exists(sca_key)):
            msg = (
                f"No existing SCA found in session. Upload "
                f"{SCA_PEM_NAME} and {SCA_KEY_NAME}."
            )
            return None, None, _render_step1_error(msg)

    return sca_pem, sca_key, None


def _effective_sca_password(form_pw: str) -> str:
    pw = (form_pw or "").strip()
    if pw:
        return pw
    stored = _get_sca_password() or ""
    return stored.strip()


def _load_sca_objects(sca_pem: str, sca_key: str, sca_pw: str):
    try:
        sca_cert = _load_pem_cert(sca_pem)
    except Exception as e:
        return None, None, _render_step1_error(f"Failed to read {SCA_PEM_NAME}: {e}")

    try:
        sca_key_obj = _load_pem_key(
            sca_key, password=(sca_pw.encode() if sca_pw else None)
        )
    except TypeError:
        msg = (
            f"{SCA_KEY_NAME} is encrypted — please enter the "
            "password and click Validate again"
        )
        return None, None, _render_step1_error(msg)
    except Exception as e:
        return None, None, _render_step1_error(f"Failed to read {SCA_KEY_NAME}: {e}")

    _set_sca_password(sca_pw)
    return sca_cert, sca_key_obj, None


def _ensure_ca_certificate(sca_cert: x509.Certificate):
    try:
        bc = sca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        if not bc.ca:
            msg = (
                f"{SCA_PEM_NAME} is not a CA certificate "
                "(basicConstraints CA:TRUE missing)"
            )
            return _render_step1_error(msg)
    except x509.ExtensionNotFound:
        msg = f"{SCA_PEM_NAME} missing basicConstraints"
        return _render_step1_error(msg)
    return None


def _handle_step1_validate(sca_cert: x509.Certificate):
    if hasattr(sca_cert, "not_valid_before_utc"):
        not_before = sca_cert.not_valid_before_utc
    else:
        not_before = getattr(sca_cert, "not_valid_before", None)

    if hasattr(sca_cert, "not_valid_after_utc"):
        not_after = sca_cert.not_valid_after_utc
    else:
        not_after = getattr(sca_cert, "not_valid_after", None)

    v = {
        "subject": sca_cert.subject.rfc4514_string(),
        "issuer": sca_cert.issuer.rfc4514_string(),
        "not_before": not_before,
        "not_after": not_after,
    }
    return _render_step1(validated=True, validation=v, error=None)


def _generate_dsc_certificate(sca_cert: x509.Certificate, sca_key_obj, dsc_dir: str):
    dsc_key = ec.generate_private_key(ec.SECP256R1())
    subject = _subject_from_form(sca_cert)

    not_before = _utcnow() - datetime.timedelta(minutes=1)
    not_after = _utcnow() + datetime.timedelta(days=VAL_DAYS_DSC)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(sca_cert.subject)
        .public_key(dsc_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(dsc_key.public_key()),
            False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                sca_key_obj.public_key()
            ),
            False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [
                    x509.ObjectIdentifier("1.3.6.1.4.1.1847.2021.1.1"),
                    x509.ObjectIdentifier("1.3.6.1.4.1.1847.2021.1.2"),
                    x509.ObjectIdentifier("1.3.6.1.4.1.1847.2021.1.3"),
                ]
            ),
            False,
        )
        .add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        full_name=[
                            x509.UniformResourceIdentifier(
                                "http://crl.exampledomain.example/CRL/SCA.crl"
                            )
                        ],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]
            ),
            False,
        )
    )

    dsc_cert = builder.sign(private_key=sca_key_obj, algorithm=hashes.SHA256())

    key_plain = os.path.join(dsc_dir, DSC_KEY_NAME)
    with open(key_plain, "wb") as f:
        f.write(
            dsc_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    pem_path = os.path.join(dsc_dir, DSC_PEM_NAME)
    with open(pem_path, "wb") as f:
        f.write(dsc_cert.public_bytes(serialization.Encoding.PEM))

    return dsc_key, dsc_cert, key_plain


def _maybe_encrypt_dsc_key(dsc_key, dsc_dir: str, key_plain: str) -> None:
    try:
        for legacy in (DSC_KEY_ENC_NAME, PASS_FILE_NAME):
            lp = os.path.join(dsc_dir, legacy)
            try:
                if os.path.exists(lp):
                    os.remove(lp)
            except OSError:
                pass

        v = (request.form.get("encrypt_key") or "").strip().lower()
        encrypt = v in {"1", "true", "yes", "on"}
        if not encrypt:
            return

        pw = (request.form.get("dsc_key_passphrase") or "").strip()
        if not pw:
            return

        enc = dsc_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(pw.encode()),
        )
        with open(key_plain, "wb") as f:
            f.write(enc)
    except Exception:
        return


@bp.get("/")
def dsc_home() -> t.Any:
    return _render_step1()


@bp.get("/step1")
def dsc_step1_get() -> t.Any:
    return _render_step1()


@bp.post("/step1")
def dsc_step1() -> t.Any:
    try:
        action = request.form.get("action", "generate")
        subdir = sess_dir()
        dsc_dir = os.path.join(subdir, DSC_DIR_NAME)
        os.makedirs(dsc_dir, exist_ok=True)

        sca_source = request.form.get("sca_source", "upload")
        sca_pem, sca_key, error = _ensure_sca_present(subdir, sca_source)

        if error or not sca_pem or not sca_key:
            return error or _render_step1_error("Missing SCA paths")

        sca_pw_form = _request_password("sca_password", "X-SCA-Password")
        sca_pw = _effective_sca_password(sca_pw_form)
        sca_cert, sca_key_obj, error = _load_sca_objects(sca_pem, sca_key, sca_pw)

        if error or sca_cert is None or sca_key_obj is None:
            return error or _render_step1_error("Invalid SCA material")

        error = _ensure_ca_certificate(sca_cert)
        if error:
            return error

        if action == "next":
            mark_flow_step("dsc", "step1_ready")
            return redirect(url_for(ENDPOINT_DN_STEP2))

        if action == "validate":
            return _handle_step1_validate(sca_cert)

        _live_log(
            "INFO",
            "Generating DSC certificate",
            purpose="dsc_generate",
            status="RUNNING",
        )

        dsc_key, _dsc_cert, key_plain = _generate_dsc_certificate(
            sca_cert, sca_key_obj, dsc_dir
        )
        _maybe_encrypt_dsc_key(dsc_key, dsc_dir, key_plain)
        _live_log(
            "INFO",
            "DSC certificate generated",
            purpose="dsc_generate",
            status="SUCCESS",
            output="Created DSC.pem and DSC.key",
        )

        mark_flow_step("dsc", "step1_ready")
        return redirect(url_for(ENDPOINT_STEP2_VIEW))
    except Exception as e:
        return _render_step1(error=str(e)), 400


@bp.get("/step3")
def dsc_step2_view() -> t.Any:
    subdir = sess_dir()
    dsc_dir = os.path.join(subdir, DSC_DIR_NAME)
    gate = require_flow_steps(
        "dsc", "step1_ready", redirect_endpoint=ENDPOINT_STEP1_GET
    )
    if gate:
        return gate
    pem_path = os.path.join(dsc_dir, DSC_PEM_NAME)
    key_enc_path = os.path.join(dsc_dir, DSC_KEY_ENC_NAME)
    key_plain_path = os.path.join(dsc_dir, DSC_KEY_NAME)

    has_dsc = os.path.exists(pem_path)
    has_enc = os.path.exists(key_enc_path)
    has_plain = os.path.exists(key_plain_path)

    dsc_pem = ""
    if has_dsc:
        with open(pem_path, "r", encoding="utf-8", errors="ignore") as f:
            dsc_pem = f.read()

    return render_template(
        TEMPLATE_STEP2_VIEW,
        has_dsc=has_dsc,
        has_enc=has_enc,
        has_plain=has_plain,
        dsc_pem=_mask_pem_edges(dsc_pem, 2),
    )


def _ensure_dsc_exists(dsc_dir: str) -> str:
    pem_path = os.path.join(dsc_dir, DSC_PEM_NAME)
    if not os.path.exists(pem_path):
        abort(400, "DSC not generated yet. Complete Step 1 first.")
    return pem_path


def _ensure_sca_files(subdir: str):
    sca_pem = os.path.join(subdir, SCA_PEM_NAME)
    sca_key = os.path.join(subdir, SCA_KEY_NAME)
    if not (os.path.exists(sca_pem) and os.path.exists(sca_key)):
        abort(
            400,
            f"SCA is required. Validate/upload {SCA_PEM_NAME} and {SCA_KEY_NAME} in Step 1 first.",
        )
    return sca_pem, sca_key


def _ensure_up_paths(subdir: str) -> tuple[str, str]:
    up_pem = os.path.join(subdir, UP_PEM_NAME)
    up_key = os.path.join(subdir, UP_KEY_NAME)
    return up_pem, up_key


def _ensure_uploaded_up_material(up_pem: str, up_key: str) -> None:
    upp = request.files.get("UP_pem")
    upk = request.files.get("UP_key")

    if upp and upp.filename:
        _save_upload(upp, up_pem)
    if upk and upk.filename:
        _save_upload(upk, up_key)

    if not (os.path.exists(up_pem) and os.path.exists(up_key)):
        abort(
            400,
            f"Please upload both {UP_PEM_NAME} and {UP_KEY_NAME}",
        )


def _ensure_existing_up_material(up_pem: str, up_key: str) -> None:
    if not (os.path.exists(up_pem) and os.path.exists(up_key)):
        abort(
            400,
            f"No existing UP found in session. Upload {UP_PEM_NAME} and {UP_KEY_NAME}.",
        )


def _effective_up_password(form_pw: str) -> str:
    pw = (form_pw or "").strip()
    if pw:
        return pw
    stored = _get_up_password() or ""
    return stored.strip()


def _load_up_keys(up_pem: str, up_key: str):
    up_pw = _effective_up_password(_request_password("up_password", "X-UP-Password"))

    try:
        up_cert = _load_pem_cert(up_pem)
    except Exception as e:
        return None, None, _render_step4_error(f"Failed to read {UP_PEM_NAME}: {e}")

    try:
        up_key_obj = _load_pem_key(
            up_key,
            password=(up_pw.encode() if up_pw else None),
        )
    except TypeError:
        msg = (
            f"{UP_KEY_NAME} is encrypted — please enter the "
            "password and click Validate again"
        )
        return None, None, _render_step4_error(msg)
    except Exception as e:
        return None, None, _render_step4_error(f"Failed to read {UP_KEY_NAME}: {e}")

    if not _keys_match(up_cert, up_key_obj):
        return None, None, _render_step4_error("UP key does not match UP certificate.")

    _set_up_password(up_pw)
    return up_cert, up_key_obj, None


def _prepare_up_material(subdir: str):
    up_source = request.form.get("up_source", "upload")
    up_pem, up_key = _ensure_up_paths(subdir)

    if up_source == "upload":
        _ensure_uploaded_up_material(up_pem, up_key)
    else:
        _ensure_existing_up_material(up_pem, up_key)

    return _load_up_keys(up_pem, up_key)


def _handle_step4_generate(
    dsc_dir: str, dsc_pem_path: str, up_cert, up_key_obj
) -> None:
    _live_log(
        "INFO", "Generating DSC CMS (base64)", purpose="dsc_cms", status="RUNNING"
    )
    with open(dsc_pem_path, "rb") as f:
        dsc_cert = x509.load_pem_x509_certificate(f.read())

    dsc_der_path = os.path.join(dsc_dir, DSC_DER_NAME)
    with open(dsc_der_path, "wb") as f:
        f.write(dsc_cert.public_bytes(serialization.Encoding.DER))

    data = dsc_cert.public_bytes(serialization.Encoding.DER)
    builder = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(data)
        .add_signer(
            up_cert,
            up_key_obj,
            hashes.SHA256(),
        )
    )
    cms_der = builder.sign(
        encoding=serialization.Encoding.DER,
        options=[pkcs7.PKCS7Options.Binary],
    )

    cms_der_path = os.path.join(dsc_dir, DSC_CMS_DER_NAME)
    with open(cms_der_path, "wb") as f:
        f.write(cms_der)

    cms_b64_path = os.path.join(dsc_dir, DSC_CMS_B64_NAME)
    with open(cms_b64_path, "w", encoding="ascii") as f:
        f.write(base64.b64encode(cms_der).decode("ascii"))
    _live_log(
        "INFO",
        "DSC CMS generated",
        purpose="dsc_cms",
        status="SUCCESS",
        output="Created DSC_cms.b64",
    )


@bp.route("/cms", methods=["GET", "POST"])
def dsc_step2() -> t.Any:
    subdir = sess_dir()
    dsc_dir = os.path.join(subdir, DSC_DIR_NAME)
    gate = require_flow_steps("dsc", "step2_done", redirect_endpoint=ENDPOINT_DN_STEP2)
    if gate:
        return gate

    if request.method == "GET":
        return _render_step4()

    try:
        dsc_pem_path = _ensure_dsc_exists(dsc_dir)
        _ensure_sca_files(subdir)

        action = request.form.get("action", "generate")
        up_cert, up_key_obj, error = _prepare_up_material(subdir)
        if error or up_cert is None or up_key_obj is None:
            return error or _render_step4_error("Invalid UP material")

        if action == "validate":
            return _render_step4(validated=True, error=None)

        _handle_step4_generate(dsc_dir, dsc_pem_path, up_cert, up_key_obj)
        return redirect(url_for(ENDPOINT_STEP5))
    except Exception as e:
        return _render_step4(error=str(e)), 400


@bp.get("/step3-summary")
def dsc_step3() -> t.Any:
    subdir = sess_dir()
    dsc_dir = os.path.join(subdir, DSC_DIR_NAME)
    gate = require_flow_steps(
        "dsc", "step1_ready", redirect_endpoint=ENDPOINT_STEP1_GET
    )
    if gate:
        return gate
    return render_template(
        TEMPLATE_STEP3,
        has_dsc=os.path.exists(os.path.join(dsc_dir, DSC_PEM_NAME)),
        has_enc=os.path.exists(os.path.join(dsc_dir, DSC_KEY_ENC_NAME)),
        has_plain=os.path.exists(os.path.join(dsc_dir, DSC_KEY_NAME)),
        has_cms=os.path.exists(os.path.join(dsc_dir, DSC_CMS_B64_NAME)),
    )


@bp.get("/dl/<name>")
def dl(name: str) -> t.Any:
    subdir = sess_dir()
    dsc_dir = os.path.join(subdir, DSC_DIR_NAME)
    gate = require_flow_steps(
        "dsc", "step1_ready", redirect_endpoint=ENDPOINT_STEP1_GET
    )
    if gate:
        return gate

    safe_name = os.path.basename(name)
    if safe_name != name or "/" in safe_name or "\\" in safe_name:
        return ("Invalid filename", 400)

    path = os.path.join(dsc_dir, safe_name)
    ext = safe_name.rsplit(".", 1)[-1].lower() if "." in safe_name else ""
    if ext in ALLOWED_EXTS and os.path.exists(path):
        return send_file(path, as_attachment=True)

    return (NOT_FOUND_MSG, 404)


@bp.post("/secret-download/<name>")
def secret_download(name: str) -> t.Any:
    _require_post_csrf()
    subdir = sess_dir()
    dsc_dir = os.path.join(subdir, DSC_DIR_NAME)
    gate = require_flow_steps(
        "dsc", "step1_ready", redirect_endpoint=ENDPOINT_STEP1_GET
    )
    if gate:
        return gate

    safe_name = _allowed_secret_download_name(name)
    path = os.path.join(dsc_dir, safe_name)
    if not os.path.exists(path):
        return (NOT_FOUND_MSG, 404)
    return send_file(path, as_attachment=True, download_name=safe_name)


@bp.get("/raw/<name>")
def raw(name: str) -> t.Any:
    subdir = sess_dir()
    dsc_dir = os.path.join(subdir, DSC_DIR_NAME)
    gate = require_flow_steps(
        "dsc", "step1_ready", redirect_endpoint=ENDPOINT_STEP1_GET
    )
    if gate:
        return gate

    safe_name = os.path.basename(name)
    if safe_name != name or "/" in safe_name or "\\" in safe_name:
        return ("Invalid filename", 400)
    if safe_name not in RAW_ALLOWED_FILES:
        return (NOT_FOUND_MSG, 404)

    path = os.path.join(dsc_dir, safe_name)
    if not os.path.exists(path):
        return (NOT_FOUND_MSG, 404)

    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            data = f.read()
    except Exception:
        with open(path, "rb") as f:
            data = f.read().decode("latin-1", "ignore")
    return (data, 200, {"Content-Type": "text/plain; charset=utf-8"})


@bp.get("/zipall")
def zip_all() -> t.Any:
    subdir = sess_dir()
    dsc_dir = os.path.join(subdir, DSC_DIR_NAME)
    gate = require_flow_steps(
        "dsc", "step1_ready", redirect_endpoint=ENDPOINT_STEP1_GET
    )
    if gate:
        return gate
    if not os.path.exists(dsc_dir):
        return ("No artifacts", 404)

    names = [DSC_PEM_NAME, DSC_CMS_B64_NAME, DSC_DER_NAME, DSC_CMS_DER_NAME]
    zip_path = os.path.join(dsc_dir, "DSC_public_bundle.zip")
    import zipfile

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for n in names:
            p = os.path.join(dsc_dir, n)
            if os.path.exists(p):
                z.write(p, n)
    return send_file(zip_path, as_attachment=True, download_name="DSC_public_bundle.zip")


def _load_sca_for_dn_impl(subdir: str):
    sca_pem = os.path.join(subdir, SCA_PEM_NAME)
    sca_key = os.path.join(subdir, SCA_KEY_NAME)

    if not (os.path.exists(sca_pem) and os.path.exists(sca_key)):
        raise _SCAMissingError(
            f"Please validate/upload {SCA_PEM_NAME} and {SCA_KEY_NAME} first (Step 1)."
        )

    sca_pw = _get_sca_password() or ""

    try:
        sca_cert = _load_pem_cert(sca_pem)
    except Exception as e:
        raise _SCACertReadError(f"Failed to read {SCA_PEM_NAME}: {e}") from e

    try:
        sca_key_obj = _load_pem_key(
            sca_key,
            password=(sca_pw.encode() if sca_pw else None),
        )
    except TypeError as e:
        raise _SCAKeyEncryptedError(
            f"{SCA_KEY_NAME} appears to be encrypted but no password is available. "
            "Please go back to Step 1 and validate SCA again."
        ) from e
    except Exception as e:
        _set_sca_password(sca_pw)
        raise _SCAKeyReadError(f"Failed to read {SCA_KEY_NAME}: {e}") from e

    return sca_cert, sca_key_obj


def _load_sca_for_dn(subdir: str):
    try:
        sca_cert, sca_key_obj = _load_sca_for_dn_impl(subdir)
        return sca_cert, sca_key_obj, None
    except _SCAMissingError as e:
        flash(e.message)
        return None, None, redirect(url_for(ENDPOINT_STEP1_GET))
    except (_SCACertReadError, _SCAKeyEncryptedError, _SCAKeyReadError) as e:
        flash(e.message)
        return None, None, redirect(url_for(ENDPOINT_STEP1_GET))


@bp.route("/dn", methods=["GET", "POST"])
@bp.route("/step2", methods=["GET", "POST"])
def dn_step2() -> t.Any:
    subdir = sess_dir()
    dsc_dir = os.path.join(subdir, DSC_DIR_NAME)
    os.makedirs(dsc_dir, exist_ok=True)
    gate = require_flow_steps(
        "dsc", "step1_ready", redirect_endpoint=ENDPOINT_STEP1_GET
    )
    if gate:
        return gate
    if request.method == "GET":
        return render_template(TEMPLATE_STEP2_DN)

    sca_cert, sca_key_obj, error = _load_sca_for_dn(subdir)
    if error or sca_cert is None or sca_key_obj is None:
        return error or redirect(url_for(ENDPOINT_STEP1_GET))

    _generate_dsc_certificate(sca_cert, sca_key_obj, dsc_dir)
    mark_flow_step("dsc", "step2_done")
    return redirect(url_for(ENDPOINT_STEP2_VIEW))


@bp.route("/step4", methods=["GET", "POST"])
def dsc_step4() -> t.Any:
    return dsc_step2()


@bp.get("/step5")
def dsc_step5() -> t.Any:
    subdir = sess_dir()
    dsc_dir = os.path.join(subdir, DSC_DIR_NAME)
    gate = require_flow_steps(
        "dsc", "step1_ready", redirect_endpoint=ENDPOINT_STEP1_GET
    )
    if gate:
        return gate
    has_enc = os.path.exists(os.path.join(dsc_dir, DSC_KEY_ENC_NAME))
    has_plain = os.path.exists(os.path.join(dsc_dir, DSC_KEY_NAME))
    return render_template(
        TEMPLATE_STEP5, hide_home=True, has_enc=has_enc, has_plain=has_plain
    )
