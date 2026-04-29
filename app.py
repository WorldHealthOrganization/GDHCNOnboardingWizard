import base64
import binascii
import datetime
import hashlib
import io
import json
import logging
import logging.handlers
import os
import re
import secrets
import shutil
import socket
import ssl
import stat
import sys
import tempfile
import time
import uuid
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import OrderedDict
from pathlib import Path
from typing import Any, cast

from guardian import enforce_guardian_attestation, get_shutdown_token

# Device-bound secret storage (DPAPI on Windows when available)
try:
    from device_binding import (
        protect_bytes as _db_protect_bytes,
        unprotect_bytes as _db_unprotect_bytes,
    )
except Exception:
    _db_protect_bytes = None
    _db_unprotect_bytes = None

from wizard_helpers import (
    DEFAULT_ONBOARDING_SUBJECT,
    build_onboarding_subject,
    normalize_environment,
)
from core.constants import (
    ALREADY_REPO_EXISTED_MESSAGE,
    DEFAULT_CREATED_SUCCESS_MESSAGE,
    GITHUB_ACCEPT,
    GITHUB_ACCESS_REQUIRED_ERROR,
    GITHUB_HOST,
    GITHUB_USER_API_URL,
    GITHUB_USER_EMAILS_API_URL,
    GPG_CREATION_MESSAGE,
    GPG_KEYS_ZIP_NAME,
    GPG_LOCAL_SIGNING_PURPOSE,
    LOCAL_SIGNING_PURPOSE,
    LOCAL_SIGNING_STATUS,
    REDACTION_PLACEHOLDER,
    UTC_Z_REPLACEMENT,
    UTC_Z_SUFFIX,
    WHO_TRUST_DNS_ERROR,
)
from core.observability import (
    SecurityEventLogger,
    coerce_request_id as _coerce_request_id,
    configure_application_logging,
    current_request_id as _current_request_id,
    setup_security_logging,
)
from core.responses import error_json, ok_json
from core.validators import (
    clean_iso3,
    detect_environment_from_repo_name,
    is_github_host,
    is_valid_environment,
    is_valid_github_clone_url,
    is_valid_iso3,
    validate_iso3,
)
from services.onboarding_service import (
    build_onboarding_request_body,
    default_onboarding_recipient,
)
from services.repo_service import (
    infer_country_code_from_repo_url as _infer_country_code_from_repo_url_service,
    parse_repo_url as _parse_repo_url_service,
    resolve_domain_name,
)
from services.process_runner import run_command
from services.secret_storage import SecretStorageError, load_or_create_app_secret

# Bootstrap logger used before full file-based logging is configured.
# This prevents startup-time helpers (like secret-key loading) from failing
# with NameError before configure_application_logging() runs later.
logger = logging.getLogger("app")
from services.proxy_service import (
    build_url_opener as _build_url_opener_service,
    get_effective_proxy_values as _get_effective_proxy_values_service,
    load_proxy_config as _load_proxy_config_service,
    merge_no_proxy as _merge_no_proxy,
    save_proxy_config as _save_proxy_config_service,
)
from services.session_service import delete_session_tree, permission_status
from routes.navigation import create_navigation_blueprint
from routes.proxy import create_proxy_blueprint
from routes.system import create_system_blueprint
from routes.certificate import create_certificate_blueprint
from routes.gpg import create_gpg_blueprint
from routes.repository import create_repository_blueprint
from routes.session import create_session_blueprint

# Flask & Security
from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    send_file,
    session,
    g,
    redirect,
    url_for,
    make_response,
    has_request_context,
    current_app,
)

from flask_wtf.csrf import CSRFProtect, generate_csrf, validate_csrf, CSRFError
from werkzeug.exceptions import BadRequest

# Cryptography
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.x509 import (
    BasicConstraints,
    ExtendedKeyUsage,
    KeyUsage,
    SubjectKeyIdentifier,
    AuthorityKeyIdentifier,
)

# Backend Modules
from backend.signing_local import bp_sign, _detect_git, clear_signing_state
from dsc_module import dsc_bp, configure_dsc, forget_dsc_ephemeral

_json = json  # alias used in some handlers

# Python 3.13 compatibility shim for libraries that still import imghdr
try:
    import imghdr  # type: ignore  # noqa: F401
except ModuleNotFoundError:

    class _ImgHdrShim:
        @staticmethod
        def what(_file: Any, _h: Any = None) -> None:
            return None

    sys.modules["imghdr"] = cast(Any, _ImgHdrShim())

# PGP Check
PGPKey: Any = None
PGPUID: Any = None
PubKeyAlgorithm: Any = None
KeyFlags: Any = None
HashAlgorithm: Any = None
SymmetricKeyAlgorithm: Any = None
CompressionAlgorithm: Any = None

try:
    from pgpy import PGPKey, PGPUID
    from pgpy.constants import (
        PubKeyAlgorithm,
        KeyFlags,
        HashAlgorithm,
        SymmetricKeyAlgorithm,
        CompressionAlgorithm,
    )

    GPG_AVAILABLE = True
    GPG_IMPORT_ERROR = None
except Exception as _e:
    GPG_AVAILABLE = False
    GPG_IMPORT_ERROR = str(_e)

# ElGamal Fix
ELGAMAL_PGA = (
    getattr(PubKeyAlgorithm, "ElGamalEncryptOrSign", None)
    if PubKeyAlgorithm is not None
    else None
)
if ELGAMAL_PGA is None and PubKeyAlgorithm is not None:
    ELGAMAL_PGA = getattr(PubKeyAlgorithm, "ElGamalEncrypt", None)


# ========== PRODUCTION-GRADE LOOPBACK CSRF HANDLER ==========
#
# Custom CSRFProtect subclass that implements strict security while allowing
# trusted loopback HTTPS requests from Electron to skip Referer header requirements.
#
# DESIGN PRINCIPLES:
# 1. Global defaults remain STRICT (WTF_CSRF_SSL_STRICT=True, WTF_CSRF_CHECK_REFERER=True)
# 2. Only trusted loopback HTTPS requests (g.is_loopback_csrf_context=True) get exemption
# 3. Exemption only skips Referer/SSL strictness checks; token validation remains strict
# 4. Non-loopback requests always enforce full CSRF validation
# 5. Missing CSRF token always fails (even for loopback)
#
# WHY THIS IS NEEDED:
# Flask-WTF's CSRFProtect.protect() runs AFTER before_request handlers and doesn't
# check for manually-validated tokens or context flags. This custom implementation
# wraps CSRFProtect to check g.csrf_valid and g.is_loopback_csrf_context before
# running Flask-WTF's strict validation, allowing loopback-only relaxation.


class ProductionLoopbackCSRFProtect(CSRFProtect):
    """
    Custom CSRF protection that allows loopback HTTPS requests to bypass
    Referer header requirements while maintaining strict token validation.
    """

    def protect(self):
        """
        Override CSRFProtect.protect() to handle loopback HTTPS context.
        
        For trusted loopback requests:
        - Skip Referer header requirement
        - Skip HTTPS strictness checks
        - But ALWAYS validate CSRF token cryptographically
        
        For non-loopback requests:
        - Enforce all strict defaults (token, SSL, Referer)
        """
        # Skip for safe HTTP methods
        if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
            return

        # Check if already validated in loopback context
        is_loopback = getattr(g, "is_loopback_csrf_context", False)
        already_valid = getattr(g, "csrf_valid", False)

        if is_loopback and already_valid:
            # Token was already validated in handle_loopback_csrf() before_request handler.
            # No need to run Flask-WTF's strict checks, which would reject missing Referer.
            return

        # Not a loopback request, or token wasn't pre-validated.
        # Run Flask-WTF's standard protection with full strictness.
        # This ensures non-loopback requests always get checked.
        try:
            super().protect()
        except (BadRequest, Exception) as e:
            # Re-raise to be caught by error handler
            raise


# --- Request-scoped DN helper ---
def _dn(key, default=None):
    ctx = getattr(g, "dn_ctx", {})
    return ctx.get(key, default) if isinstance(ctx, dict) else default


def _proxy_label(proxy_info: dict[str, Any]) -> str:
    source = str(proxy_info.get("source") or "unknown")
    proxy = str(
        proxy_info.get("https_proxy") or proxy_info.get("http_proxy") or "DIRECT"
    )
    return f"{source}:{proxy}"


def _pgp_key_from_blob(armored: str):
    if PGPKey is None:
        raise RuntimeError("PGP support unavailable")
    parsed = PGPKey.from_blob(armored)
    if isinstance(parsed, tuple):
        return parsed[0]
    return parsed


def _get_base_dir() -> Path:
    """
    Base directory for templates/ and static/.
    """
    if getattr(sys, "frozen", False):
        # Running from wizard-backend.exe
        return Path(sys.executable).resolve().parent
    # Dev: run from source tree
    return Path(__file__).resolve().parent


BASE_DIR = _get_base_dir()


def _swallow_exception() -> None:
    """Intentionally suppress non-fatal exceptions to preserve user flow."""
    return None


def create_app() -> Flask:
    return Flask(
        __name__,
        template_folder=str(BASE_DIR / "templates"),
        static_folder=str(BASE_DIR / "static"),
    )


application = create_app()

# --- Jinja filters ----------------------------------------------------------


@application.template_filter("b64encode")
def jinja_b64encode(s):
    """
    Jinja filter to base64-encode text for data-* attributes.

    Usage in template:
      {{ some_string|b64encode }}
    """
    if s is None:
        return ""
    if isinstance(s, str):
        s = s.encode("utf-8", "ignore")
    try:
        return base64.b64encode(s).decode("ascii")
    except (UnicodeDecodeError, binascii.Error):
        return ""


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


# Shared TLS client context for outbound HTTPS (e.g., GitHub API)
DEFAULT_TLS_CLIENT_CONTEXT = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
DEFAULT_TLS_CLIENT_CONTEXT.check_hostname = True
DEFAULT_TLS_CLIENT_CONTEXT.verify_mode = ssl.CERT_REQUIRED
DEFAULT_TLS_CLIENT_CONTEXT.minimum_version = ssl.TLSVersion.TLSv1_2
DEFAULT_TLS_CLIENT_CONTEXT.load_default_certs()

# 1. DoS Protection
application.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
application.config["MAX_FORM_MEMORY_SIZE"] = 2 * 1024 * 1024

application.config["SESSION_COOKIE_HTTPONLY"] = True
application.config["SESSION_COOKIE_SAMESITE"] = "Strict"
# Local Electron/loopback runtime defaults to HTTP, but external HTTPS deployments
# can and should override this with WIZARD_SESSION_COOKIE_SECURE=true.
application.config["SESSION_COOKIE_SECURE"] = _env_flag("WIZARD_SESSION_COOKIE_SECURE", _env_flag("WIZARD_TLS", False))

application.config["SESSION_REFRESH_EACH_REQUEST"] = False

application.permanent_session_lifetime = datetime.timedelta(hours=2)

# 3. Flask-WTF CSRF Configuration
# ✅ STRICT defaults: token validation enabled, SSL required, referer checked
# These apply globally to protect against all CSRF attacks.
application.config["WTF_CSRF_ENABLED"] = True
application.config["WTF_CSRF_TIME_LIMIT"] = int(os.environ.get("WIZARD_CSRF_TTL", "3600"))
# ✅ Keep SSL strict globally (production-grade, maintains security for all access patterns)
application.config["WTF_CSRF_SSL_STRICT"] = True
application.config["WTF_CSRF_HEADERS"] = ["X-CSRFToken", "X-CSRF-Token"]
# ✅ Keep referer checking strict globally (production-grade, mandatory for CSRF defense)
application.config["WTF_CSRF_CHECK_REFERER"] = True

# Conditional CSRF validation: For trusted loopback HTTPS context (Electron desktop app),
# we relax HTTPS strictness and referer requirements via custom validation in before_request.
# This is NOT a global weakness - it only applies to requests marked as loopback_csrf_context, set after IP/Host validation.

# 4. Session timeout (idle + absolute). Values are in seconds.
SESSION_IDLE_TIMEOUT = int(
    os.environ.get("WIZARD_SESSION_IDLE_TIMEOUT", "1800")
)  # 30 minutes
SESSION_MAX_LIFETIME = int(
    os.environ.get("WIZARD_SESSION_MAX_LIFETIME", str(8 * 3600))
)  # 8 hours

TRUSTED_LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
TRUSTED_LOCAL_HOST_SUFFIXES = (".localhost",)


def _is_trusted_local_host(host: str | None) -> bool:
    host_l = (host or "").strip().lower()
    if not host_l:
        return False
    if host_l in TRUSTED_LOCAL_HOSTS:
        return True
    return any(host_l.endswith(suffix) for suffix in TRUSTED_LOCAL_HOST_SUFFIXES)


def _validate_cookie_security() -> None:
    if not application.config.get("SESSION_COOKIE_HTTPONLY", False):
        raise RuntimeError("SESSION_COOKIE_HTTPONLY must remain enabled")
    if not application.config.get("SESSION_COOKIE_SAMESITE"):
        raise RuntimeError("SESSION_COOKIE_SAMESITE must be configured")
    if not application.config.get("SESSION_COOKIE_SECURE", False):
        logger.warning(
            "SESSION_COOKIE_SECURE is disabled; this is supported only for loopback-local desktop runtime. Enable WIZARD_SESSION_COOKIE_SECURE=true behind HTTPS."
        )


# Initialize CSRF with production-grade loopback protection
csrf = ProductionLoopbackCSRFProtect(application)

# Blueprints
application.register_blueprint(bp_sign)

# Persistent secret key – avoids random session key on every restart while
# avoiding plaintext storage on disk.
SECRET_FILE = Path.home() / ".who-wizard-data" / "secret.key"


def _get_or_create_secret_key():
    try:
        return load_or_create_app_secret(
            SECRET_FILE,
            env_secret=os.environ.get("FLASK_SECRET_KEY"),
            protect_bytes=_db_protect_bytes,
            unprotect_bytes=_db_unprotect_bytes,
            logger=logger,
        )
    except SecretStorageError as exc:
        logger.warning("app_secret_rotation_required", extra={"error": str(exc)})
        try:
            SECRET_FILE.unlink(missing_ok=True)
        except OSError:
            _swallow_exception()
        return load_or_create_app_secret(
            SECRET_FILE,
            env_secret=os.environ.get("FLASK_SECRET_KEY"),
            protect_bytes=_db_protect_bytes,
            unprotect_bytes=_db_unprotect_bytes,
            logger=logger,
        )


application.secret_key = _get_or_create_secret_key()

# Use user's home directory to prevent shared-system access risks
BASE = Path.home() / ".who-wizard-data"
AUDIT_BASE = Path.home() / ".who-wizard-audit"
AUDIT_LOG_DIR = AUDIT_BASE / "logs"
WORKSPACE_DIR = BASE / "workspace"
TEMP_ROOT_DIR = BASE / "temp"
APP_TEMP_ROOT_NAME = "who-onboarding-wizard"
COMMAND_LOG_FILE = BASE / "command_log.jsonl"


PROXY_CONFIG_FILE = BASE / "proxy.json"


def _ensure_private_dir(dir_path: Path) -> None:
    try:
        dir_path.mkdir(parents=True, exist_ok=True)
        if not dir_path.is_dir() or dir_path.is_symlink():
            raise RuntimeError(f"Unsafe directory path: {dir_path}")
        try:
            os.chmod(dir_path, 0o700)
        except Exception:
            _swallow_exception()
    except Exception:
        _swallow_exception()


def _secure_file_permissions(file_path: Path) -> None:
    try:
        if file_path.exists():
            os.chmod(file_path, 0o600)
    except Exception:
        _swallow_exception()


def _ensure_secure_file_created(file_path: Path) -> None:
    try:
        parent = file_path.parent
        parent.mkdir(parents=True, exist_ok=True)
        if not parent.is_dir() or parent.is_symlink():
            raise RuntimeError(f"Unsafe file directory: {parent}")
        flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(file_path), flags, 0o600)
        os.close(fd)
        _secure_file_permissions(file_path)
    except Exception:
        _swallow_exception()


def _sha256_csp_token(value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8")).digest()
    return "'sha256-" + base64.b64encode(digest).decode("ascii") + "'"


def _collect_style_csp_hashes() -> tuple[str, ...]:
    roots = [BASE_DIR / "templates", BASE_DIR / "static" / "js"]
    hashes: set[str] = set()
    style_block_re = re.compile(r"<style[^>]*>(.*?)</style>", re.IGNORECASE | re.DOTALL)
    style_attr_re = re.compile(r"style\s*=\s*([\"'])(.*?)\1", re.IGNORECASE | re.DOTALL)
    for root in roots:
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in {".html", ".js"}:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            for block in style_block_re.findall(text):
                candidate = block.strip()
                if candidate:
                    hashes.add(_sha256_csp_token(candidate))
            for _, value in style_attr_re.findall(text):
                candidate = value.strip()
                if candidate:
                    hashes.add(_sha256_csp_token(candidate))
    return tuple(sorted(hashes))




def _load_proxy_config() -> dict:
    return _load_proxy_config_service(PROXY_CONFIG_FILE)


def _save_proxy_config(cfg: dict) -> None:
    _save_proxy_config_service(
        cfg,
        PROXY_CONFIG_FILE,
        _init_workspace,
        _swallow_exception,
    )


def _get_effective_proxy_values():  # NOSONAR
    return _get_effective_proxy_values_service(PROXY_CONFIG_FILE)


def _build_url_opener(tls_context):
    return _build_url_opener_service(
        tls_context,
        PROXY_CONFIG_FILE,
        _swallow_exception,
    )


logger = configure_application_logging(
    AUDIT_LOG_DIR,
    _ensure_private_dir,
    _secure_file_permissions,
    _swallow_exception,
)


def _init_workspace():
    """Ensure workspace exists with 0o700 permissions (Owner RWX only)."""
    _ensure_private_dir(BASE)


_init_workspace()
_ensure_private_dir(AUDIT_LOG_DIR)
_validate_cookie_security()

# Structured Security Logging ()


security_audit = setup_security_logging(
    AUDIT_LOG_DIR,
    _secure_file_permissions,
    _swallow_exception,
)
SecurityEvent = SecurityEventLogger(security_audit, _swallow_exception)


# In-memory secret store + generic rate limiting (+2) + activity tracking

# EPHEMERAL_SECRETS keeps highly sensitive values (e.g. PEM passphrase, PAT)
# only in server memory, never in client-side cookies or on disk.
class _BoundedSecretStore(OrderedDict):
    def __init__(self, max_size: int = 1024):
        super().__init__()
        self.max_size = max_size

    def __setitem__(self, key, value):
        if key in self:
            super().__delitem__(key)
        elif len(self) >= self.max_size:
            self.popitem(last=False)
        super().__setitem__(key, value)


EPHEMERAL_SECRETS = _BoundedSecretStore(max_size=1024)

# Simple in-memory rate-limit buckets: "<ident>:<endpoint>" -> [timestamps]
_RATE_LIMITS = {}

# Activity tracker for basic anomaly detection (per IP)
ACTIVITY_TRACKER = {}

# Common literal constants to reduce duplication
MANIFEST_JSON = "manifest.json"
PUBLIC_ASC_NAME = "public.asc"
RESULT_JSON = "result.json"
STATIC_PREFIX = "/static/"
API_PREFIX = "/api/"
SESSION_EXPIRED_TEXT = "Session expired"
TLS_PEM_NAME = "TLS.pem"
CA_PEM_NAME = "CA.pem"
CA_KEY_NAME = "CA.key"
EXISTING_ASC_NAME = "existing.asc"
PRIVATE_ASC_NAME = "private.asc"
SIGNING_JSON_NAME = "signing.json"
SIGNING_LOG_NAME = "signing.log"
JAVASCRIPT_PREFIX = "javascript:"
PARSE_OWNER_REPO_ERROR = "Could not parse owner/repo from URL."


def _forget_ephemeral(sid):
    """Remove any in-memory secrets for the given session id."""
    if not sid:
        return
    try:
        EPHEMERAL_SECRETS.pop(sid, None)
    except Exception:
        _swallow_exception()


def _clear_session_secret_state(sid: str | None) -> None:
    """Clear all in-memory and session-scoped secrets for one wizard session."""
    try:
        _forget_ephemeral(sid)
    except Exception:
        _swallow_exception()
    try:
        forget_dsc_ephemeral(sid)
    except Exception:
        _swallow_exception()
    try:
        clear_signing_state(sid)
    except Exception:
        _swallow_exception()


def _clear_cached_github_identity() -> None:
    for key in ("github_name", "github_email", "github_login"):
        try:
            session.pop(key, None)
        except Exception:
            _swallow_exception()


def _forget_session_git_pat() -> None:
    ctx = _get_ephemeral_for_current_session(create=False)
    if not ctx:
        return
    try:
        ctx.pop("git_pat", None)
    except Exception:
        _swallow_exception()


def _clear_git_auth_cache() -> None:
    _forget_session_git_pat()
    _clear_cached_github_identity()


def _get_ephemeral_for_current_session(create: bool = False):
    """
    Return the ephemeral secret dict for the current session.

    These secrets are kept only in server memory (never cookies/disk).
    """
    sid = session.get("sid")
    if not sid:
        if not create:
            return None
        sid = session["sid"] = _generate_session_id()
    if create:
        return EPHEMERAL_SECRETS.setdefault(sid, {})
    return EPHEMERAL_SECRETS.get(sid)


# Minimum length for PEM private-key passphrases (policy-driven)
MIN_PEM_PASSPHRASE_LEN = int(os.environ.get("WIZARD_MIN_PEM_PASSPHRASE", "8"))


def _get_pem_passphrase():
    """Return the PEM encryption passphrase for the current session, if any."""
    ctx = _get_ephemeral_for_current_session(create=False)
    if not ctx:
        return None
    pw = ctx.get("pem_passphrase")
    if isinstance(pw, str):
        pw = pw.strip()
    return pw or None


def _pem_passphrase_valid(pw: str | None) -> tuple[bool, str | None]:
    """Validate passphrase against basic policy."""
    if not pw:
        return False, "Passphrase is required to encrypt private keys."
    if len(pw) < MIN_PEM_PASSPHRASE_LEN:
        return (
            False,
            f"Passphrase must be at least {MIN_PEM_PASSPHRASE_LEN} characters.",
        )
    return True, None


def _require_pem_passphrase_for_rows(rows):
    """Enforce mandatory passphrase for any private key generation."""
    try:
        certs = {(r.get("certificate") or "").upper() for r in (rows or [])}
    except Exception:
        certs = set()
    needs = bool(certs.intersection({"ROOTCA", "CA", "SCA", "TLS", "UP"}))
    if not needs:
        return True, None
    pw = _get_pem_passphrase()
    ok, msg = _pem_passphrase_valid(pw)
    if not ok:
        return False, msg
    return True, None


def _get_current_pat() -> str:
    """Return the Git PAT for the current session (for log scrubbing)."""
    ctx = _get_ephemeral_for_current_session(create=False)
    if not ctx:
        return ""
    pat = ctx.get("git_pat") or ""
    return pat


def _resolve_session_git_pat(candidate: str | None, create: bool = True) -> str:
    """Keep the Git PAT only in server-side session memory and reuse it across steps."""
    pat = (candidate or "").strip()
    ctx = _get_ephemeral_for_current_session(create=create)
    if ctx is None:
        return pat
    if pat:
        ctx["git_pat"] = pat
        return pat
    stored = ctx.get("git_pat") or ""
    return stored.strip() if isinstance(stored, str) else ""


def _prune_runtime_trackers(now: float | None = None) -> None:
    """Bound memory use for in-memory rate-limit and activity trackers."""
    ts = now if now is not None else time.time()
    try:
        stale_rl = []
        for key, hits in list(_RATE_LIMITS.items()):
            fresh = [t for t in hits if ts - t < 3600]
            if fresh:
                _RATE_LIMITS[key] = fresh[-200:]
            else:
                stale_rl.append(key)
        for key in stale_rl:
            _RATE_LIMITS.pop(key, None)
    except Exception:
        _swallow_exception()

    try:
        for ip, tracker in list(ACTIVITY_TRACKER.items()):
            keep = False
            for key in ("requests", "errors", "csrf_failures"):
                vals = [t for t in tracker.get(key, []) if ts - t < 3600]
                tracker[key] = vals[-500:]
                keep = keep or bool(vals)
            paths = [item for item in tracker.get("suspicious_paths", []) if ts - item[0] < 3600]
            tracker["suspicious_paths"] = paths[-200:]
            keep = keep or bool(paths)
            if not keep:
                ACTIVITY_TRACKER.pop(ip, None)
    except Exception:
        _swallow_exception()


def _check_rate_limit(endpoint: str, max_requests: int, window: int):
    """
    Simple in-memory rate limiting per session (or IP if no session).

    Args:
        endpoint: logical endpoint name (e.g., "cert_generate").
        max_requests: allowed number of calls within the given window.
        window: time window in seconds.

    Returns:
        (ok: bool, message: str | None)
    """
    now = time.time()
    _prune_runtime_trackers(now)
    sid = session.get("sid")
    ident = f"sid:{sid}" if sid else f"ip:{request.remote_addr or 'unknown'}"
    key = f"{ident}:{endpoint}"
    hits = _RATE_LIMITS.get(key, [])
    # Keep only calls within the sliding window
    hits = [t for t in hits if now - t < window]
    if len(hits) >= max_requests:
        logger.warning("Rate limit exceeded for %s from %s", endpoint, ident)
        _RATE_LIMITS[key] = hits
        try:
            SecurityEvent.rate_limit(endpoint)
        except Exception:
            _swallow_exception()
        return False, "Rate limit exceeded. Please try again later."
    hits.append(now)
    _RATE_LIMITS[key] = hits
    return True, None


def _track_activity(event_type: str):
    """
    Track and detect suspicious patterns (basic anomaly detection).

    event_type in {"request", "error", "csrf_fail", "suspicious"}.
    """
    ip = request.remote_addr or "unknown"
    now = time.time()
    _prune_runtime_trackers(now)

    tracker = ACTIVITY_TRACKER.get(ip)
    if not tracker:
        tracker = {
            "requests": [],
            "errors": [],
            "csrf_failures": [],
            "suspicious_paths": [],
        }
        ACTIVITY_TRACKER[ip] = tracker

    # Clean data older than 1 hour
    for key in ("requests", "errors", "csrf_failures", "suspicious_paths"):
        if key == "suspicious_paths":
            tracker[key] = [item for item in tracker[key] if now - item[0] < 3600]
        else:
            tracker[key] = [t for t in tracker[key] if now - t < 3600]

    if event_type == "request":
        tracker["requests"].append(now)
    elif event_type == "error":
        tracker["errors"].append(now)
    elif event_type == "csrf_fail":
        tracker["csrf_failures"].append(now)
    elif event_type == "suspicious":
        tracker["suspicious_paths"].append((now, request.path))

    # Detection heuristics (per IP, last 60s)
    recent_requests = len([t for t in tracker["requests"] if now - t < 60])
    recent_errors = len([t for t in tracker["errors"] if now - t < 60])
    recent_csrf = len([t for t in tracker["csrf_failures"] if now - t < 60])

    try:
        if recent_requests > 100:
            SecurityEvent.intrusion(
                "high_request_rate",
                {"ip": ip, "recent_requests": recent_requests},
            )
        if recent_errors > 20:
            SecurityEvent.intrusion(
                "high_error_rate",
                {"ip": ip, "recent_errors": recent_errors},
            )
        if recent_csrf > 5:
            SecurityEvent.intrusion(
                "csrf_attack",
                {"ip": ip, "recent_csrf_failures": recent_csrf},
            )
        if len(tracker["suspicious_paths"]) > 10:
            SecurityEvent.intrusion(
                "path_scanning",
                {
                    "ip": ip,
                    "count": len(tracker["suspicious_paths"]),
                },
            )
    except Exception:
        _swallow_exception()


# Adjustable thresholds via env for corporate tuning
RISK_WARN_THRESHOLD = int(os.environ.get("WIZARD_RISK_WARN_THRESHOLD", "40"))
RISK_LOCK_THRESHOLD = int(os.environ.get("WIZARD_RISK_LOCK_THRESHOLD", "70"))

# For which HTTP methods we consider "state changing"
_STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# High-value operations to protect if we detect suspicious runtime behavior
SENSITIVE_PATH_PREFIXES = (
    "/generate",
    "/git",
    "/gpg",
    "/sign",
    "/dsc",
    "/wipe",
)


def _compute_risk(ip: str):
    """
    Compute a lightweight risk score for the given IP based on recent activity.

    Returns:
        (score:int, reasons:list[str])
    """
    now = time.time()
    tracker = ACTIVITY_TRACKER.get(ip) or {}
    reqs = tracker.get("requests") or []
    errs = tracker.get("errors") or []
    csrf_failures = tracker.get("csrf_failures") or []
    susp = tracker.get("suspicious_paths") or []

    recent_requests = len([t for t in reqs if now - t < 60])
    recent_errors = len([t for t in errs if now - t < 60])
    recent_csrf = len([t for t in csrf_failures if now - t < 60])
    recent_susp = len(
        [
            item
            for item in susp
            if isinstance(item, (tuple, list)) and now - item[0] < 300
        ]
    )

    score = 0
    reasons = []

    # Request storming
    if recent_requests > 120:
        score += 40
        reasons.append(f"req_rate_critical:{recent_requests}/60s")
    elif recent_requests > 60:
        score += 25
        reasons.append(f"req_rate:{recent_requests}/60s")

    # Error probing
    if recent_errors > 20:
        score += 25
        reasons.append(f"err_rate_high:{recent_errors}/60s")
    elif recent_errors > 8:
        score += 15
        reasons.append(f"err_rate:{recent_errors}/60s")

    # CSRF / localhost abuse indication
    if recent_csrf > 5:
        score += 40
        reasons.append(f"csrf_fail_high:{recent_csrf}/60s")
    elif recent_csrf > 1:
        score += 25
        reasons.append(f"csrf_fail:{recent_csrf}/60s")

    # Path scanning / injection attempts
    if recent_susp > 3:
        score += 25
        reasons.append(f"susp_paths_high:{recent_susp}/5m")
    elif recent_susp > 0:
        score += 10
        reasons.append(f"susp_paths:{recent_susp}/5m")

    # Clamp score
    score = max(0, min(100, score))
    return score, reasons


@application.route("/__guardian/status", methods=["GET"])
def guardian_status():
    """
    Return current Guardian 2.0 risk state for debugging/UI.

    This endpoint is safe to keep enabled because it does not expose
    secrets and only reflects server-side risk signals.
    """
    try:
        ip = request.remote_addr or "unknown"
        score, reasons = _compute_risk(ip)
        locked = bool(session.get("guardian_locked"))
        return jsonify(ok=True, score=score, reasons=reasons, locked=locked)
    except Exception:
        return jsonify(
            ok=True, score=0, reasons=[], locked=bool(session.get("guardian_locked"))
        )


# Security helpers for CSRF validation, PAT scrubbing, and safe error handling.


def _require_csrf_header():
    """
    Strict CSRF check for JSON/JS-driven POST APIs.

    Reads token from X-CSRFToken / X-CSRF-Token headers and validates it.
    For multipart/form-data fallbacks, also accepts a csrf_token field.
    This is defence-in-depth on top of Flask-WTF's global CSRFProtect.
    """
    token = request.headers.get("X-CSRFToken") or request.headers.get("X-CSRF-Token")

    # Fallback for cases where the header is missing but a form token exists
    if not token and request.method in ("POST", "PUT", "DELETE"):
        token = request.form.get("csrf_token") or session.get("_csrf")

    if not token:
        raise CSRFError("Missing CSRF token")

    try:
        validate_csrf(token)
    except Exception as e:
        # Normalize into CSRFError so CSRFProtect can handle it consistently.
        raise CSRFError(str(e)) from e


def _decode_secret_header(header_name: str) -> str | None:
    raw = (request.headers.get(header_name) or "").strip()
    if not raw:
        return None
    try:
        decoded = base64.b64decode(raw.encode("ascii"), validate=True)
        return decoded.decode("utf-8")
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return None


def _tls_key_passphrase_from_request() -> str | None:
    return _decode_secret_header("X-TLS-Key-Passphrase") or None


def _materialize_onboarding(manifest: dict, session_dir: Path):  # NOSONAR
    """Create onboarding/<domain>/... tree under session_dir from generated PEM files."""
    try:
        domain = (manifest.get("domain") or "").strip()
        files = manifest.get("files") or []
        if not domain or not files:
            return
        for rec in files:
            try:
                rel = (rec.get("rel") or "").strip()
                absp = (rec.get("abs") or "").strip()
                if not rel or not absp:
                    continue
                base_path = session_dir.resolve()
                dest = (base_path / rel).resolve()

                # relative_to() throws ValueError if dest is not inside base_path
                try:
                    dest.relative_to(base_path)
                except ValueError:
                    logger.warning("Path traversal attempt: %s", rel)
                    continue

                copy_failed = False
                dest.parent.mkdir(parents=True, exist_ok=True)
                src_file = Path(absp)
                if src_file.exists():
                    dest.write_bytes(src_file.read_bytes())
            except Exception:
                _swallow_exception()
                copy_failed = True
            if copy_failed:
                continue
        # Keep the resolved staging directory in the manifest for download helpers.
        manifest.setdefault("stage_dir", str(session_dir))
        (session_dir / MANIFEST_JSON).write_text(
            json.dumps(manifest, indent=2), encoding="utf-8"
        )
    except Exception:
        _swallow_exception()


def _generate_session_id() -> str:
    return secrets.token_hex(32)


def _ensure_secure_directory(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    if not path.is_dir() or path.is_symlink():
        raise RuntimeError(f"Unsafe directory path: {path}")
    try:
        os.chmod(path, stat.S_IRWXU)
    except Exception:
        _swallow_exception()
    return path


def _session_dir():
    sid = session.get("sid")
    if not sid:
        sid = session["sid"] = _generate_session_id()

    return _ensure_secure_directory(WORKSPACE_DIR)


def _temp_dir(name: str, clean: bool = False) -> Path:
    path = TEMP_ROOT_DIR / name
    if clean and path.exists():
        shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, stat.S_IRWXU)
    except Exception:
        _swallow_exception()
    return path


def _get_gpg_public_for_session():
    """Return (public_key_text, path) for the current session's public GPG key, if available."""
    w = _session_dir()
    gpg_dir = w / "GPG"
    p = gpg_dir / PUBLIC_ASC_NAME
    if p.exists():
        try:
            return p.read_text(errors="ignore"), p
        except Exception:
            return "", None

    # Fallback: try to recover from result.json if present
    res = gpg_dir / RESULT_JSON
    if res.exists():
        try:
            data = json.loads(res.read_text())
            pub = (data.get("public") or "").strip()
            if pub:
                try:
                    gpg_dir.mkdir(parents=True, exist_ok=True)
                    p.write_text(pub)
                except Exception:
                    _swallow_exception()
                return pub, p if p.exists() else None
        except Exception:
            _swallow_exception()

    return "", None


def _sanitize_git_arg(arg: str, arg_type: str) -> str:
    """
    Sanitize git arguments (tag, branch, message).

    This is NOT about shell injection (we already use list-based subprocess),
    but about preventing weird refs, options-looking args, and extremely long
    messages that can break git or confuse users.
    """
    if not isinstance(arg, str):
        raise ValueError(f"Invalid {arg_type}: must be a string")

    arg = arg.strip()
    if not arg:
        raise ValueError(f"{arg_type} cannot be empty")

    # Length limits (defense in depth)
    limits = {"tag": 100, "branch": 100, "message": 500}
    max_len = limits.get(arg_type)
    if max_len is not None and len(arg) > max_len:
        raise ValueError(f"{arg_type} too long (max {max_len} characters)")

    if arg_type in ("tag", "branch"):
        # Only allow safe characters and forbid starting with - or .
        if arg[0] in "-.":
            raise ValueError(f"{arg_type} cannot start with '-' or '.'")
        if not re.fullmatch(r"[A-Za-z0-9._/-]+", arg):
            raise ValueError(f"{arg_type} contains invalid characters")

    if arg_type == "message":
        # Collapse newlines; git handles multi-line messages but we prefer single line here
        arg = arg.replace("\r", " ").replace("\n", " ")
        # Very defensive: reject obvious shell metacharacters even though we don't use shell=True
        if any(ch in arg for ch in "<>;|`$&"):
            raise ValueError("message contains forbidden special characters")

    return arg


def _github_api_base(host: str) -> str | None:
    """
    Map a Git host to its API base URL.
    """
    host = (host or "").strip()
    if not host:
        return None
    # Enforce host allow-list (SSRF / exfiltration protection)
    if not _is_allowed_git_host(host):
        return None
    if host.lower() in {GITHUB_HOST, "www.github.com"}:
        return "https://api.github.com"
    return f"https://{host}/api/v3"


def _allowed_git_hosts() -> set[str]:
    """Return the allow-list of Git hosts this wizard may contact.

    Security: prevents SSRF / exfiltration via attacker-controlled repo URLs.
    Configure with env var WIZARD_ALLOWED_GIT_HOSTS (comma-separated).
    Default: github.com only.
    """
    raw = os.environ.get("WIZARD_ALLOWED_GIT_HOSTS", GITHUB_HOST)
    hosts = set()
    for h in (raw or "").split(","):
        h = (h or "").strip().lower()
        if h:
            hosts.add(h)
    return hosts or {GITHUB_HOST}


def _is_allowed_git_host(host: str) -> bool:  # NOSONAR
    host_l = (host or "").strip().lower()
    if not host_l:
        return False

    allowed = _allowed_git_hosts()
    for a in allowed:
        a = (a or "").strip().lower()
        if not a:
            continue
        if a.startswith("*."):
            suf = a[1:]  # ".example.com"
            if host_l.endswith(suf):
                return True
        elif a.startswith("."):
            if host_l.endswith(a):
                return True
        else:
            if host_l == a:
                return True
    return False


def _require_allowed_git_host(host: str) -> None:
    if not _is_allowed_git_host(host):
        raise ValueError(f"Refusing non-allowed Git host: {host}")


def _parse_repo_url(repo_url: str):
    """Return (host, owner, repo) for supported repository URL formats."""
    return _parse_repo_url_service(repo_url)


def _parse_repo_url_strict(repo_url: str) -> tuple[str, str, str]:
    host, owner, repo = _parse_repo_url(repo_url)
    if not host or not owner or not repo:
        raise ValueError(PARSE_OWNER_REPO_ERROR)
    return host, owner, repo


def _ensure_https_url(url: str) -> str:
    """
    Extra safety for outbound HTTP requests:
    - Only allow https:// scheme
    - Require a hostname
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("Refusing to call non-HTTPS or malformed URL")
    return url


def _github_api_do_request(
    url: str,
    pat: str,
    method: str = "GET",
    payload: dict | None = None,
):
    """
    Small helper to call the GitHub API with the given PAT.
    Returns a dict with ok / status / body / error.
    """
    url = _ensure_https_url(url)
    data_bytes = None
    if payload is not None:
        data_bytes = json.dumps(payload).encode("utf-8")

    req = urllib.request.Request(url, data=data_bytes, method=method)
    req_id = uuid.uuid4().hex[:12]
    _append_command_log(
        {
            "ts": datetime.datetime.now(datetime.timezone.utc)
            .isoformat()
            .replace(UTC_Z_SUFFIX, UTC_Z_REPLACEMENT),
            "type": "api_start",
            "api": "github",
            "req_id": req_id,
            "method": method,
            "url": url,
        }
    )
    if pat:
        req.add_header("Authorization", f"token {pat}")
    req.add_header("Accept", GITHUB_ACCEPT)
    req.add_header("User-Agent", "who-onboarding-wizard/1.0")
    if payload is not None:
        req.add_header("Content-Type", "application/json")

    try:
        # Explicitly use secure TLS context
        opener, _pinfo = _build_url_opener(DEFAULT_TLS_CLIENT_CONTEXT)
        with opener.open(req, timeout=20) as resp:  # nosec B310
            body = resp.read()
            text = body.decode("utf-8", "replace")
            _append_command_log(
                {
                    "ts": datetime.datetime.now(datetime.timezone.utc)
                    .isoformat()
                    .replace(UTC_Z_SUFFIX, UTC_Z_REPLACEMENT),
                    "type": "api_end",
                    "api": "github",
                    "req_id": req_id,
                    "status": int(resp.status),
                }
            )
            return {"ok": True, "status": resp.status, "body": text}
    except urllib.error.HTTPError as e:  # type: ignore[attr-defined]
        try:
            err_body = e.read().decode("utf-8", "replace")
        except Exception:
            err_body = ""
        _append_command_log(
            {
                "ts": datetime.datetime.now(datetime.timezone.utc)
                .isoformat()
                .replace(UTC_Z_SUFFIX, UTC_Z_REPLACEMENT),
                "type": "api_end",
                "api": "github",
                "req_id": req_id,
                "status": int(getattr(e, "code", 0) or 0),
            }
        )
        return {"ok": False, "status": e.code, "body": err_body, "error": str(e)}
    except Exception as e:
        _append_command_log(
            {
                "ts": datetime.datetime.now(datetime.timezone.utc)
                .isoformat()
                .replace(UTC_Z_SUFFIX, UTC_Z_REPLACEMENT),
                "type": "api_end",
                "api": "github",
                "req_id": req_id,
                "status": None,
                "error": str(e),
            }
        )
        return {"ok": False, "status": None, "body": "", "error": str(e)}


def _scrub_pat(text: str, pat: str) -> str:
    """Backward-compatible wrapper: scrub PAT and other secrets from text."""
    return _mask_secrets(text, pat)


def _mask_secrets(text: str, pat: str | None = None) -> str:  # NOSONAR
    """
    Redact secrets from any text that may be shown to the user in logs.

    Rules:
    - Never leak PAT / tokens / passwords / passphrases.
    - Replace sensitive values with '*******'.
    """
    if text is None:
        return ""
    s = str(text)

    # 0) Redact any private key blocks (PGP/PEM/SSH)
    try:
        s = re.sub(
            r"-----BEGIN PGP PRIVATE KEY BLOCK-----.*?-----END PGP PRIVATE KEY BLOCK-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n*******\n-----END PGP PRIVATE KEY BLOCK-----",
            s,
            flags=re.DOTALL,
        )
        s = re.sub(
            r"-----BEGIN (?:RSA |EC |ENCRYPTED |)PRIVATE KEY-----.*?-----END (?:RSA |EC |ENCRYPTED |)PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\n*******\n-----END PRIVATE KEY-----",
            s,
            flags=re.DOTALL,
        )
        s = re.sub(
            r"-----BEGIN OPENSSH PRIVATE KEY-----.*?-----END OPENSSH PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----\n*******\n-----END OPENSSH PRIVATE KEY-----",
            s,
            flags=re.DOTALL,
        )
    except Exception:
        _swallow_exception()

    # 1) Scrub raw PAT
    if pat:
        try:
            s = s.replace(pat, REDACTION_PLACEHOLDER)
        except Exception:
            _swallow_exception()
        # 2) Scrub URL-encoded PAT (remote URL often contains encoded PAT)
        try:
            safe_pat = urllib.parse.quote(pat, safe="")
            if safe_pat and safe_pat != pat:
                s = s.replace(safe_pat, REDACTION_PLACEHOLDER)
        except Exception:
            _swallow_exception()

        # Also scrub the derived Basic auth header value used for git http.extraHeader
        try:
            b64 = base64.b64encode(f"x-access-token:{pat}".encode("utf-8")).decode(
                "ascii"
            )
            if b64:
                s = s.replace(b64, REDACTION_PLACEHOLDER)
        except Exception:
            _swallow_exception()

    # 3) Scrub common GitHub tokens (best-effort)
    try:
        s = re.sub(r"\bghp_[A-Za-z0-9]{20,}\b", REDACTION_PLACEHOLDER, s)
        s = re.sub(r"\bgithub_pat_\w{20,}\b", REDACTION_PLACEHOLDER, s)
    except Exception:
        _swallow_exception()

    # 4) Scrub Authorization headers (Basic/Bearer)
    try:
        s = re.sub(
            r"(?i)(authorization\s*[:=]\s*)(basic|bearer)\s+[\w./+=-]+",
            r"\1\2 *******",
            s,
        )
    except Exception:
        _swallow_exception()

    # 4) Scrub credentials embedded in URLs: https://TOKEN@host or https://user:TOKEN@host
    try:
        s = re.sub(r"(?i)(https?://)([^@/\s]+)@", r"\1*******@", s)
    except Exception:
        _swallow_exception()

    # 5) Scrub Authorization headers
    try:
        s = re.sub(
            r"(?i)(authorization\s*:\s*)(bearer|token)\s+[\w.=/+-]{6,}",
            r"\1\2 *******",
            s,
        )
    except Exception:
        _swallow_exception()

    # 6) Scrub CLI-style args: --token=, --password=, --passphrase= etc.
    try:
        s = re.sub(
            r"(?i)(--(?:token|pat|password|passphrase|secret|api-key|apikey))(\s+|=)([^\s'\"]+)",
            r"\1\2*******",
            s,
        )
    except Exception:
        _swallow_exception()

    # 7) Scrub key/value patterns: token=..., password:..., secret=...
    try:
        s = re.sub(
            r"(?i)\b(token|pat|password|passphrase|secret|api_key|apikey)\b(\s*[:=]\s*)([^\s'\"]+)",
            r"\1\2*******",
            s,
        )
    except Exception:
        _swallow_exception()

    return s


# --- GitHub GPG key sync helpers --------------------------------------------


def _scrub_cmd_list(cmd_list, pat: str):
    try:
        out = []
        for c in cmd_list or []:
            s = _mask_secrets(str(c), pat)
            out.append(s)
        return out
    except Exception:
        return [str(x) for x in (cmd_list or [])]


def _append_command_log(entry: dict):
    """Append a single log entry to JSONL log (secrets scrubbed)."""
    try:
        BASE.mkdir(parents=True, exist_ok=True)

        pat_in_session = ""
        try:
            pat_in_session = _get_current_pat() or ""
        except Exception:
            pat_in_session = ""

        def _scrub_obj(o):
            if o is None:
                return None
            if isinstance(o, str):
                return _mask_secrets(o, pat_in_session)
            if isinstance(o, (list, tuple)):
                return [_scrub_obj(x) for x in o]
            if isinstance(o, dict):
                return {k: _scrub_obj(v) for k, v in o.items()}
            return o

        safe_entry = (
            _scrub_obj(entry)
            if isinstance(entry, dict)
            else {"msg": _mask_secrets(str(entry), pat_in_session)}
        )

        # prevent unbounded growth (~2MB cap)
        if COMMAND_LOG_FILE.exists() and COMMAND_LOG_FILE.stat().st_size > 2_000_000:
            lines = COMMAND_LOG_FILE.read_text(
                encoding="utf-8", errors="ignore"
            ).splitlines()[-800:]
            COMMAND_LOG_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")

        _ensure_secure_file_created(COMMAND_LOG_FILE)
        with COMMAND_LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(safe_entry, ensure_ascii=False) + "\n")
    except Exception:
        # logging must never break flow
        _swallow_exception()


def _live_log(level: str, message: str, **fields):
    """Write a structured, scrubbed live log entry for the UI."""
    try:
        entry = {
            "ts": datetime.datetime.now(datetime.timezone.utc)
            .isoformat()
            .replace(UTC_Z_SUFFIX, UTC_Z_REPLACEMENT),
            "ts_local": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "type": "live",
            "level": (level or "INFO").upper(),
            "message": str(message or ""),
        }
        if fields:
            entry.update(fields)
        _append_command_log(entry)
    except Exception:
        _swallow_exception()


def _write_live_log(level: str, message: str, **fields):
    """Backward-compatible alias for live log writes."""
    return _live_log(level, message, **fields)


def _canonicalize_pgp_public_key(pub: str) -> str:
    """Return a canonical form of an ASCII-armored PGP public key for comparisons."""
    if not isinstance(pub, str):
        pub = str(pub or "")
    pub = pub.replace("\r\n", "\n").replace("\r", "\n").strip()
    lines = []
    for ln in pub.split("\n"):
        s = ln.strip()
        if not s:
            continue
        lines.append(s)
    return "\n".join(lines)


def _sha256_hex(s: str) -> str:
    try:
        return hashlib.sha256((s or "").encode("utf-8", "ignore")).hexdigest()
    except Exception:
        return ""


def _github_sync_public_gpg_key(  # NOSONAR
    pat: str | None,
    public_key: str | None,
    key_id: str | None = None,
    check_only: bool = False,
    name: str | None = None,
) -> dict:
    """
    Best-effort:
      - GET /user/gpg_keys to see if the key already exists
      - (optional) POST /user/gpg_keys to add it if missing

    If check_only=True, it will ONLY check and will not add.

    Returns a dict with: ok, action (exists|missing|added|skipped|error), status, details.
    """
    pat = (pat or "").strip()
    public_key = (public_key or "").strip()
    name = (name or "").strip()

    if not pat or not public_key:
        return {"ok": True, "action": "skipped", "reason": "missing_pat_or_key"}

    api_base = "https://api.github.com"

    canon_hash = _sha256_hex(_canonicalize_pgp_public_key(public_key))
    key_id_norm = (key_id or "").strip().upper()

    # 1) List existing keys
    res = _github_api_do_request(
        f"{api_base}/user/gpg_keys", pat, method="GET", payload=None
    )
    if not res.get("ok"):
        return {
            "ok": False,
            "action": "error",
            "stage": "list",
            "status": res.get("status"),
            "details": _scrub_pat(res.get("body", "") or "", pat),
        }

    try:
        existing = json.loads(res.get("body") or "[]")
        if not isinstance(existing, list):
            existing = []
    except Exception:
        existing = []

    for it in existing:
        if not isinstance(it, dict):
            continue
        try:
            item_pub = (it.get("public_key") or it.get("publicKey") or "").strip()
        except Exception:
            item_pub = ""
        try:
            item_kid = (
                (it.get("key_id") or it.get("keyid") or it.get("keyId") or "")
                .strip()
                .upper()
            )
        except Exception:
            item_kid = ""

        item_hash = (
            _sha256_hex(_canonicalize_pgp_public_key(item_pub)) if item_pub else ""
        )

        if canon_hash and item_hash and canon_hash == item_hash:
            return {"ok": True, "action": "exists", "id": it.get("id"), "status": 200}
        if key_id_norm and item_kid and item_kid == key_id_norm:
            return {"ok": True, "action": "exists", "id": it.get("id"), "status": 200}

    # Not present
    if check_only:
        return {"ok": True, "action": "missing", "status": 404}

    # 2) Add key
    add_payload = {"armored_public_key": public_key}
    if name:
        add_payload["name"] = name
    add = _github_api_do_request(
        f"{api_base}/user/gpg_keys", pat, method="POST", payload=add_payload
    )

    if add.get("ok"):
        try:
            body = json.loads(add.get("body") or "{}")
        except Exception:
            body = {}
        return {
            "ok": True,
            "action": "added",
            "id": body.get("id"),
            "status": add.get("status"),
        }

    status = int(add.get("status") or 0) if add.get("status") is not None else 0
    body_txt = add.get("body") or ""

    # Duplicate / already exists cases
    if status == 422 and (
        "already" in body_txt.lower() or "exists" in body_txt.lower()
    ):
        return {"ok": True, "action": "exists", "status": status}

    return {
        "ok": False,
        "action": "error",
        "stage": "add",
        "status": add.get("status"),
        "details": _scrub_pat(body_txt, pat),
    }



# --- Wizard progress + repo automation helpers --------------------------------

# Tag format we support: V1.0.0 / v1.0.0 (SemVer)
_SEMVER_TAG_RE = re.compile(r"^[vV](\d+)\.(\d+)\.(\d+)$")

ONBOARDING_SESSION_KEYS = (
    "gitpush_repo",
    "environment",
    "env_locked",
    "repo_mode",
    "repo_iso3",
    "participant_code",
    "repo_env",
    "repo_created",
    "repo_message",
    "wizard_step1_done",
    "wizard_step2_done",
    "wizard_step3_done",
    "wizard_step4_done",
    "wizard_step5_done",
    "email_sent",
    "dn",
    "dn_country",
)


def _clear_onboarding_workspace() -> list[str]:
    errors: list[str] = []

    def _delete(target: Path, label: str) -> None:
        try:
            ok, _, msg = delete_session_tree(BASE, target, _swallow_exception)
            if not ok:
                errors.append(f"Failed to clear {label}: {msg}")
        except Exception as exc:
            errors.append(f"Failed to clear {label}: {exc}")

    for target, label in (
        (WORKSPACE_DIR, "workspace"),
        (TEMP_ROOT_DIR, "temporary workspace"),
        (BASE / "gnupg", "GPG home"),
        (BASE / "bin", "embedded runtime cache"),
    ):
        if target.exists():
            _delete(target, label)

    return errors


def _clear_legacy_gpg_dirs() -> list[str]:
    errors: list[str] = []

    def _onerror(func, path, exc_info):
        try:
            os.chmod(path, stat.S_IWRITE)
            func(path)
        except Exception:
            _swallow_exception()

    try:
        if os.name == "nt":
            for env_name in ("APPDATA", "LOCALAPPDATA"):
                root_dir = os.environ.get(env_name)
                if not root_dir:
                    continue
                wizard_dir = Path(root_dir) / "wizard_gpg"
                if wizard_dir.exists():
                    try:
                        shutil.rmtree(wizard_dir, onerror=_onerror)
                    except Exception as exc:
                        errors.append(f"Failed to clear legacy GPG cache: {exc}")
    except Exception as exc:
        errors.append(f"Failed to clear legacy GPG cache: {exc}")

    return errors


def _reset_onboarding_state() -> tuple[str, list[str]]:
    old_sid = session.get("sid")
    errors: list[str] = []

    try:
        _clear_session_secret_state(old_sid)
    except Exception:
        _swallow_exception()

    try:
        _clear_git_auth_cache()
    except Exception:
        _swallow_exception()

    errors.extend(_clear_onboarding_workspace())
    errors.extend(_clear_legacy_gpg_dirs())

    if old_sid:
        try:
            target = BASE / "signing_sessions" / str(old_sid)
            if target.exists():
                ok, _, msg = delete_session_tree(BASE, target, _swallow_exception)
                if not ok:
                    errors.append(f"Failed to clear signing state: {msg}")
        except Exception as exc:
            errors.append(f"Failed to clear signing state: {exc}")
        try:
            clear_signing_state(old_sid)
        except Exception:
            _swallow_exception()

    for key in ONBOARDING_SESSION_KEYS:
        session.pop(key, None)

    session.pop("guardian_locked", None)
    session["sid"] = _generate_session_id()
    session["last_activity"] = time.time()
    new_token = generate_csrf()
    session["_csrf"] = new_token
    return new_token, errors


def _wizard_state():
    # Step 1: Repository setup (existing or created)
    step1_done = bool(session.get("wizard_step1_done"))

    # Step 2: GPG key + local signing configured
    step2_done = bool(session.get("wizard_step2_done"))

    # Step 3 is complete once key material has been generated.
    step3_done = bool(session.get("wizard_step3_done"))

    # Step 4: Git push done
    step4_done = bool(session.get("wizard_step4_done"))

    # Step 5: Onboarding request drafted/sent
    step5_done = bool(session.get("wizard_step5_done"))

    return {
        "step1_done": step1_done,
        "step2_done": step2_done,
        "step3_done": step3_done,
        "step4_done": step4_done,
        "step5_done": step5_done,
        # extra context
        "repo": session.get("gitpush_repo", ""),
        "env": session.get("environment", ""),
        "env_locked": bool(session.get("env_locked")),
    }


def _first_incomplete_step():
    st = _wizard_state()
    if not st["step1_done"]:
        return 1
    if not st["step2_done"]:
        return 2
    if not st["step3_done"]:
        return 3
    if not st["step4_done"]:
        return 4
    if not st["step5_done"]:
        return 5
    return 5


def _guard_step(required_step: int):
    # Step 1: /repo
    # Step 2: /gpg (GPG key + local signing)
    # Step 3: /wizard (key material)
    # Step 4: /gitpush
    # Step 5: /onboarding-request
    st = _wizard_state()

    if required_step >= 2 and not st["step1_done"]:
        return redirect(url_for("navigation_routes.repo_setup"))
    if required_step >= 3 and not st["step2_done"]:
        return redirect(url_for("gpg_routes.gpg_page"))
    if required_step >= 4 and not st["step3_done"]:
        return redirect(url_for("navigation_routes.wizard"))
    if required_step >= 5 and not st["step4_done"]:
        return redirect(url_for("session_routes.gitpush_page"))
    return None


def _extract_remote_tags(ls_remote_output: str):
    tags = set()
    for line in (ls_remote_output or "").splitlines():
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        ref = parts[1]
        if not ref.startswith("refs/tags/"):
            continue
        t = ref[len("refs/tags/") :]
        if t.endswith("^{}"):
            t = t[:-3]
        if t:
            tags.add(t)
    return tags


def _next_semver_tag(existing_tags: set[str]):
    versions = []
    for t in existing_tags:
        m = _SEMVER_TAG_RE.match(t.strip())
        if not m:
            continue
        parsed_version = None
        try:
            parsed_version = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except Exception:
            _swallow_exception()
        if parsed_version is None:
            continue
        versions.append(parsed_version)
    if not versions:
        return "V1.0.0"
    maj, mi, pa = max(versions)
    return f"V{maj}.{mi}.{pa + 1}"


def _is_valid_env(env: str) -> bool:
    e = (env or "").strip().upper()
    return e in ("DEV", "UAT")


def _build_pat_remote(host: str, owner: str, repo: str) -> str:
    """Build a *clean* remote URL.

    Notes: keep remotes clean; auth is passed per-command.
    """
    safe_owner = urllib.parse.quote(owner, safe="")
    safe_repo = urllib.parse.quote(repo, safe="")
    safe_host = urllib.parse.quote(host, safe="")
    return f"https://{safe_host}/{safe_owner}/{safe_repo}.git"


def _git_basic_auth_header_for_pat(pat: str) -> str:
    """Return a git http.extraHeader value using GitHub's PAT format."""
    # GitHub accepts basic auth where username is 'x-access-token' and password is the PAT.
    token = base64.b64encode(f"x-access-token:{pat}".encode("utf-8")).decode("ascii")
    return f"AUTHORIZATION: basic {token}"


def _git_auth_cmd(git_bin: str, pat: str, args: list[str]) -> list[str]:
    """Attach PAT auth to a single git invocation (no persistence on disk)."""
    if not pat:
        return [git_bin] + list(args)
    hdr = _git_basic_auth_header_for_pat(pat)
    return [git_bin, "-c", f"http.extraHeader={hdr}"] + list(args)


def _git_nohooks_auth_cmd(git_bin: str, pat: str, args: list[str]) -> list[str]:
    """Git command with hooks isolation + PAT auth (no persistence)."""
    hooks_dir = _ensure_safe_git_hooks_dir()
    base_cmd = [git_bin, "-c", f"core.hooksPath={str(hooks_dir)}"] + list(args)
    if not pat:
        return base_cmd
    hdr = _git_basic_auth_header_for_pat(pat)
    return [git_bin, "-c", f"http.extraHeader={hdr}"] + base_cmd[1:]


def _compute_next_tag(repo_url: str, pat: str, git_bin: str) -> str:
    host, owner, repo = _parse_repo_url_strict(repo_url)

    # SSRF / exfiltration guard
    _require_allowed_git_host(host)

    remote = _build_pat_remote(host, owner, repo)
    p = rungit(
        _git_auth_cmd(git_bin, pat, ["ls-remote", "--tags", remote]), check=False
    )
    if p.returncode != 0:
        raw_err = (p.stderr or p.stdout or "").strip()
        raise RuntimeError(_scrub_pat(raw_err, pat) or "Failed to list remote tags")

    tags = _extract_remote_tags(p.stdout or "")
    # Always compute next from existing tags; if none -> V1.0.0
    next_tag = _next_semver_tag(tags)

    # Ensure uniqueness (avoid collisions due to race / weird tag set)
    norm = {t.lower() for t in tags}
    bump_guard = 0
    while next_tag.lower() in norm and bump_guard < 50:
        m = _SEMVER_TAG_RE.match(next_tag)
        if not m:
            break
        maj, mi, pa = int(m.group(1)), int(m.group(2)), int(m.group(3))
        next_tag = f"V{maj}.{mi}.{pa + 1}"
        bump_guard += 1
    return next_tag


# Sensitive markers to hide in error messages
_SENSITIVE_HINTS = [
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    "-----BEGIN PGP PRIVATE KEY",
    # Certificates are less sensitive, but we avoid dumping large blobs
    "-----BEGIN CERTIFICATE-----",
]


def _safe_error(e) -> str:
    """
    Return a sanitized error message safe to show to the user.
    - Hides large key/cert blobs.
    - Scrubs PAT using in-memory session secrets if present.
    """
    msg = str(e)
    for marker in _SENSITIVE_HINTS:
        if marker in msg:
            return "operation failed; see logs for details"

    # Scrub git PAT if present in in-memory secrets
    pat = _get_current_pat()
    if pat:
        msg = _scrub_pat(msg, pat)
    return msg


def _name(
    common=None, org=None, org_unit=None, country=None, state=None, locality=None
):
    # Build x509.Name preferring request DN via _dn(), no module globals.
    if common is None:
        common = _dn("CN")
    country = _dn("C", country)
    state = _dn("ST", state)
    locality = _dn("L", locality)
    org = _dn("O", org)
    org_unit = _dn("OU", org_unit)
    parts = []
    if country:
        parts.append(x509.NameAttribute(NameOID.COUNTRY_NAME, country))
    if state:
        parts.append(x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state))
    if locality:
        parts.append(x509.NameAttribute(NameOID.LOCALITY_NAME, locality))
    if org:
        parts.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    if org_unit:
        parts.append(
            x509.NameAttribute(
                NameOID.ORGANIZATIONAL_UNIT_NAME,
                org_unit,
            )
        )
    if common:
        parts.append(x509.NameAttribute(NameOID.COMMON_NAME, common))
    if not parts:
        raise ValueError("DN details missing. Please provide at least CN in Step 2.")
    return x509.Name(parts)


def _validity(days):
    nb = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    na = nb + datetime.timedelta(days=days)
    return nb, na


def _coerce_validity_days(value, default_days):
    """Return a safe integer certificate validity in days."""
    try:
        days = int(str(value).strip())
        if days > 0:
            return days
    except Exception:
        _swallow_exception()
    return int(default_days)


def _pem_privkey(key, password=None):
    # Prefer explicitly supplied password; otherwise use in-memory PEM passphrase.
    sess_pw = _get_pem_passphrase()
    pw = password if (password not in (None, "")) else sess_pw
    if isinstance(pw, str):
        pw = pw.strip()
    enc_algo = (
        serialization.NoEncryption()
        if not pw
        else serialization.BestAvailableEncryption(pw.encode())
    )
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc_algo,
    )


def _pem_cert(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def _load_pem_chain(pem_bytes):
    """Return list of x509 certs from a PEM blob with multiple certs."""
    certs = []
    rest = pem_bytes
    while True:
        try:
            cert = x509.load_pem_x509_certificate(rest)
            certs.append(cert)
            # strip first cert block
            marker = b"-----END CERTIFICATE-----"
            idx = rest.find(marker)
            if idx == -1:
                break
            rest = rest[idx + len(marker) :]
            # find start of next BEGIN
            bgn = rest.find(b"-----BEGIN CERTIFICATE-----")
            if bgn == -1:
                break
            rest = rest[bgn:]
        except Exception:
            break
    return certs


def issue_sca(org="Opsteam", cn="Opsteam SCA"):
    key = ec.generate_private_key(ec.SECP256R1())
    nb, na = _validity(4 * 365)
    b = (
        x509.CertificateBuilder()
        .subject_name(_name(cn, org=org, org_unit="Subordinate CA"))
        .issuer_name(_name(cn, org=org, org_unit="Subordinate CA"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
    )
    cert = b.sign(private_key=key, algorithm=hashes.SHA256())
    return key, cert


def issue_up(org="Opsteam", cn="NationX_TNP_UP", validity_days=365):
    key = ec.generate_private_key(ec.SECP256R1())
    nb, na = _validity(_coerce_validity_days(validity_days, 365))
    b = (
        x509.CertificateBuilder()
        .subject_name(_name(cn, org=org, org_unit="DGCOperations"))
        .issuer_name(_name(cn, org=org, org_unit="DGCOperations"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    cert = b.sign(private_key=key, algorithm=hashes.SHA256())
    return key, cert


def make_tls_csr(org="Opsteam", cn="NationX_TNP_TLS", use_rsa=False):
    if use_rsa:
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    else:
        key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(_name(cn, org=org, org_unit="DGCOperations"))
        .add_extension(BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            KeyUsage(
                digital_signature=True,
                key_encipherment=bool(use_rsa),
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
    )
    csr = builder.sign(key, hashes.SHA256())
    return key, csr


def self_signed_tls_dev(
    org="Opsteam", cn="NationX_TNP_TLS", use_rsa=False, validity_days=365
):
    # DEV shortcut: TLS acts as its own CA
    if use_rsa:
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    else:
        key = ec.generate_private_key(ec.SECP256R1())
    nb, na = _validity(_coerce_validity_days(validity_days, 365))
    b = (
        x509.CertificateBuilder()
        .subject_name(_name(cn, org=org, org_unit="DGCOperations"))
        .issuer_name(_name(cn, org=org, org_unit="DGCOperations"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            KeyUsage(
                digital_signature=True,
                key_encipherment=bool(use_rsa),
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
    )
    cert = b.sign(private_key=key, algorithm=hashes.SHA256())
    return key, cert


def _compute_file_hash(path: Path) -> str:
    """Compute SHA-256 hash of a file (used for integrity records)."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()


def _store_file_hash(path: Path) -> str:
    """
    Store SHA-256 hash alongside the file for integrity checking.

    We only call this for non-private certificate/CSR files,
    not for private keys.
    """
    digest = _compute_file_hash(path)
    hash_file = path.with_suffix(path.suffix + ".sha256")
    try:
        hash_file.write_text(digest, encoding="utf-8")
        os.chmod(hash_file, 0o600)
    except Exception:
        _swallow_exception()
    return digest


def _verify_file_integrity(path: Path):
    """
    Verify file integrity (based on .sha256 file if present).
    Returns (ok: bool, message: str).
    """
    if not path.exists():
        return False, "file missing"

    hash_file = path.with_suffix(path.suffix + ".sha256")
    if not hash_file.exists():
        return False, "no integrity hash found"

    try:
        stored = hash_file.read_text(encoding="utf-8").strip()
        current = _compute_file_hash(path)
    except Exception as e:
        return False, f"error computing hash: {e}"

    if stored != current:
        return False, "hash mismatch (file modified)"
    return True, "ok"


def _write(path: Path, data: bytes, is_private=False):
    """Secure write with 0o600 for secrets; store integrity hash for public cert/CSR."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    mode = 0o600 if is_private else 0o644
    try:
        os.chmod(path, mode)
    except Exception:
        _swallow_exception()

    # : file integrity hashes for public cert/CSR material
    if not is_private and path.suffix.lower() in {".pem", ".csr"}:
        try:
            _store_file_hash(path)
        except Exception:
            _swallow_exception()

    return str(path)


@application.before_request
def generate_nonce():
    """CSP nonce for inline scripts."""
    g.nonce = base64.b64encode(os.urandom(16)).decode("utf-8")


@application.before_request
def assign_request_id():
    """Assign or normalize a request id for diagnostics and log correlation."""
    g.request_id = _coerce_request_id(request.headers.get("X-Request-ID"))


@application.before_request
def enforce_loopback_and_origin():
    """Loopback-only + host/origin validation for the local desktop runtime."""
    if request.remote_addr not in ("127.0.0.1", "::1", None):
        return jsonify(ok=False, error="Local access only"), 403

    host = (request.host or "").split(":", 1)[0]
    if not _is_trusted_local_host(host):
        return jsonify(ok=False, error="Access Denied: Untrusted Host header"), 403

    origin = request.headers.get("Origin")
    referer = request.headers.get("Referer")

    def _is_trusted(url: str | None) -> bool:
        if not url or url == "null":
            return True
        if url.startswith(("file://", "app://", "capacitor://", "chrome-extension://")):
            return False
        try:
            parsed = urllib.parse.urlsplit(url)
        except Exception:
            return False
        return _is_trusted_local_host(parsed.hostname)

    # If either Origin or Referer is clearly untrusted, block it.
    if not _is_trusted(origin) or not _is_trusted(referer):
        if request.path != "/__shutdown__":
            return (
                jsonify(ok=False, error="Access Denied: Untrusted Origin/Referer"),
                403,
            )

    # Skip further checks for shutdown endpoint – it has its own token.
    if request.path == "/__shutdown__":
        return
    
    # Mark request as trusted loopback for CSRF handling
    g.is_loopback_csrf_context = True


@application.before_request
def handle_loopback_csrf():
    """
    Handle CSRF validation for loopback HTTPS context.
    
    For trusted loopback requests (enforced by enforce_loopback_and_origin),
    we validate CSRF tokens strictly while allowing missing Referer headers
    (which is expected for self-signed HTTPS certs in Electron desktop apps).
    
    Token validation itself is ALWAYS strict - cryptographic verification required.
    """
    # Only apply to state-changing requests
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return
    
    # Only apply to loopback context
    if not getattr(g, "is_loopback_csrf_context", False):
        return
    
    # For loopback requests, manually validate CSRF token
    # This allows Electron clients with missing Referer headers to work
    # while still validating token cryptographic integrity strictly
    try:
        token = None
        
        # Try X-CSRFToken header first (Electron typically uses this)
        if "X-CSRFToken" in request.headers:
            token = request.headers.get("X-CSRFToken")
        elif "X-CSRF-Token" in request.headers:
            token = request.headers.get("X-CSRF-Token")
        
        # Try form data (for traditional form POSTs)
        if not token and request.method in ("POST", "PUT", "PATCH"):
            token = request.form.get("csrf_token")
        
        # Try JSON body (for AJAX/JSON requests)
        if not token and request.is_json:
            try:
                json_data = request.get_json(force=True, silent=True) or {}
                token = json_data.get("csrf_token")
            except Exception:
                pass
        
        # If we found a token, validate it strictly (cryptographically)
        if token:
            validate_csrf(token)
            # Mark as validated so ProductionLoopbackCSRFProtect will skip its checks
            g.csrf_valid = True
        else:
            # No token found in any expected location - will fail in ProductionLoopbackCSRFProtect
            pass
    except CSRFError:
        # Cryptographic validation failed - let the error propagate
        # It will be caught by Flask-WTF's error handler
        raise
    except Exception:
        # Any other exception during token extraction - let CSRFProtect handle it normally
        pass


@application.before_request
def guardian_attestation_gate():
    """Require Electron guardian token for sensitive requests."""
    try:
        resp = enforce_guardian_attestation()
        if resp is not None:
            # Only reached on failure – log as an intrusion but keep
            # the response generic so we do not leak enforcement details.
            try:
                SecurityEvent.intrusion(
                    "guardian_attestation_failed",
                    {"method": request.method, "path": request.path},
                )
            except Exception:
                _swallow_exception()
            return resp
    except Exception:
        # If the guard itself errors, fail closed for state-changing methods.
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            try:
                SecurityEvent.intrusion(
                    "guardian_attestation_error",
                    {"method": request.method, "path": request.path},
                )
            except Exception:
                _swallow_exception()
            return (
                jsonify(
                    ok=False,
                    error="Access Denied: Guardian enforcement error",
                ),
                403,
            )


@application.before_request
def bootstrap_ui_session():
    """Create a session for normal HTML page loads, not direct API access."""
    try:
        if request.method != "GET":
            return None

        path = request.path or ""
        if (
            path.startswith(API_PREFIX)
            or path.startswith(STATIC_PREFIX)
            or path in ("/healthz", "/version", "/csrf-token", "/__guardian/status")
        ):
            return None

        if not session.get("sid"):
            _session_dir()
    except Exception:
        _swallow_exception()
    return None


@application.before_request
def enforce_session_lifecycle():  # NOSONAR
    """
    Enforce idle and absolute session timeouts for all non-static requests.
    """
    # Skip static assets outright
    if request.path.startswith(STATIC_PREFIX):
        return

    # Health endpoint should always be callable but does not need a session
    if request.endpoint in ("_healthz", "system_routes.healthz"):
        return

    now = time.time()
    sid = session.get("sid")
    created_at = session.get("created_at")
    last_activity = session.get("last_activity")

    # Initialize creation time for a new session
    if not created_at:
        session["created_at"] = now

    # Idle timeout
    if last_activity and SESSION_IDLE_TIMEOUT:
        if now - last_activity > SESSION_IDLE_TIMEOUT:
            logger.info("Session idle timeout for sid=%s", sid)
            _clear_session_secret_state(sid)
            session.clear()
            if request.is_json or (request.path or "").startswith(API_PREFIX):
                return jsonify(ok=False, error="Session expired due to inactivity"), 401
            try:
                from flask import redirect, url_for

                return redirect(url_for("navigation_routes.home"))
            except Exception:
                return SESSION_EXPIRED_TEXT, 401

    # Absolute lifetime timeout
    if created_at and SESSION_MAX_LIFETIME:
        if now - created_at > SESSION_MAX_LIFETIME:
            logger.info("Session absolute timeout for sid=%s", sid)
            _clear_session_secret_state(sid)
            session.clear()
            if request.is_json or (request.path or "").startswith(API_PREFIX):
                return jsonify(ok=False, error=SESSION_EXPIRED_TEXT), 401
            try:
                from flask import redirect, url_for

                return redirect(url_for("navigation_routes.home"))
            except Exception:
                return SESSION_EXPIRED_TEXT, 401

    # Update last activity timestamp
    session["last_activity"] = now


@application.before_request
def activity_monitor():
    """Track basic request activity for the risk gate."""
    try:
        if request.path.startswith(STATIC_PREFIX):
            return
        _track_activity("request")

        path_lower = (request.path or "").lower()
        suspicious_patterns = [
            "../",
            "..\\",
            "/etc/",
            "/proc/",
            "<script",
            JAVASCRIPT_PREFIX,
        ]
        if any(pat in path_lower for pat in suspicious_patterns):
            _track_activity("suspicious")
    except Exception:
        _swallow_exception()


@application.before_request
def guardian_risk_gate():
    """Simple risk score gate for sensitive endpoints."""
    try:
        # Skip static endpoints
        if request.path.startswith(STATIC_PREFIX):
            return

        ip = request.remote_addr or "unknown"
        score, reasons = _compute_risk(ip)
        g.guardian_risk_score = score
        g.guardian_risk_reasons = reasons

        # Soft warning signal (for logs/telemetry)
        if score >= RISK_WARN_THRESHOLD:
            try:
                SecurityEvent.intrusion(
                    "guardian_risk_warning",
                    {"ip": ip, "score": score, "reasons": reasons},
                )
            except Exception:
                _swallow_exception()

        # Hard lock for sensitive state-changing operations
        if score >= RISK_LOCK_THRESHOLD and request.method in _STATE_CHANGING_METHODS:
            if request.path.startswith(SENSITIVE_PATH_PREFIXES):
                # Mark session-level lock so UI can react if you choose to show it
                session["guardian_locked"] = True
                try:
                    SecurityEvent.intrusion(
                        "guardian_risk_lock",
                        {
                            "ip": ip,
                            "score": score,
                            "reasons": reasons,
                            "path": request.path,
                        },
                    )
                except Exception:
                    _swallow_exception()
                return (
                    jsonify(
                        ok=False,
                        error="Guardian lock: suspicious activity detected.",
                        score=score,
                        reasons=reasons,
                    ),
                    429,
                )
    except Exception:
        # Never break normal flow because of the guardian
        _swallow_exception()


@application.after_request
def track_error_responses(response):
    """Count error responses for anomaly tracking."""
    try:
        if response.status_code >= 400:
            _track_activity("error")
    except Exception:
        _swallow_exception()
    return response


@application.after_request
def add_security_headers(response):
    """Baseline security headers."""
    request_id = _current_request_id()
    if request_id:
        response.headers.setdefault("X-Request-ID", request_id)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"

    # CSP
    nonce = getattr(g, "nonce", "")
    if nonce:
        csp = (
            f"default-src 'self'; "
            f"script-src 'self' 'nonce-{nonce}'; "
            f"style-src 'self' 'unsafe-inline'; "
            f"img-src 'self' data:; "
            f"object-src 'none'; "
            f"base-uri 'self'; "
            f"frame-ancestors 'none'; "
            f"form-action 'self';"
        ).strip()
        response.headers["Content-Security-Policy"] = re.sub(r"\s{2,}", " ", csp)

    _resp_host = (request.host or "").split(":", 1)[0]
    _loopback_resp = request.remote_addr in ("127.0.0.1", "::1", None) and _is_trusted_local_host(_resp_host)
    response.headers.setdefault("Referrer-Policy", "same-origin" if _loopback_resp else "no-referrer")
    response.headers.setdefault("Access-Control-Allow-Origin", "null")
    response.headers.setdefault("Access-Control-Allow-Credentials", "false")
    response.headers.setdefault("Access-Control-Allow-Methods", "GET, POST")
    response.headers.setdefault("Access-Control-Max-Age", "0")
    response.headers.setdefault("Vary", "Origin")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=(), usb=()"
    )
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Embedder-Policy", "require-corp")
    response.headers.setdefault("Origin-Agent-Cluster", "?1")
    response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
    if request.is_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

    # Cache control – this is a security-sensitive app, so default to no-store.
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("Pragma", "no-cache")
    response.headers.setdefault("Expires", "0")

    return response


def _ensure_csrf():
    """Ensure a CSRF token exists and stays in sync with Flask-WTF."""
    tok = generate_csrf()
    # Mirror into legacy session key used by some JS helpers
    session["_csrf"] = tok
    return tok


# --- GLOBAL CONTEXT PROCESSOR ---
# This ensures {{ csrf }} is available in ALL templates (blueprints, dsc, etc.)
@application.context_processor
def inject_csrf():
    return {"csrf": _ensure_csrf()}


@application.errorhandler(CSRFError)
def handle_csrf_error(e):
    """
    Central CSRF error handler: logs security event + marks anomaly.
    """
    try:
        _track_activity("csrf_fail")
    except Exception:
        _swallow_exception()
    try:
        SecurityEvent.csrf_failure(str(e))
    except Exception:
        _swallow_exception()

    if not getattr(g, "request_id", None):
        g.request_id = _coerce_request_id(request.headers.get("X-Request-ID"))

    if request.is_json or request.path.startswith(API_PREFIX):
        return error_json("CSRF validation failed", status=400, code="csrf_failed")
    msg = "CSRF validation failed"
    request_id = _current_request_id()
    if request_id:
        msg = f"{msg} (Request ID: {request_id})"
    return msg, 400


# Routes: core navigation


def _proxy_test_github():
    opener, pinfo = _build_url_opener(DEFAULT_TLS_CLIENT_CONTEXT)
    url = "https://api.github.com/rate_limit"
    req = urllib.request.Request(url, method="GET")
    req.add_header("Accept", GITHUB_ACCEPT)
    req.add_header("User-Agent", "who-onboarding-wizard/1.0")
    try:
        with opener.open(req, timeout=20) as resp:  # nosec B310
            return {
                "ok": True,
                "status": int(getattr(resp, "status", 200) or 200),
                "proxy": _proxy_label(pinfo),
            }
    except urllib.error.HTTPError as e:  # type: ignore[attr-defined]
        return {
            "ok": False,
            "status": int(getattr(e, "code", 0) or 0),
            "proxy": _proxy_label(pinfo),
            "error": str(e),
        }
    except Exception as e:
        return {
            "ok": False,
            "status": None,
            "proxy": _proxy_label(pinfo),
            "error": str(e),
        }


def _proxy_test_trust():  # NOSONAR
    # Use selected env if available; default DEV.
    env = (session.get("environment") or "DEV").strip().upper()
    try:
        base = _trust_base_url(env)
    except Exception:
        base = _trust_base_url("DEV")
    url = base.rstrip("/") + "/"

    host = urllib.parse.urlsplit(url).hostname or ""
    dns_info = ""
    try:
        addrs = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
        ips = sorted({str(a[4][0]) for a in addrs if a and a[4] and a[4][0]})
        dns_info = "OK " + (", ".join(ips[:6]) if ips else "")
    except Exception as e:
        dns_info = "FAIL " + str(e)

    opener, pinfo = _build_url_opener(DEFAULT_TLS_CLIENT_CONTEXT)
    req = urllib.request.Request(url, method="GET")
    try:
        with opener.open(req, timeout=15) as resp:  # nosec B310
            return {
                "ok": True,
                "status": int(getattr(resp, "status", 200) or 200),
                "host": host,
                "dns": dns_info,
                "proxy": _proxy_label(pinfo),
            }
    except urllib.error.HTTPError as e:  # type: ignore[attr-defined]
        # HTTPError still means connectivity works (status code present)
        return {
            "ok": True,
            "status": int(getattr(e, "code", 0) or 0),
            "host": host,
            "dns": dns_info,
            "proxy": _proxy_label(pinfo),
            "error": str(e),
        }
    except Exception as e:
        msg = str(e)
        up = msg.upper()

        # Many WHO trust endpoints are protected by mutual TLS (mTLS) and will
        # reject connections without a client certificate. That is not a proxy/
        # network misconfiguration. Some corporate Windows environments also
        # abort the TLS handshake early (endpoint security / SSL inspection),
        # resulting in WinError 10053/10054 instead of a clean TLS alert.
        #
        # For the *connectivity test* page we classify these as:
        #   "Reachable, mTLS required" (expected)
        mtls_like = False
        try:
            if isinstance(e, ssl.SSLError) and (
                "CERTIFICATE_REQUIRED" in up
                or "ALERT CERTIFICATE REQUIRED" in up
                or "TLSV13_ALERT_CERTIFICATE_REQUIRED" in up
                or "HANDSHAKE FAILURE" in up
            ):
                mtls_like = True
        except Exception:
            _swallow_exception()

        # Windows / corporate security abort patterns
        if (
            mtls_like
            or "WINERROR 10053" in up
            or ("10053" in up and "ABORT" in up)
            or "WINERROR 10054" in up
            or ("10054" in up and ("RESET" in up or "CONNECTION" in up))
            or "ECONNRESET" in up
            or "CONNECTION RESET" in up
            or "CONNECTION WAS ABORTED" in up
        ):
            return {
                "ok": True,
                "status": None,
                "host": host,
                "dns": dns_info,
                "proxy": _proxy_label(pinfo),
                "mtls": "required",
                "note": (
                    "Reachable. Server requires a client certificate (mTLS). "
                    "This is expected. Upload TLS PEM + TLS KEY during the DSC status check step. "
                    "If DSC status check still fails after uploading cert, ask IT to bypass SSL inspection/endpoint security for this host."
                ),
                "detail": msg,
            }

        return {
            "ok": False,
            "status": None,
            "host": host,
            "dns": dns_info,
            "proxy": _proxy_label(pinfo),
            "error": msg,
        }


def api_wizard_status():
    """Return the current wizard completion state.

    IMPORTANT:
    - Steps must be completed sequentially.
    - Step 2 (GPG) is considered complete only after the user checks GitHub status
      and the key is confirmed present on GitHub (exists/added).
    """
    # Prefer session flags but also infer from durable artifacts when available.
    st = _wizard_state()

    # Infer Step 2 (GPG) ONLY from GitHub GPG status stored in the session's GPG/result.json.
    # This prevents users from skipping GitHub check/add.
    try:
        w = _session_dir()
        gpg_res = w / "GPG" / RESULT_JSON
        if gpg_res.exists():
            data = json.loads(
                gpg_res.read_text(encoding="utf-8", errors="ignore") or "{}"
            )
            gg = data.get("github_gpg") or {}
            action = (gg.get("action") or "").strip()
            ok = bool(gg.get("ok"))

            if ok and action in ("exists", "added"):
                st["step2_done"] = True
                session["wizard_step2_done"] = True
            else:
                # If we have a GPG key but no GitHub confirmation yet, Step 2 is NOT done.
                st["step2_done"] = False
                session["wizard_step2_done"] = False
    except Exception:
        _swallow_exception()

    # Infer Step 3 (key material) from manifest.json if present
    try:
        w = _session_dir()
        if (w / MANIFEST_JSON).exists():
            st["step3_done"] = True
            session["wizard_step3_done"] = True
    except Exception:
        _swallow_exception()

    return ok_json(state=st, first_incomplete=_first_incomplete_step())


def api_wizard_set_env():
    _require_csrf_header()
    data = request.get_json(force=True, silent=False) or {}
    env = (data.get("env") or "").strip().upper()
    if not is_valid_environment(env):
        return error_json("Environment must be DEV or UAT.")
    # Only allow setting if not locked by repo name
    if session.get("env_locked"):
        return ok_json(env=session.get("environment", ""), locked=True)
    session["environment"] = env
    return ok_json(env=env, locked=False)


def api_github_whoami():
    _require_csrf_header()
    allowed, msg = _check_rate_limit("github_whoami", max_requests=10, window=300)
    if not allowed:
        return error_json(msg, status=429)
    data = request.get_json(force=True, silent=False) or {}
    pat = _resolve_session_git_pat(data.get("pat"), create=True)
    try:
        if not pat:
            _write_live_log("ERROR", "Repository creation blocked", purpose="Step 1 repository setup", status="FAILED", output=GITHUB_ACCESS_REQUIRED_ERROR)
            return error_json(GITHUB_ACCESS_REQUIRED_ERROR)
        url = GITHUB_USER_API_URL
        res = _github_api_do_request(url, pat, method="GET", payload=None)
        if not res.get("ok"):
            return error_json(
                "Failed to query GitHub user.", details=_scrub_pat(res.get("body", ""), pat)
            )
        try:
            body = json.loads(res.get("body") or "{}")
            login = (body.get("login") or "").strip()
        except Exception:
            login = ""
        if not login:
            return error_json("Could not determine GitHub username from PAT.")
        return ok_json(username=login)
    finally:
        _clear_git_auth_cache()


def api_repo_create():  # NOSONAR
    _require_csrf_header()
    _write_live_log("INFO", "Repository step started", purpose="Step 1 repository setup", status="RUNNING")
    allowed, msg = _check_rate_limit("repo_create", max_requests=5, window=300)
    if not allowed:
        return error_json(msg, status=429)
    data = request.get_json(force=True, silent=False) or {}

    env = (data.get("env") or "").strip().upper()
    iso3 = clean_iso3(data.get("iso3"))
    pat = _resolve_session_git_pat(data.get("pat"), create=True)

    try:
        if not _is_valid_env(env):
            _write_live_log("ERROR", "Repository creation validation failed", purpose="Step 1 repository setup", status="FAILED", output="Environment must be DEV or UAT.")
            return error_json("Environment must be DEV or UAT.")
        iso3_ok, iso3_msg = validate_iso3(iso3)
        if not iso3_ok:
            _write_live_log("ERROR", "Repository creation validation failed", purpose="Step 1 repository setup", status="FAILED", output=iso3_msg)
            return error_json(iso3_msg)
        if not pat:
            return error_json(GITHUB_ACCESS_REQUIRED_ERROR)

        who = _github_api_do_request(GITHUB_USER_API_URL, pat, method="GET")
        if not who.get("ok"):
            return error_json(
                "Failed to query GitHub user.", details=_scrub_pat(who.get("body", ""), pat)
            )

        try:
            who_body = json.loads(who.get("body") or "{}")
            login = (who_body.get("login") or "").strip()
        except Exception:
            login = ""

        if not login:
            return error_json("Could not determine GitHub username from PAT.")

        repo_name = f"tng-participant-{env}-{iso3}"
        repo_url = f"https://github.com/{login}/{repo_name}.git"

        check_url = f"https://api.github.com/repos/{login}/{repo_name}"
        chk = _github_api_do_request(check_url, pat, method="GET", payload=None)

        if chk.get("ok") and int(chk.get("status") or 0) == 200:
            session["gitpush_repo"] = repo_url
            session["environment"] = env
            session["env_locked"] = True
            session["repo_mode"] = "new"
            session["repo_iso3"] = iso3
            session["participant_code"] = iso3
            session["repo_env"] = env
            session["repo_created"] = False
            session["repo_message"] = ALREADY_REPO_EXISTED_MESSAGE
            session["wizard_step1_done"] = True
            _write_live_log("SUCCESS", "Repository already exists and was selected", purpose="Step 1 repository setup", status="SUCCESS", output=repo_url)
            _write_live_log("SUCCESS", "Repository already exists and was selected", purpose="Step 1 repository setup", status="SUCCESS", output=repo_url)
            return ok_json(
                repo_url=repo_url, created=False, message=ALREADY_REPO_EXISTED_MESSAGE
            )

        if int(chk.get("status") or 0) not in (0, 404):
            return error_json(
                "Failed to check repository existence.",
                details=_scrub_pat(chk.get("body", "") or "", pat),
            )

        create_payload = {
            "name": repo_name,
            "private": True,
            "auto_init": False,
            "description": f"TNG participant onboarding repository ({env})",
        }

        created = _github_api_do_request(
            GITHUB_USER_API_URL + "/repos", pat, method="POST", payload=create_payload
        )

        if not created.get("ok"):
            status = int(created.get("status") or 0)
            body = created.get("body") or ""
            if status == 422 and "name already exists" in body.lower():
                session["gitpush_repo"] = repo_url
                session["environment"] = env
                session["env_locked"] = True
                session["repo_mode"] = "new"
                session["repo_iso3"] = iso3
                session["participant_code"] = iso3
                session["repo_env"] = env
                session["repo_created"] = False
                session["repo_message"] = ALREADY_REPO_EXISTED_MESSAGE
                session["wizard_step1_done"] = True
                return ok_json(
                    repo_url=repo_url, created=False, message=ALREADY_REPO_EXISTED_MESSAGE
                )
            _write_live_log("ERROR", "Repository creation failed", purpose="Step 1 repository setup", status="FAILED", output=_scrub_pat(body, pat)[:250])
            return error_json("Failed to create repository.", details=_scrub_pat(body, pat))

        session["gitpush_repo"] = repo_url
        session["environment"] = env
        session["env_locked"] = True
        session["repo_mode"] = "new"
        session["repo_iso3"] = iso3
        session["participant_code"] = iso3
        session["repo_env"] = env
        session["repo_created"] = True
        session["repo_message"] = DEFAULT_CREATED_SUCCESS_MESSAGE
        session["wizard_step1_done"] = True
        _write_live_log("SUCCESS", "Private repository created", purpose="Step 1 repository setup", status="SUCCESS", output=repo_url)
        return ok_json(
            repo_url=repo_url, created=True, message=DEFAULT_CREATED_SUCCESS_MESSAGE
        )
    finally:
        _clear_git_auth_cache()


def api_repo_set():
    _require_csrf_header()
    _write_live_log("INFO", "Validating existing repository", purpose="Step 1 repository setup", status="RUNNING")
    allowed, msg = _check_rate_limit("repo_set", max_requests=20, window=300)
    if not allowed:
        return error_json(msg, status=429)
    data = request.get_json(force=True, silent=False) or {}
    repo_url = (data.get("repo_url") or "").strip()
    mode = (data.get("mode") or "existing").strip().lower()

    if not is_valid_github_clone_url(repo_url):
        _write_live_log("ERROR", "Repository URL validation failed", purpose="Step 1 repository setup", status="FAILED", output="Repository URL must be a valid GitHub HTTPS clone URL ending with .git.")
        return error_json(
            "Repository URL must be a valid GitHub HTTPS clone URL ending with .git."
        )

    host, owner, repo = _parse_repo_url(repo_url)
    if not host or not owner or not repo or not is_github_host(host):
        _write_live_log("ERROR", "Repository host validation failed", purpose="Step 1 repository setup", status="FAILED", output="Repository URL must be a GitHub HTTPS URL.")
        return error_json("Repository URL must be a GitHub HTTPS URL.")

    # Detect environment if repo name contains DEV/UAT token (optional).
    env = detect_environment_from_repo_name(repo)
    participant_code = clean_iso3(_infer_country_code_from_repo_url(repo_url))

    session["gitpush_repo"] = repo_url
    session["repo_mode"] = mode
    session["repo_iso3"] = participant_code
    session["participant_code"] = participant_code

    if env:
        session["environment"] = env
        session["env_locked"] = True
    else:
        # Environment not encoded in repo name; let user choose later in Key material step.
        session["environment"] = session.get("environment", "")
        session["env_locked"] = False

    session["wizard_step1_done"] = True
    detected_note = env if env else "No environment detected from repository name"
    _write_live_log("SUCCESS", "Existing repository saved", purpose="Step 1 repository setup", status="SUCCESS", output=f"{repo_url} | {detected_note}")
    return ok_json(env=env, env_detected=bool(env))


def api_git_next_tag():  # NOSONAR
    _require_csrf_header()
    allowed, msg = _check_rate_limit("git_next_tag", max_requests=10, window=300)
    if not allowed:
        return error_json(msg, status=429)
    data = request.get_json(force=True, silent=False) or {}
    repo_url = (data.get("repo") or "").strip()
    pat = _resolve_session_git_pat(data.get("pat"), create=True)

    try:
        if not repo_url:
            return jsonify(ok=False, error="Repository URL is required."), 400
        if not pat:
            return jsonify(ok=False, error=GITHUB_ACCESS_REQUIRED_ERROR), 400

        git_bin = _detect_git()

        host, owner, repo = _parse_repo_url_strict(repo_url)

        _require_allowed_git_host(host)

        remote = _build_pat_remote(host, owner, repo)
        p = rungit(
            _git_auth_cmd(git_bin, pat, ["ls-remote", "--tags", remote]), check=False
        )
        if p.returncode != 0:
            raw_err = (p.stderr or p.stdout or "").strip()
            raise RuntimeError(_scrub_pat(raw_err, pat) or "Failed to list remote tags")

        tags = _extract_remote_tags(p.stdout or "")

        # Latest semantic tag (if any)
        versions = []
        for t in tags:
            m = _SEMVER_TAG_RE.match(t)
            if not m:
                continue
            versions.append((int(m.group(1)), int(m.group(2)), int(m.group(3))))
        latest_tag = ""
        if versions:
            maj, mi, pa = max(versions)
            latest_tag = f"V{maj}.{mi}.{pa}"

        # Next semantic tag (if none -> V1.0.0), with uniqueness guard
        next_tag = _next_semver_tag(tags)
        norm = {t.lower() for t in tags}
        bump_guard = 0
        while next_tag.lower() in norm and bump_guard < 50:
            m = _SEMVER_TAG_RE.match(next_tag)
            if not m:
                break
            maj, mi, pa = int(m.group(1)), int(m.group(2)), int(m.group(3))
            next_tag = f"V{maj}.{mi}.{pa + 1}"
            bump_guard += 1

        return jsonify(ok=True, latest_tag=latest_tag, next_tag=next_tag, tag=next_tag)
    except Exception as e:
        return (
            jsonify(
                ok=False,
                error="Failed to compute next tag.",
                details=_scrub_pat(_safe_error(e), pat),
            ),
            400,
        )


def _infer_country_code_from_repo_url(repo_url: str) -> str:
    return _infer_country_code_from_repo_url_service(repo_url)


def _make_key(key_type):
    """Create a private key for the supported self-signed DEV/UAT flows."""
    kt = (key_type or "").upper()
    if "RSA-4096" in kt:
        return rsa.generate_private_key(public_exponent=65537, key_size=4096)
    if "RSA-3072" in kt:
        return rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return ec.generate_private_key(ec.SECP256R1())


def _issue_ca(
    common,
    org="Opsteam",
    key_type=None,
    path_length: int | None = 0,
    validity_days=4 * 365,
):
    """Issue a self-signed CA certificate for the simplified Application C flow."""
    key = _make_key(key_type or "EC-prime256v1")
    nb, na = _validity(_coerce_validity_days(validity_days, 4 * 365))
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(common, org=org, org_unit="Certificate Authority"))
        .issuer_name(_name(common, org=org, org_unit="Certificate Authority"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(
            BasicConstraints(ca=True, path_length=path_length), critical=True
        )
        .add_extension(
            KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
            critical=False,
        )
        .sign(private_key=key, algorithm=hashes.SHA256())
    )
    return key, cert, None


def _issue_leaf(
    common,
    org="Opsteam",
    ekus=None,
    use_rsa=False,
    add_kcs=False,
    key_type=None,
    validity_days=365,
):
    """Issue a self-signed leaf certificate for TLS/UP in DEV/UAT."""
    effective_key_type = key_type or ("RSA-3072" if use_rsa else "EC-prime256v1")
    key = _make_key(effective_key_type)
    nb, na = _validity(_coerce_validity_days(validity_days, 365))
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(common, org=org, org_unit="DGCOperations"))
        .issuer_name(_name(common, org=org, org_unit="DGCOperations"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            KeyUsage(
                digital_signature=True,
                key_encipherment=("RSA" in effective_key_type.upper()),
                content_commitment=False,
                data_encipherment=False,
                key_agreement="RSA" not in effective_key_type.upper(),
                key_cert_sign=add_kcs,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
            critical=False,
        )
    )
    if ekus:
        builder = builder.add_extension(ExtendedKeyUsage(ekus), critical=False)
    cert = builder.sign(private_key=key, algorithm=hashes.SHA256())
    return key, cert, None


def _onboarding_rel(domain: str, name: str):
    """Return relative onboarding path for a given cert name."""
    n = (name or "").upper()
    if n == "SCA":
        return f"onboarding/{domain}/SCA/SCA.pem"
    if n == "TLS":
        return f"onboarding/{domain}/TLS/TLS.pem"
    if n == "CA":
        return f"onboarding/{domain}/TLS/CA.pem"
    if n == "UP":
        return f"onboarding/{domain}/UP/UP.pem"
    return None


def _validate_dn_fields(dn_ctx: dict) -> list[str]:
    """
    Performs validation on DN inputs.
    - Country (C): exactly two uppercase letters (e.g. IN, DE).
    - Other fields (O, ST, L, CN, OU): allow broad characters but
      block anything that looks like HTML/script (<, >, <script>).
    Returns a list of error strings, or an empty list if valid.
    """
    errors: list[str] = []

    # C (Country Name): Exactly 2 uppercase letters
    c = (dn_ctx.get("C") or "").strip()
    if not re.fullmatch(r"^[A-Z]{2}$", c):
        errors.append(
            "Country (C) must be exactly two uppercase letters (e.g. IN, DE)."
        )

    # Pattern to detect script-ish substrings
    script_pattern = re.compile(r"(?i)<\s*script")

    # Mandatory fields: O, ST, L, CN
    for key, name in [
        ("O", "Organization"),
        ("ST", "State"),
        ("L", "Locality"),
        ("CN", "Common Name"),
    ]:
        value = (dn_ctx.get(key) or "").strip()
        if not value:
            errors.append(f"{name} ({key}) cannot be empty.")
            continue
        if "<" in value or ">" in value or script_pattern.search(value):
            errors.append(f"{name} ({key}) cannot contain HTML or script tags.")

    # OU optional, same safety rules if present
    ou = (dn_ctx.get("OU") or "").strip()
    if ou and ("<" in ou or ">" in ou or script_pattern.search(ou)):
        errors.append("Organizational Unit (OU) cannot contain HTML or script tags.")

    return errors


def _normalize_self_signed_cert_rows(rows):
    """Keep only supported self-signed certificate rows for DEV/UAT."""
    allowed = {"SCA", "TLS", "UP"}
    normalized = []
    for row in rows or []:
        cert_name = str((row or {}).get("certificate") or "").upper().strip()
        if cert_name not in allowed:
            continue
        item = dict(row or {})
        item["certificate"] = cert_name
        item["signed_by"] = "SelfSigned"
        for key in (
            "signerPem",
            "signer_pem",
            "signerKey",
            "signer_key",
            "signerKeyPass",
            "signer_key_pass",
        ):
            item.pop(key, None)
        normalized.append(item)
    return normalized


def generate_selected(w, env, domain, dn, rows, include_chain_files=False):  # NOSONAR
    results = []
    onboarding_files = []

    def write(name, key=None, cert=None, csr=None, chain=None):
        if key is not None:
            # SECURE: Mark as private so it gets 0o600 permissions
            _write(w / f"{name}.key", _pem_privkey(key), is_private=True)
        if cert is not None:
            _write(w / f"{name}.pem", _pem_cert(cert))
        if csr is not None:
            _write(w / f"{name}.csr", csr.public_bytes(serialization.Encoding.PEM))
        if include_chain_files and chain is not None:
            _write(w / f"{name}-chain.pem", chain)
        # Add to onboarding only PEMs
        if cert is not None:
            rel = _onboarding_rel(domain, name)
            if rel:
                onboarding_files.append((rel, w / f"{name}.pem"))
        # Prepare result entry
        res = {"name": name}
        if cert is not None:
            res["pem"] = (w / f"{name}.pem").read_text()
        if key is not None:
            res["key"] = (w / f"{name}.key").read_text()
        if csr is not None:
            res["csr"] = (w / f"{name}.csr").read_text()
        if include_chain_files and chain is not None:
            res["chain"] = (w / f"{name}-chain.pem").read_text()
        results.append(res)

    # Keep generation deterministic even if UI rows arrive in random order.
    _order = {"SCA": 0, "TLS": 1, "UP": 2}
    try:
        rows_sorted = sorted(
            rows or [],
            key=lambda r: _order.get(
                str((r or {}).get("certificate") or "").upper(), 99
            ),
        )
    except Exception:
        rows_sorted = rows or []

    for row in rows_sorted:
        cert = (row.get("certificate") or "").upper()
        if cert not in {"SCA", "TLS", "UP"}:
            continue

        key_type = row.get("keyType") or ""
        org = _dn("O") or "Opsteam"

        cn_map = {
            "TLS": dn.get("TLS_CN", _dn("CN")),
            "UP": _dn("UP_CN"),
            # SCA should use Step 2 CN by default (no hard-coded 'SCA')
            "SCA": dn.get("SCA_CN", _dn("CN") or "SCA"),
        }
        cn = cn_map.get(cert, dn.get("CN", cert))

        validity_days = _coerce_validity_days(
            row.get("validity"),
            4 * 365 if cert == "SCA" else 365,
        )

        if cert == "SCA":
            k, c, ch = _issue_ca(
                cn,
                org=org,
                key_type=key_type,
                path_length=None,
                validity_days=validity_days,
            )
            write(cert, k, c, None, ch)
            continue

        ekus = [ExtendedKeyUsageOID.CLIENT_AUTH]
        k, c, ch = _issue_leaf(
            cn,
            org=org,
            ekus=ekus,
            use_rsa=("RSA" in key_type.upper()),
            add_kcs=(cert == "TLS"),
            key_type=key_type,
            validity_days=validity_days,
        )
        write(cert, k, c, None, ch)

        # Mirror CA from TLS for onboarding compatibility.
        if cert == "TLS" and env in {"DEV", "UAT"} and (w / TLS_PEM_NAME).exists():
            _write(w / CA_PEM_NAME, (w / TLS_PEM_NAME).read_bytes())
            _write(w / CA_KEY_NAME, (w / "TLS.key").read_bytes(), is_private=True)

            _found = False
            for _r in results:
                if _r.get("name") == "CA":
                    _r["pem"] = (w / CA_PEM_NAME).read_text()
                    _r["key"] = (w / CA_KEY_NAME).read_text()
                    _found = True
                    break
            if not _found:
                results.append(
                    {
                        "name": "CA",
                        "pem": (w / CA_PEM_NAME).read_text(),
                        "key": (w / CA_KEY_NAME).read_text(),
                    }
                )

            onboarding_files.append(
                (f"onboarding/{domain}/TLS/CA.pem", w / CA_PEM_NAME)
            )
            onboarding_files.append(
                (f"onboarding/{domain}/TLS/TLS.pem", w / TLS_PEM_NAME)
            )

    return results, onboarding_files


def generate():  # NOSONAR
    _require_csrf_header()
    allowed, msg = _check_rate_limit("cert_generate", max_requests=10, window=3600)
    if not allowed:
        try:
            SecurityEvent.rate_limit("cert_generate")
        except Exception:
            _swallow_exception()
    if not allowed:
        return (
            jsonify(
                {
                    "status": "error",
                    "message": msg,
                    "code": "rate_limit",
                }
            ),
            429,
        )

    w = _session_dir()
    payload = request.get_json(force=True, silent=True) or {}
    dn = dict(payload.get("dn") or {})  # copy DN from payload

    # Normalise country code to uppercase 2-letter if present
    if "C" in dn and isinstance(dn["C"], str):
        dn["C"] = dn["C"].strip().upper()

    # Persist DN (esp. country code) for later steps (e.g., email subject)
    try:
        if isinstance(dn, dict):
            session["dn"] = {k: ("" if v is None else str(v)) for k, v in dn.items()}
            session["dn_country"] = (dn.get("C") or "").strip().upper()
    except Exception:
        _swallow_exception()

    # Store DN context for _name() / _dn() helpers
    g.dn_ctx = dn

    env = (payload.get("environment") or "").upper()
    domain = payload.get("domain") or "DCC"
    rows = payload.get("certs") or []

    rows = _normalize_self_signed_cert_rows(rows)

    # Validate DN fields before proceeding
    validation_errors = _validate_dn_fields(dn)
    if validation_errors:
        return (
            jsonify(
                {
                    "status": "error",
                    "message": "DN Validation Failed",
                    "details": validation_errors,
                }
            ),
            400,
        )

    # : mandatory private-key passphrase enforcement
    ok_pw, msg_pw = _require_pem_passphrase_for_rows(rows)
    if not ok_pw:
        return (
            jsonify(
                {
                    "status": "error",
                    "message": msg_pw or "Passphrase required",
                    "code": "passphrase_required",
                }
            ),
            400,
        )

    # Live logs (key material generation)
    try:
        cert_names = [
            str((r or {}).get("certificate") or "").upper() for r in (rows or [])
        ]
        cert_names = [c for c in cert_names if c]
    except Exception:
        cert_names = []

    try:
        _live_log(
            "INFO",
            "Generating key material",
            purpose="key_material",
            status="RUNNING",
            env=env,
            domain=domain,
            certs=cert_names,
        )

        # Clean existing
        for p in w.glob("*"):
            if p.is_file():
                p.unlink()

        results, onboarding_files = generate_selected(
            w, env, domain, dn, rows, include_chain_files=False
        )

        # Store the selected cert names for /download
        selected_certs = [
            r.get("name") for r in (results or []) if (r or {}).get("name")
        ]

        manifest = {
            "env": env,
            "domain": domain,
            "files": [],
            "selected": selected_certs,
        }
        for rel, p in onboarding_files:
            if Path(p).exists():
                manifest["files"].append({"rel": rel, "abs": str(p)})

        _write(w / MANIFEST_JSON, json.dumps(manifest, indent=2).encode())
        _materialize_onboarding(manifest, w)

        _live_log(
            "INFO",
            "Key material generated",
            purpose="key_material",
            status="SUCCESS",
            output=f"Generated {len(selected_certs)} certificate set(s) and onboarding folder",
            env=env,
            domain=domain,
            certs=selected_certs,
        )

    except Exception as e:
        _live_log(
            "ERROR",
            "Generating key material",
            purpose="key_material",
            status="FAILED",
            errors=_safe_error(e),
        )
        return (
            jsonify(
                {
                    "status": "error",
                    "message": "Key material generation failed",
                    "details": _safe_error(e),
                }
            ),
            500,
        )

    try:
        SecurityEvent.cert_generation(
            env=env,
            domain=domain,
            cert_names=selected_certs,
            dn_fields={
                "C": dn.get("C"),
                "O": dn.get("O"),
                "ST": dn.get("ST"),
                "L": dn.get("L"),
                "CN": dn.get("CN"),
                "OU": dn.get("OU"),
            },
        )
    except Exception:
        _swallow_exception()
    try:
        # Persist environment selection for later steps if repo did not lock it.
        if env in ("DEV", "UAT") and not session.get("env_locked"):
            session["environment"] = env
        session["wizard_step3_done"] = True
    except Exception:
        _swallow_exception()

    return jsonify({"status": "success", "certificates": results})


def download(kind):  # NOSONAR
    # Normalize and validate 'kind' early
    kind = (kind or "").lower()
    allowed_prefix = {"all", "onboarding", "bundle"}
    if kind not in allowed_prefix:
        if kind.endswith(".zip"):
            kind = kind[:-4]
        if kind not in allowed_prefix:
            return "Unknown download kind", 400

    w = _session_dir()
    mf = w / MANIFEST_JSON
    if not mf.exists():
        return "Nothing to download. Generate first.", 400
    man = json.loads(mf.read_text())
    env = man.get("env")

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        if kind == "all":
            selected = man.get("selected") or []
            if (
                env == "DEV"
                and "TLS" in [s.upper() for s in selected]
                and "CA" not in [s.upper() for s in selected]
            ):
                selected.append("CA")
            allow_ext = {".pem", ".key", ".csr"}
            selected_upper = [s.upper() for s in selected] if selected else []
            for p_name in w.iterdir():
                p = Path(p_name)
                if not p.is_file():
                    continue
                base = p.stem.upper()

                if selected_upper and base not in selected_upper:
                    if base == "CA" and p.suffix.lower() == ".key":
                        continue
                    if base.endswith("-CHAIN"):
                        base_name_only = base.split("-")[0]
                        if base_name_only not in selected_upper:
                            continue
                    else:
                        continue

                if p.suffix.lower() in allow_ext:
                    try:
                        p_resolved = p.resolve()
                        w_resolved = w.resolve()
                        if not p_resolved.is_relative_to(w_resolved):
                            logger.error(
                                "Path traversal detected in download: %s", p_resolved
                            )
                            continue
                        z.write(str(p), arcname=p.name)
                    except Exception as e:
                        logger.error("Error zipping file %s: %s", p.name, e)
                        continue
        elif kind in ("onboarding", "bundle"):
            for item in man["files"]:
                try:
                    candidate = Path(item["abs"])
                    _abs_path = candidate.resolve()
                    _w_path = w.resolve()
                    if candidate.is_symlink():
                        logger.warning("Skipping unsafe manifest entry")
                        continue
                    _abs_path.relative_to(_w_path)
                    z.write(str(candidate), arcname=item["rel"])
                except Exception:
                    logger.warning("Skipping unsafe manifest entry")
                    continue

    out.seek(0)
    return send_file(
        out,
        mimetype="application/zip",
        as_attachment=True,
        download_name=("certificates.zip" if kind == "all" else f"{kind}.zip"),
    )


def _pgp_keyid(key):
    """Return a 16-hex Key ID from a PGPy key, robustly."""
    kid = None
    try:
        kid = getattr(key, "keyid", None)
    except Exception:
        kid = None
    if not kid:
        try:
            kid = getattr(key, "key_id", None)
        except Exception:
            kid = None
    if not kid:
        try:
            fp = getattr(key, "fingerprint", "") or ""
            fphex = re.sub(r"[^0-9A-Fa-f]", "", str(fp))
            kid = fphex[-16:].upper() if fphex else ""
        except Exception:
            kid = ""
    return kid


def gpg_page():
    _r = _guard_step(2)
    if _r:
        return _r
    return render_template(
        "gpg_step1.html",
        csrf=_ensure_csrf(),
        current_step=2,
        max_step=_first_incomplete_step(),
        gpg_available=GPG_AVAILABLE,
        gpg_error=GPG_IMPORT_ERROR,
        env=session.get("environment", ""),
        repo=session.get("gitpush_repo", ""),
    )


def gpg_parse():  # NOSONAR
    if not GPG_AVAILABLE:
        return (
            "GPG feature unavailable on server: " + (GPG_IMPORT_ERROR or ""),
            503,
        )
    try:
        w = _session_dir()

        # Reset Step 2 completion: user must re-check GitHub for the current key
        try:
            session["wizard_step2_done"] = False
        except Exception:
            _swallow_exception()

        pat = ""

        if request.is_json:
            payload = request.get_json(force=True, silent=True) or {}
            armored = (payload.get("armored") or "").strip()
            pat = (payload.get("pat") or "").strip()

        else:
            armored = (request.form.get("armored") or "").strip()
            try:
                ctx = _get_ephemeral_for_current_session(create=False)
                pat = (ctx.get("git_pat") or "").strip() if ctx else ""
            except Exception:
                pat = ""
            if not armored and "gpgFile" in request.files:
                f = request.files["gpgFile"]
                armored = f.read().decode("utf-8", "ignore").strip()

        if not armored:
            return ("Missing armored key", 400)

        # Store PAT only in server-side memory, never in cookies.
        if pat:
            try:
                ctx = _get_ephemeral_for_current_session(create=True)
                if ctx is not None:
                    ctx["git_pat"] = pat
            except Exception:
                _swallow_exception()

        # Ensure the user uploaded a SECRET (private) key, not only a public key.
        upper = armored.upper()
        has_private = ("BEGIN PGP PRIVATE KEY BLOCK" in upper) or (
            "BEGIN PGP SECRET KEY BLOCK" in upper
        )
        if not has_private:
            if "BEGIN PGP PUBLIC KEY BLOCK" in upper:
                return (
                    "Uploaded key is PUBLIC only. Please upload your SECRET key (private key) in ASCII armor",
                    400,
                )
            return (
                "Invalid key. Please upload an ASCII-armored SECRET key that starts with '-----BEGIN PGP PRIVATE KEY BLOCK-----'.",
                400,
            )

        gpg_dir = w / "GPG"
        gpg_dir.mkdir(exist_ok=True, parents=True)

        # Store an uploaded secret key separately from a freshly generated private key.
        up = gpg_dir / EXISTING_ASC_NAME
        _write(up, armored.encode("utf-8", "ignore"), is_private=True)

        # When an existing key is imported, remove any stale generated private key to avoid ambiguity.
        # leak into this session's flow (it would flip the UI into 'new key' mode).
        try:
            stale = gpg_dir / PRIVATE_ASC_NAME
            if stale.exists():
                stale.unlink()
        except Exception:
            _swallow_exception()

        # Stable copy for single-user setup (used by local signing discovery).
        try:
            stable_dir = BASE / "GPG"
            stable_dir.mkdir(parents=True, exist_ok=True)
            _write(
                stable_dir / EXISTING_ASC_NAME,
                armored.encode("utf-8", "ignore"),
                is_private=True,
            )
        except Exception:
            _swallow_exception()

        # Parse the key so we can derive fingerprint / keyid / public
        key = _pgp_key_from_blob(armored)
        fp = key.fingerprint
        kid = _pgp_keyid(key)
        algo = (
            str(key.key_algorithm.name)
            if hasattr(key.key_algorithm, "name")
            else str(key.key_algorithm)
        )
        bits = getattr(key, "key_size", None)
        uids = [str(u) for u in getattr(key, "userids", [])]
        allowed_algorithms = {"RSAEncryptOrSign", "RSASign", "RSA", "DSA", "ECDSA", "EdDSA", "Ed25519"}
        if isinstance(bits, int) and bits < 2048:
            return ("GPG key is too weak. Minimum supported size is 2048 bits.", 400)
        if algo not in allowed_algorithms:
            return (f"Unsupported GPG algorithm: {algo}", 400)

        # Public part – write public.asc, so /gpg/download?which=public works
        pub_str = str(getattr(key, "pubkey", key))
        (gpg_dir / PUBLIC_ASC_NAME).write_text(pub_str, encoding="utf-8")

        # Also store stable public.asc for other steps (email draft, etc.)
        try:
            stable_dir = BASE / "GPG"
            stable_dir.mkdir(parents=True, exist_ok=True)
            (stable_dir / PUBLIC_ASC_NAME).write_text(pub_str, encoding="utf-8")
        except Exception:
            _swallow_exception()

        _summary = {
            "fingerprint": fp,
            "keyid": kid,
            "public": pub_str,
            "from": "existing",
        }

        (gpg_dir / RESULT_JSON).write_text(json.dumps(_summary))

        if request.is_json:
            return jsonify(
                fingerprint=fp,
                keyid=kid,
                algo=f"{algo}/{bits or ''}".strip("/"),
                uids=uids,
                public=pub_str,
                github_gpg=_summary.get("github_gpg"),
            )
        else:
            from flask import redirect, url_for

            return redirect(url_for("gpg_routes.gpg_output"))
    except Exception as e:
        return (_safe_error(e), 400)


def gpg_generate() -> Any:  # NOSONAR
    _require_csrf_header()
    allowed, msg = _check_rate_limit("gpg_generate", max_requests=3, window=3600)
    if not allowed:
        try:
            SecurityEvent.rate_limit("gpg_generate")
        except Exception:
            _swallow_exception()
        if request.is_json:
            return jsonify(ok=False, error=msg, code="rate_limit"), 429
        return msg, 429

    if not GPG_AVAILABLE:
        return (
            "GPG feature unavailable on server: " + (GPG_IMPORT_ERROR or ""),
            503,
        )

    try:
        w = _session_dir()

        _live_log(
            "INFO",
            GPG_CREATION_MESSAGE,
            purpose=GPG_LOCAL_SIGNING_PURPOSE,
            status="RUNNING",
        )

        # Reset Step 2 completion: user must check GitHub for the new key
        try:
            session["wizard_step2_done"] = False
        except Exception:
            _swallow_exception()

        if request.is_json:
            payload = request.get_json(force=True, silent=True) or {}
        else:
            payload = request.form.to_dict()
        name = (payload.get("name") or "").strip()
        email = (payload.get("email") or "").strip()
        comment = (payload.get("comment") or "").strip()
        bits = int(payload.get("bits") or 3072)
        expires = int(payload.get("expires") or 0)
        passphrase = _decode_secret_header("X-GPG-Passphrase") or None
        algo_choice = (
            payload.get("algo_choice") or payload.get("algo") or "rsa_rsa"
        ).lower()

        pat = (payload.get("pat") or "").strip()
        ctx = _get_ephemeral_for_current_session(create=True)
        if ctx is not None:
            if pat:
                ctx["git_pat"] = pat
            else:
                pat = (ctx.get("git_pat") or "").strip()

        if not name or len(name) < 5:
            return ("Invalid name", 400)
        if not email or "@" not in email:
            return ("Invalid email", 400)
        if bits not in (2048, 3072, 4096):
            return ("Invalid key size", 400)

        mode = "unknown"

        if algo_choice == "rsa_rsa":
            mode = "rsa_rsa"
            key = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, bits)
            uid = PGPUID.new(name, email=email, comment=(comment or ""))
            key.add_uid(
                uid,
                usage={
                    KeyFlags.Sign,
                    KeyFlags.EncryptCommunications,
                    KeyFlags.EncryptStorage,
                },
                hashes=[
                    HashAlgorithm.SHA256,
                    HashAlgorithm.SHA384,
                    HashAlgorithm.SHA512,
                ],
                ciphers=[
                    SymmetricKeyAlgorithm.AES256,
                    SymmetricKeyAlgorithm.AES192,
                    SymmetricKeyAlgorithm.AES128,
                ],
                compression=[
                    CompressionAlgorithm.ZLIB,
                    CompressionAlgorithm.BZ2,
                    CompressionAlgorithm.ZIP,
                    CompressionAlgorithm.Uncompressed,
                ],
                expiry=None if expires == 0 else datetime.timedelta(days=expires),
            )
            sub = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, bits)

            key.add_subkey(
                sub,
                usage={KeyFlags.EncryptCommunications, KeyFlags.EncryptStorage},
            )
        elif algo_choice == "dsa_elgamal":
            mode = "dsa_elgamal"
            key = PGPKey.new(PubKeyAlgorithm.DSA, bits)
            uid = PGPUID.new(name, email=email, comment=(comment or ""))
            key.add_uid(
                uid,
                usage={KeyFlags.Sign},
                hashes=[
                    HashAlgorithm.SHA256,
                    HashAlgorithm.SHA384,
                    HashAlgorithm.SHA512,
                ],
                ciphers=[
                    SymmetricKeyAlgorithm.AES256,
                    SymmetricKeyAlgorithm.AES192,
                    SymmetricKeyAlgorithm.AES128,
                ],
                compression=[
                    CompressionAlgorithm.ZLIB,
                    CompressionAlgorithm.BZ2,
                    CompressionAlgorithm.ZIP,
                    CompressionAlgorithm.Uncompressed,
                ],
                expiry=None if expires == 0 else datetime.timedelta(days=expires),
            )
            if "ELGAMAL_PGA" in globals() and ELGAMAL_PGA is not None:
                sub = PGPKey.new(ELGAMAL_PGA, bits)
                key.add_subkey(
                    sub,
                    usage={
                        KeyFlags.EncryptCommunications,
                        KeyFlags.EncryptStorage,
                    },
                )
            else:
                return (
                    "ElGamal is not supported by this server library build",
                    400,
                )
        elif algo_choice == "dsa_sign":
            mode = "dsa_sign"
            key = PGPKey.new(PubKeyAlgorithm.DSA, bits)
            uid = PGPUID.new(name, email=email, comment=(comment or ""))
            key.add_uid(
                uid,
                usage={KeyFlags.Sign},
                hashes=[
                    HashAlgorithm.SHA256,
                    HashAlgorithm.SHA384,
                    HashAlgorithm.SHA512,
                ],
                ciphers=[
                    SymmetricKeyAlgorithm.AES256,
                    SymmetricKeyAlgorithm.AES192,
                    SymmetricKeyAlgorithm.AES128,
                ],
                compression=[
                    CompressionAlgorithm.ZLIB,
                    CompressionAlgorithm.BZ2,
                    CompressionAlgorithm.ZIP,
                    CompressionAlgorithm.Uncompressed,
                ],
                expiry=None if expires == 0 else datetime.timedelta(days=expires),
            )
        elif algo_choice == "rsa_sign":
            mode = "rsa_sign"
            key = PGPKey.new(PubKeyAlgorithm.RSASign, bits)
            uid = PGPUID.new(name, email=email, comment=(comment or ""))
            key.add_uid(
                uid,
                usage={KeyFlags.Sign},
                hashes=[
                    HashAlgorithm.SHA256,
                    HashAlgorithm.SHA384,
                    HashAlgorithm.SHA512,
                ],
                ciphers=[
                    SymmetricKeyAlgorithm.AES256,
                    SymmetricKeyAlgorithm.AES192,
                    SymmetricKeyAlgorithm.AES128,
                ],
                compression=[
                    CompressionAlgorithm.ZLIB,
                    CompressionAlgorithm.BZ2,
                    CompressionAlgorithm.ZIP,
                    CompressionAlgorithm.Uncompressed,
                ],
                expiry=None if expires == 0 else datetime.timedelta(days=expires),
            )
        elif algo_choice == "card_existing":
            return (
                "Existing key from card is not supported in this web app; use the Existing flow to upload/export from your device",
                400,
            )
        else:
            return ("Unknown algorithm choice", 400)

        if passphrase:
            key.protect(
                passphrase,
                SymmetricKeyAlgorithm.AES256,
                HashAlgorithm.SHA256,
            )

        fingerprint = str(getattr(key, "fingerprint", "") or "")
        pub_str = str(key.pubkey)
        priv_str = str(key)
        (w / "GPG").mkdir(exist_ok=True, parents=True)
        (w / "GPG" / PUBLIC_ASC_NAME).write_text(pub_str)
        _write(w / "GPG" / PRIVATE_ASC_NAME, priv_str.encode("utf-8"), is_private=True)
        (w / "GPG" / "pubid.txt").write_text(fingerprint)

        # Persist stable copies (single-user app) so local signing can find them
        try:
            stable_dir = BASE / "GPG"
            stable_dir.mkdir(parents=True, exist_ok=True)
            (stable_dir / PUBLIC_ASC_NAME).write_text(pub_str, encoding="utf-8")
            _write(
                stable_dir / PRIVATE_ASC_NAME, priv_str.encode("utf-8"), is_private=True
            )
        except Exception:
            _swallow_exception()

        kid = _pgp_keyid(key)

        _summary = {
            "fingerprint": fingerprint,
            "keyid": kid,
            "public": pub_str,
            "from": "new",
        }

        (w / "GPG" / RESULT_JSON).write_text(_json.dumps(_summary))

        _live_log(
            "INFO",
            GPG_CREATION_MESSAGE,
            purpose=GPG_LOCAL_SIGNING_PURPOSE,
            status="SUCCESS",
            output=f"Key ID {kid} created",
            keyid=kid,
        )

        try:
            SecurityEvent.gpg_generation(
                mode=mode,
                fingerprint=fingerprint,
                key_id=_pgp_keyid(key),
            )
        except Exception:
            _swallow_exception()

        if request.is_json:
            return jsonify(
                ok=True,
                fingerprint=fingerprint,
                keyid=kid,
                public=pub_str,
            )
        else:
            from flask import redirect, url_for

            return redirect(url_for("gpg_routes.gpg_output"))

    except Exception as e:
        _live_log(
            "ERROR",
            GPG_CREATION_MESSAGE,
            purpose=GPG_LOCAL_SIGNING_PURPOSE,
            status="FAILED",
            errors=_safe_error(e),
        )
        return (_safe_error(e), 400)


# ---- GPG download: POST-only + CSRF (no GET download of private key) ----


def gpg_download():
    """
    Download GPG public/private/existing key.

    This route is POST-only and CSRF-protected, so a malicious site
    cannot silently trigger private key downloads via GET.
    """
    which = (request.form.get("which") or "").lower()
    w = _session_dir()
    p = None
    if which == "public":
        p = w / "GPG" / PUBLIC_ASC_NAME
    elif which == "private":
        p = w / "GPG" / PRIVATE_ASC_NAME
    elif which == "existing":
        p = w / "GPG" / EXISTING_ASC_NAME
    else:
        return ("Unknown download", 400)
    if not p.exists():
        return ("Not found", 404)
    return send_file(str(p), as_attachment=True, download_name=p.name)


def gpg_download_zip():
    """Download both public+private GPG keys as a single zip (CSRF protected)."""
    w = _session_dir()
    gpg_dir = w / "GPG"
    pub = gpg_dir / PUBLIC_ASC_NAME
    priv = gpg_dir / PRIVATE_ASC_NAME

    if not pub.exists() or not priv.exists():
        return ("GPG keys not found", 404)

    zip_path = gpg_dir / GPG_KEYS_ZIP_NAME
    import zipfile as _zip

    with _zip.ZipFile(zip_path, "w", compression=_zip.ZIP_DEFLATED) as z:
        z.writestr(
            "gpg keys/README.txt",
            "This folder contains your generated GPG public and private keys. Keep the private key secret.",
        )
        z.write(str(pub), "gpg keys/public_gpg_key.asc")
        z.write(str(priv), "gpg keys/private_gpg_key.asc")

    return send_file(str(zip_path), as_attachment=True, download_name=GPG_KEYS_ZIP_NAME)


def _mask_armored_private(armored: str) -> str:
    """
    Build a masked preview of the real armored private key.
    """
    if not armored:
        return ""
    lines = armored.splitlines()
    masked_lines = []
    for line in lines:
        if line.startswith("-----BEGIN PGP PRIVATE KEY"):
            masked_lines.append(line)
        elif line.startswith("-----END PGP PRIVATE KEY"):
            masked_lines.append(line)
        elif not line.strip():
            masked_lines.append(line)
        else:
            prefix = line[:16]
            masked_lines.append(prefix + "•••••••••••••••••••••••• (masked)")
    return "\n".join(masked_lines)


def gpg_step2_existing():
    return render_template(
        "gpg_step2_existing.html",
        csrf=_ensure_csrf(),
        gpg_available=GPG_AVAILABLE,
        gpg_error=GPG_IMPORT_ERROR,
    )


def gpg_step2_new():
    return render_template(
        "gpg_step2_new.html",
        csrf=_ensure_csrf(),
        gpg_available=GPG_AVAILABLE,
        gpg_error=GPG_IMPORT_ERROR,
    )


def gpg_output():  # NOSONAR
    """
    Step 3 – always try to show a summary based on real key material.
    """
    if not GPG_AVAILABLE:
        return render_template(
            "gpg_step3_output.html",
            csrf=_ensure_csrf(),
            result=None,
            mode="none",
            masked_private="",
            gpg_available=False,
            gpg_error=GPG_IMPORT_ERROR,
        )

    w = _session_dir()
    gpg_dir = w / "GPG"
    result_path = gpg_dir / RESULT_JSON

    data = {}
    if result_path.exists():
        try:
            data = _json.loads(result_path.read_text())
        except Exception:
            data = {}

    mode = "none"
    private_path = None

    if (gpg_dir / PRIVATE_ASC_NAME).exists():
        mode = "new"
        private_path = gpg_dir / PRIVATE_ASC_NAME
    elif (gpg_dir / EXISTING_ASC_NAME).exists():
        mode = "existing"
        private_path = gpg_dir / EXISTING_ASC_NAME

    private_armored = ""
    if private_path is not None:
        try:
            private_armored = private_path.read_text(errors="ignore")
        except Exception:
            private_armored = ""

    if private_armored and not data:
        try:
            key = _pgp_key_from_blob(private_armored)
            data = {
                "fingerprint": key.fingerprint,
                "keyid": _pgp_keyid(key),
                "public": str(getattr(key, "pubkey", key)),
                "from": mode,
            }
            try:
                gpg_dir.mkdir(exist_ok=True, parents=True)
                result_path.write_text(_json.dumps(data))
            except Exception:
                _swallow_exception()
        except Exception as e:
            logger.error(
                "Failed to derive GPG summary in /gpg/output: %s", e, exc_info=True
            )

    masked_private = _mask_armored_private(private_armored) if private_armored else ""

    return render_template(
        "gpg_step3_output.html",
        csrf=_ensure_csrf(),
        result=data if data else None,
        mode=mode,
        masked_private=masked_private,
        gpg_available=GPG_AVAILABLE,
        gpg_error=GPG_IMPORT_ERROR,
    )


def _require_active_session_json():
    if not session.get("sid"):
        return jsonify(ok=False, error="Active session required"), 403
    return None


def _require_download_post_csrf():
    if request.method != "POST":
        return jsonify(ok=False, error="Use POST for downloads"), 405
    token = (
        (request.form.get("csrf_token") or "").strip()
        or (request.headers.get("X-CSRFToken") or "").strip()
        or (request.headers.get("X-CSRF-Token") or "").strip()
    )
    validate_csrf(token)
    return None


def api_command_log():
    """Return last N command log entries (for transparency/debug)."""
    gate = _require_active_session_json()
    if gate:
        return gate
    try:
        n = int(request.args.get("n", "200"))
        n = max(10, min(n, 500))
    except Exception:
        n = 200
    try:
        if not COMMAND_LOG_FILE.exists():
            return jsonify(ok=True, entries=[])
        lines = COMMAND_LOG_FILE.read_text(
            encoding="utf-8", errors="ignore"
        ).splitlines()[-n:]
        entries = []
        for ln in lines:
            try:
                entries.append(json.loads(ln))
            except Exception:
                _swallow_exception()
        return jsonify(ok=True, entries=entries)
    except Exception:
        return jsonify(ok=False, error="Unable to read command log"), 500


def api_command_log_download():  # NOSONAR
    """Download the scrubbed command log as a text file."""
    gate = _require_active_session_json()
    if gate:
        return gate
    csrf_gate = _require_download_post_csrf()
    if csrf_gate:
        return csrf_gate
    try:
        n = int(request.args.get("n", "500"))
        n = max(10, min(n, 2000))
    except Exception:
        n = 500

    fmt = (request.args.get("format") or "pretty").strip().lower()
    # optional timestamp from UI for deterministic file name
    ui_ts = (request.args.get("t") or "").strip()
    if not ui_ts:
        try:
            ui_ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        except Exception:
            ui_ts = "logs"

    def _pretty(en: dict) -> str:
        try:
            ts = str(en.get("ts_local") or en.get("ts") or "")
            prefix = f"[{ts}] " if ts else ""
            t = str(en.get("type") or "log")

            if t == "output":
                return ""

            if t == "live":
                lvl = str(en.get("level") or "INFO").upper()
                msg = str(en.get("message") or "")
                out = f"{prefix}{lvl}: {msg}".rstrip()
                cmd = en.get("command") or en.get("cmd")
                if cmd:
                    if isinstance(cmd, list):
                        cmd = " ".join(str(x) for x in cmd)
                    out += f"\nCommand: {cmd}"
                if en.get("purpose"):
                    out += f"\nPurpose: {en.get('purpose')}"
                if en.get("status"):
                    out += f"\nStatus: {en.get('status')}"
                if en.get("output"):
                    out += f"\nOutput: {en.get('output')}"
                if en.get("errors"):
                    out += f"\nErrors: {en.get('errors')}"
                return out

            if t == "command_start":
                cmd = en.get("cmd") or ""
                if isinstance(cmd, list):
                    cmd = " ".join(str(x) for x in cmd)
                out = f"{prefix}INFO: Running command".rstrip()
                out += f"\nCommand: {cmd}" if cmd else ""
                if en.get("purpose"):
                    out += f"\nPurpose: {en.get('purpose')}"
                out += "\nStatus: RUNNING"
                return out

            if t == "command_end":
                rc = "" if en.get("returncode") is None else str(en.get("returncode"))
                if rc == "0":
                    st = "SUCCESS"
                elif rc:
                    st = f"FAILED (rc={rc})"
                else:
                    st = "FAILED"
                out = f"{prefix}Status: {st}".rstrip()
                osum = en.get("output_summary") or en.get("output") or ""
                esum = en.get("errors_summary") or en.get("errors") or ""
                if osum:
                    out += f"\nOutput: {osum}"
                if esum:
                    out += f"\nErrors: {esum}"
                return out

            if t == "api_start":
                method = str(en.get("method") or "")
                url = str(en.get("url") or "")
                return f"{prefix}INFO: API call\nCommand: {method} {url}\nStatus: RUNNING".rstrip()

            if t == "api_end":
                st = "" if en.get("status") is None else str(en.get("status"))
                return f"{prefix}Status: {('HTTP ' + st) if st else 'DONE'}".rstrip()

            if en.get("line"):
                return f"{prefix}{en.get('line')}".rstrip()

            return f"{prefix}{json.dumps(en, ensure_ascii=False)}".rstrip()
        except Exception:
            return ""

    try:
        if not COMMAND_LOG_FILE.exists():
            payload = ""
        else:
            lines = COMMAND_LOG_FILE.read_text(
                encoding="utf-8", errors="ignore"
            ).splitlines()[-n:]
            if fmt == "jsonl":
                payload = "\n".join(lines) + ("\n" if lines else "")
            else:
                out_lines = []
                for ln in lines:
                    try:
                        en = json.loads(ln)
                    except Exception:
                        en = {"type": "log", "line": ln}
                    pretty = _pretty(en)
                    if pretty:
                        out_lines.append(pretty)
                payload = "\n\n".join(out_lines) + ("\n" if out_lines else "")

        resp = make_response(payload)
        resp.headers["Content-Type"] = "text/plain; charset=utf-8"
        resp.headers["Content-Disposition"] = (
            f'attachment; filename="wizard_live_logs_{ui_ts}.txt"'
        )
        return resp
    except Exception:
        return jsonify(ok=False, error="Unable to prepare command log download"), 500


def api_command_log_stream():  # NOSONAR
    """SSE stream of scrubbed command logs."""
    gate = _require_active_session_json()
    if gate:
        return gate
    try:
        n = int(request.args.get("n", "200"))
        n = max(10, min(n, 500))
    except Exception:
        n = 200

    def _emit(obj: dict) -> str:
        try:
            payload = json.dumps(obj, ensure_ascii=False)
        except Exception:
            payload = json.dumps({"type": "log", "line": str(obj)}, ensure_ascii=False)
        return "data: " + payload + "\n\n"

    def generate():
        pos = 0
        last_ping = 0.0

        # initial tail
        try:
            if COMMAND_LOG_FILE.exists():
                tail = COMMAND_LOG_FILE.read_text(
                    encoding="utf-8", errors="ignore"
                ).splitlines()[-n:]
                for ln in tail:
                    try:
                        yield _emit(json.loads(ln))
                    except Exception:
                        yield _emit({"type": "log", "line": ln})
                try:
                    pos = COMMAND_LOG_FILE.stat().st_size
                except Exception:
                    pos = 0
        except Exception:
            _swallow_exception()

        while True:
            try:
                if COMMAND_LOG_FILE.exists():
                    try:
                        size = COMMAND_LOG_FILE.stat().st_size
                    except Exception:
                        size = 0
                    if size < pos:
                        pos = 0  # rotated/truncated

                    if size > pos:
                        with COMMAND_LOG_FILE.open(
                            "r", encoding="utf-8", errors="ignore"
                        ) as f:
                            f.seek(pos)
                            chunk = f.read()
                            pos = f.tell()
                        for ln in chunk.splitlines():
                            if not ln.strip():
                                continue
                            try:
                                yield _emit(json.loads(ln))
                            except Exception:
                                yield _emit({"type": "log", "line": ln})
            except GeneratorExit:
                return
            except Exception:
                _swallow_exception()

            now = time.time()
            if now - last_ping > 10:
                last_ping = now
                yield ": ping\n\n"

            time.sleep(0.35)

    resp = application.response_class(generate(), mimetype="text/event-stream")
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["X-Accel-Buffering"] = "no"
    return resp


def gpg_github_public_key_status():  # NOSONAR
    """UI helper: Check (and optionally add) the current public GPG key on GitHub."""
    _require_csrf_header()

    if not GPG_AVAILABLE:
        return jsonify(ok=False, error="GPG not available"), 400

    try:
        payload = request.get_json(silent=True) or {}
    except Exception:
        payload = {}

    action = (payload.get("action") or "check").strip().lower()
    # Accept multiple field names to be robust across UI versions
    pat = (
        payload.get("pat") or payload.get("token") or payload.get("PAT") or ""
    ).strip()
    name = (payload.get("name") or payload.get("title") or "").strip()

    # Fallback: if UI didn't include PAT in payload, reuse the last PAT stored in
    # server-side ephemeral session memory.
    if not pat:
        try:
            ctx = _get_ephemeral_for_current_session(create=False)
            if ctx:
                pat = (ctx.get("git_pat") or "").strip()
        except Exception:
            pat = ""

    w = _session_dir()
    gpg_dir = w / "GPG"
    result_path = gpg_dir / RESULT_JSON

    data = {}
    if result_path.exists():
        try:
            data = json.loads(result_path.read_text())
        except Exception:
            data = {}

    public_key = (data.get("public") or "").strip()
    key_id = (data.get("keyid") or data.get("key_id") or "").strip()

    if not public_key:
        pub_path = gpg_dir / PUBLIC_ASC_NAME
        if pub_path.exists():
            try:
                public_key = pub_path.read_text(errors="ignore").strip()
            except Exception:
                public_key = ""

    if not public_key:
        return jsonify(ok=False, error="Public key not found for this session"), 404

    if action not in ("check", "add", "sync"):
        action = "check"

    # For add/sync we require a user-provided title so the user understands why we use the token.
    if action in ("add", "sync") and not name:
        return (
            jsonify(ok=False, error="Title is required to add the key on GitHub."),
            400,
        )

    res = _github_sync_public_gpg_key(
        pat=pat,
        public_key=public_key,
        key_id=key_id,
        check_only=(action == "check"),
        name=name or None,
    )

    # Persist status for Step-3 UI
    try:
        gpg_dir.mkdir(parents=True, exist_ok=True)
        data = data if isinstance(data, dict) else {}
        data["github_gpg"] = res
        result_path.write_text(json.dumps(data))
    except Exception:
        _swallow_exception()

    # Mark wizard Step 2 complete only when GitHub confirms the key exists/was added.
    try:
        if (
            isinstance(res, dict)
            and res.get("ok")
            and res.get("action") in ("exists", "added")
        ):
            session["wizard_step2_done"] = True
        else:
            session["wizard_step2_done"] = False
    except Exception:
        _swallow_exception()

    return jsonify(ok=True, github_gpg=res)


# === DSC upload mTLS helpers ==================================================


def _trust_base_url(env: str) -> str:
    """
    Return WHO trust endpoint base URL for a given environment.
    """
    env = (env or "").upper()
    if env == "DEV":
        return (
            os.environ.get("WIZARD_TRUST_DEV_URL") or "https://tng-dev.who.int"
        ).strip()
    if env == "UAT":
        return (
            os.environ.get("WIZARD_TRUST_UAT_URL") or "https://tng-uat.who.int"
        ).strip()
    raise ValueError("Environment must be DEV or UAT")



_TRUST_DOMAIN_CODE_URLS = {
    "DEV": "https://smart.who.int/trust/CodeSystem-Domains-DEV.json",
    "UAT": "https://smart.who.int/trust/CodeSystem-Domains-UAT.json",
}
_TRUST_DOMAIN_CACHE: dict[str, tuple[float, list[str]]] = {}
_TRUST_DOMAIN_CACHE_TTL_SECONDS = int(os.environ.get("WIZARD_TRUST_DOMAIN_CACHE_TTL", "900") or "900")


def _trust_domain_codes_url(env: str) -> str:
    env_u = (env or "").strip().upper()
    if env_u not in _TRUST_DOMAIN_CODE_URLS:
        raise ValueError("Environment must be DEV or UAT")
    return _TRUST_DOMAIN_CODE_URLS[env_u]


def _fetch_trust_domain_codes(env: str) -> list[str]:
    env_u = (env or "").strip().upper()
    now = time.time()

    cached = _TRUST_DOMAIN_CACHE.get(env_u)
    if cached and (now - cached[0]) < _TRUST_DOMAIN_CACHE_TTL_SECONDS:
        return list(cached[1])

    req = urllib.request.Request(_trust_domain_codes_url(env_u), method="GET")
    req.add_header("Accept", "application/json")
    req.add_header("User-Agent", "who-onboarding-wizard/1.0")

    opener, _pinfo = _build_url_opener(DEFAULT_TLS_CLIENT_CONTEXT)
    with opener.open(req, timeout=20) as resp:  # nosec B310
        body = resp.read().decode("utf-8", errors="ignore")

    payload = json.loads(body or "{}")
    concepts = payload.get("concept") or []
    codes: list[str] = []
    for item in concepts:
        if not isinstance(item, dict):
            continue
        code = str(item.get("code") or "").strip().upper()
        if code and code not in codes:
            codes.append(code)

    if not codes:
        raise RuntimeError(f"No trust domains returned for {env_u}")

    _TRUST_DOMAIN_CACHE[env_u] = (now, codes)
    return list(codes)


@application.get("/api/trust/domains")
def api_trust_domains():
    env = (request.args.get("env") or "").strip().upper()
    try:
        codes = _fetch_trust_domain_codes(env)
        return jsonify(ok=True, env=env, domains=codes)
    except ValueError as exc:
        return jsonify(ok=False, error=str(exc)), 400
    except Exception as exc:
        logger.warning("trust_domain_fetch_failed", extra={"env": env, "error": str(exc)})
        return jsonify(ok=False, error="Unable to fetch trust domains right now."), 502


def _tls_client_creds():
    """
    Legacy helper: Locate TLS client certificate + key for the current session.
    """
    w = _session_dir()
    cert = w / TLS_PEM_NAME
    key = w / "TLS.key"
    if not cert.exists() or not key.exists():
        raise FileNotFoundError(
            "TLS.pem / TLS.key not found. "
            "Please generate key material in Step 2 (Pre-Onboarding) "
            "or upload TLS certificate/key in the Upload DSC page."
        )
    return cert, key


# Simple in-memory rate limiter per session + action
_DSC_RATE = {}  # key: "<sid>:<action>" -> [timestamps]


def _check_dsc_rate(action: str):
    """Per-session rate limit helper.

    Returns:
        (allowed, error_message, meta)

    meta example:
        {
          "per_minute": {"limit": 4, "used": 1, "remaining": 3},
          "per_hour": {"limit": 10, "used": 1, "remaining": 9}
        }
    """
    now = time.time()
    sid = session.get("sid") or "anon"
    key = f"{sid}:{action}"

    # Configurable limits (defaults chosen for better UX).
    per_min_limit = int(os.environ.get("WIZARD_DSC_RATE_PER_MIN", "4") or "4")
    per_hour_limit = int(os.environ.get("WIZARD_DSC_RATE_PER_HOUR", "10") or "10")
    per_min_limit = max(per_min_limit, 1)
    per_hour_limit = max(per_hour_limit, 1)

    slots = _DSC_RATE.get(key, [])
    # Keep only last hour
    slots = [t for t in slots if now - t < 3600]

    used_last_min = len([t for t in slots if now - t < 60])
    used_last_hour = len(slots)

    meta = {
        "per_minute": {
            "limit": per_min_limit,
            "used": used_last_min,
            "remaining": max(per_min_limit - used_last_min, 0),
        },
        "per_hour": {
            "limit": per_hour_limit,
            "used": used_last_hour,
            "remaining": max(per_hour_limit - used_last_hour, 0),
        },
    }

    if used_last_min >= per_min_limit:
        try:
            SecurityEvent.rate_limit(f"dsc_{action}")
        except Exception:
            _swallow_exception()
        _DSC_RATE[key] = slots
        return (
            False,
            "Rate limit reached for this action. Please wait and try again.",
            meta,
        )

    if used_last_hour >= per_hour_limit:
        try:
            SecurityEvent.rate_limit(f"dsc_{action}")
        except Exception:
            _swallow_exception()
        _DSC_RATE[key] = slots
        return (
            False,
            "Too many operations for this action in the last hour. Please try again later.",
            meta,
        )

    slots.append(now)
    _DSC_RATE[key] = slots

    # Recompute meta after consume
    meta["per_minute"]["used"] += 1
    meta["per_minute"]["remaining"] = max(per_min_limit - meta["per_minute"]["used"], 0)
    meta["per_hour"]["used"] += 1
    meta["per_hour"]["remaining"] = max(per_hour_limit - meta["per_hour"]["used"], 0)

    return True, None, meta


def _mtls_http_call(  # NOSONAR
    method: str,
    url: str,
    *,
    json_body=None,
    raw_body=None,
    content_type: str | None = None,
    cert_path=None,
    key_path=None,
    password=None,
):
    """
    Perform an HTTPS request with mutual TLS.
    """
    url = _ensure_https_url(url)
    if cert_path is None or key_path is None:
        cert_path, key_path = _tls_client_creds()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_default_certs()
    ctx.load_cert_chain(
        certfile=str(cert_path), keyfile=str(key_path), password=password
    )
    body = None
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        content_type = content_type or "application/json"
    elif raw_body is not None:
        body = raw_body

    req = urllib.request.Request(url, data=body, method=method)
    if content_type:
        req.add_header("Content-Type", content_type)

    req_id = uuid.uuid4().hex[:12]
    try:
        _append_command_log(
            {
                "ts": datetime.datetime.now(datetime.timezone.utc)
                .isoformat()
                .replace(UTC_Z_SUFFIX, UTC_Z_REPLACEMENT),
                "ts_local": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "type": "api_start",
                "api": "who_trust",
                "req_id": req_id,
                "method": method,
                "url": url,
                "content_type": content_type or "",
                "body_bytes": int(len(body) if body else 0),
            }
        )
    except Exception:
        _swallow_exception()

    # Friendly DNS pre-check (Windows Errno 11001 is a common end-user issue)
    try:
        host = urllib.parse.urlparse(url).hostname or ""
        if host:
            socket.getaddrinfo(host, None)
    except Exception:
        # Do not leak raw socket errors to UI; return actionable message
        try:
            _append_command_log(
                {
                    "ts": datetime.datetime.now(datetime.timezone.utc)
                    .isoformat()
                    .replace(UTC_Z_SUFFIX, UTC_Z_REPLACEMENT),
                    "ts_local": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "type": "api_end",
                    "api": "who_trust",
                    "req_id": req_id,
                    "ok": False,
                    "status": None,
                    "error": "dns_resolution_failed",
                }
            )
        except Exception:
            _swallow_exception()
        return {
            "ok": False,
            "status": None,
            "body": WHO_TRUST_DNS_ERROR,
        }

    try:
        opener, _pinfo = _build_url_opener(ctx)
        with opener.open(req, timeout=20) as resp:  # nosec B310
            data = resp.read()
            try:
                text = data.decode("utf-8", errors="ignore")
            except Exception:
                text = ""
            try:
                _append_command_log(
                    {
                        "ts": datetime.datetime.now(datetime.timezone.utc)
                        .isoformat()
                        .replace(UTC_Z_SUFFIX, UTC_Z_REPLACEMENT),
                        "ts_local": datetime.datetime.now().strftime(
                            "%Y-%m-%d %H:%M:%S"
                        ),
                        "type": "api_end",
                        "api": "who_trust",
                        "req_id": req_id,
                        "ok": True,
                        "status": int(getattr(resp, "status", 200) or 200),
                    }
                )
            except Exception:
                _swallow_exception()
            return {"ok": True, "status": resp.status, "body": text[:4000]}
    except urllib.error.HTTPError as e:
        try:
            data = e.read()
            text = data.decode("utf-8", errors="ignore")
        except Exception:
            text = ""
        try:
            _append_command_log(
                {
                    "ts": datetime.datetime.now(datetime.timezone.utc)
                    .isoformat()
                    .replace(UTC_Z_SUFFIX, UTC_Z_REPLACEMENT),
                    "ts_local": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "type": "api_end",
                    "api": "who_trust",
                    "req_id": req_id,
                    "ok": False,
                    "status": int(getattr(e, "code", 0) or 0),
                }
            )
        except Exception:
            _swallow_exception()
        return {"ok": False, "status": e.code, "body": text[:4000]}
    except Exception as e:
        # Mask common DNS resolution errors into a stable, user-friendly message.
        try:
            if isinstance(e, urllib.error.URLError) and isinstance(
                getattr(e, "reason", None), socket.gaierror
            ):
                return {
                    "ok": False,
                    "status": None,
                    "body": WHO_TRUST_DNS_ERROR,
                }
            if isinstance(e, socket.gaierror) or getattr(e, "errno", None) in (11001,):
                return {
                    "ok": False,
                    "status": None,
                    "body": WHO_TRUST_DNS_ERROR,
                }
        except Exception:
            _swallow_exception()
        try:
            _append_command_log(
                {
                    "ts": datetime.datetime.now(datetime.timezone.utc)
                    .isoformat()
                    .replace(UTC_Z_SUFFIX, UTC_Z_REPLACEMENT),
                    "ts_local": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "type": "api_end",
                    "api": "who_trust",
                    "req_id": req_id,
                    "ok": False,
                    "status": None,
                    "error": _safe_error(e)[:200],
                }
            )
        except Exception:
            _swallow_exception()
        return {"ok": False, "status": None, "body": _safe_error(e)}


def _save_tls_pair(cert_file, key_file):
    """
    Save uploaded TLS cert/key into the current session dir (mtls/),
    ensuring the key is saved with secure 0o600 permissions.
    """
    w = _session_dir()
    tls_dir = w / "mtls"
    tls_dir.mkdir(parents=True, exist_ok=True)

    cert_path = tls_dir / "tls_cert.pem"
    key_path = tls_dir / "tls_key.pem"

    cert_bytes = cert_file.read() if cert_file else b""
    key_bytes = key_file.read() if key_file else b""

    _write(cert_path, cert_bytes, is_private=False)
    _write(key_path, key_bytes, is_private=True)

    ep = _get_ephemeral_for_current_session(create=True) or {}
    ep["tls_cert_path"] = str(cert_path)
    ep["tls_key_path"] = str(key_path)
    return cert_path, key_path


def _load_saved_tls_pair():
    w = _session_dir()
    tls_dir = w / "mtls"
    cert_path = tls_dir / "tls_cert.pem"
    key_path = tls_dir / "tls_key.pem"
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path

    ep = _get_ephemeral_for_current_session(create=False) or {}
    ep_cert_path = ep.get("tls_cert_path")
    ep_key_path = ep.get("tls_key_path")
    cert_from_ep = Path(ep_cert_path) if ep_cert_path else None
    key_from_ep = Path(ep_key_path) if ep_key_path else None
    if cert_from_ep and key_from_ep and cert_from_ep.exists() and key_from_ep.exists():
        return cert_from_ep, key_from_ep
    return None, None


def _tls_key_appears_encrypted(key_bytes: bytes) -> bool:
    """Best-effort PEM encryption detection before we attempt any WHO mTLS call."""
    head = key_bytes[:4096]
    markers = (
        b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
        b"Proc-Type: 4,ENCRYPTED",
        b"DEK-Info:",
    )
    return any(marker in head for marker in markers)



def _validate_tls_private_key_passphrase(key_path, password):
    """Return a user-facing validation result for TLS private keys."""
    try:
        key_bytes = Path(key_path).read_bytes()
    except Exception:
        return (
            False,
            "Unable to read the TLS private key. Please upload the TLS KEY again.",
            "tls_key_unreadable",
        )

    appears_encrypted = _tls_key_appears_encrypted(key_bytes)
    normalized_password = password if password not in (None, "") else None
    password_bytes = (
        normalized_password.encode("utf-8") if normalized_password is not None else None
    )

    if appears_encrypted and normalized_password is None:
        return (
            False,
            "TLS private key is passphrase-protected. Enter the TLS key passphrase and try again.",
            "tls_key_passphrase_required",
        )

    try:
        serialization.load_pem_private_key(key_bytes, password=password_bytes)
    except TypeError as exc:
        msg = str(exc).lower()
        if "private key is encrypted" in msg or "password was not given" in msg:
            return (
                False,
                "TLS private key is passphrase-protected. Enter the TLS key passphrase and try again.",
                "tls_key_passphrase_required",
            )
        if "private key is not encrypted" in msg:
            return (
                False,
                "TLS private key is not passphrase-protected. Remove the passphrase and try again.",
                "tls_key_passphrase_unexpected",
            )
        return (
            False,
            "Unable to read the TLS private key. Please verify the key file and passphrase.",
            "tls_key_invalid",
        )
    except ValueError:
        if normalized_password is not None or appears_encrypted:
            return (
                False,
                "Unable to unlock the TLS private key. Check the TLS key passphrase and try again.",
                "tls_key_passphrase_invalid",
            )
        return (
            False,
            "Unable to read the TLS private key. Please verify the key file and try again.",
            "tls_key_invalid",
        )
    except Exception:
        return (
            False,
            "Unable to read the TLS private key. Please verify the key file and try again.",
            "tls_key_invalid",
        )

    return True, None, None


# === Upload DSC service =======================================================


def _fetch_github_identity(pat: str) -> tuple[str, str, str]:
    """Return GitHub display name, login, and verified primary email for a PAT."""
    pat = (pat or "").strip()
    if not pat:
        return "", "", ""

    def gh_get(url: str):
        req_id = uuid.uuid4().hex[:12]
        _append_command_log(
            {
                "ts": datetime.datetime.now(datetime.timezone.utc)
                .isoformat()
                .replace(UTC_Z_SUFFIX, UTC_Z_REPLACEMENT),
                "type": "api_start",
                "api": "github",
                "req_id": req_id,
                "method": "GET",
                "url": url,
            }
        )
        req = urllib.request.Request(url)
        req.add_header("Authorization", f"Bearer {pat}")
        req.add_header("Accept", GITHUB_ACCEPT)
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        req.add_header("User-Agent", "who-onboarding-wizard")
        opener, _pinfo = _build_url_opener(DEFAULT_TLS_CLIENT_CONTEXT)
        with opener.open(req, timeout=20) as r:
            data = r.read()
            try:
                _append_command_log(
                    {
                        "ts": datetime.datetime.now(datetime.timezone.utc)
                        .isoformat()
                        .replace(UTC_Z_SUFFIX, UTC_Z_REPLACEMENT),
                        "type": "api_end",
                        "api": "github",
                        "req_id": req_id,
                        "status": int(getattr(r, "status", 200) or 200),
                    }
                )
            except Exception:
                _swallow_exception()
            return json.loads(data.decode("utf-8", errors="ignore") or "{}")

    u = gh_get(GITHUB_USER_API_URL)
    name = (u.get("name") or u.get("login") or "").strip()
    login = (u.get("login") or "").strip()
    email = (u.get("email") or "").strip()

    try:
        emails = gh_get(GITHUB_USER_EMAILS_API_URL)
        primary = ""
        if isinstance(emails, list):
            for e in emails:
                if (
                    isinstance(e, dict)
                    and e.get("primary")
                    and e.get("verified")
                    and e.get("email")
                ):
                    primary = str(e.get("email")).strip()
                    break
        if primary:
            email = primary
    except Exception:
        _swallow_exception()

    return name, login, email


def _get_or_fetch_github_identity(candidate_pat: str | None = None) -> tuple[str, str, str, bool]:
    """Return cached GitHub identity, or fetch it using the PAT kept in session memory."""
    cached_name = (session.get("github_name") or "").strip()
    cached_email = (session.get("github_email") or "").strip()
    cached_login = (session.get("github_login") or "").strip()
    if cached_name or cached_email or cached_login:
        return cached_name, cached_login, cached_email, True

    pat = _resolve_session_git_pat(candidate_pat, create=True)
    if not pat:
        return "", "", "", False

    try:
        name, login, email = _fetch_github_identity(pat)
    except Exception:
        return "", "", "", False

    try:
        if name:
            session["github_name"] = name
        if login:
            session["github_login"] = login
        if email:
            session["github_email"] = email
    except Exception:
        _swallow_exception()

    return name, login, email, False


def _read_git_config_value(*args: str) -> str:
    """Read a git config value safely without failing the request flow."""
    try:
        git_bin = _detect_git()
        proc = rungit([git_bin, *args], check=False)
        if proc.returncode == 0:
            return (proc.stdout or "").strip()
    except Exception:
        _swallow_exception()
    return ""


def _derive_fallback_git_identity() -> tuple[str, str, str]:
    """Best-effort fallback for Step 3 when GitHub identity is not yet cached.

    Order:
    1. local git config (global / system / current repo if available)
    2. uploaded/generated GPG key UID
    """
    git_name = _read_git_config_value("config", "--global", "user.name")
    git_email = _read_git_config_value("config", "--global", "user.email")
    if git_name or git_email:
        return git_name, git_email, "git-config"

    for key_file in (PRIVATE_ASC_NAME, EXISTING_ASC_NAME):
        try:
            key_path = _session_dir() / "GPG" / key_file
            if not key_path.exists():
                continue
            key = _pgp_key_from_blob(key_path.read_text(encoding="utf-8", errors="ignore"))
            userids = list(getattr(key, "userids", []) or [])
            if not userids:
                continue
            uid = userids[0]
            name = (getattr(uid, "name", "") or "").strip()
            email = (getattr(uid, "email", "") or "").strip()
            if name or email:
                return name, email, "gpg-key"
        except Exception:
            _swallow_exception()

    return "", "", ""


@application.post("/github/userinfo")
def github_userinfo():  # NOSONAR
    """Return GitHub user name + verified email using PAT (or cached session identity)."""
    _require_csrf_header()
    try:
        payload = request.get_json(silent=True) or {}
    except Exception:
        payload = {}

    candidate_pat = payload.get("pat") or payload.get("token") or payload.get("PAT")
    try:
        name, login, email, cached = _get_or_fetch_github_identity(candidate_pat)
        if not (name or login or email):
            return jsonify(ok=False, error="PAT required"), 400

        return jsonify(ok=True, name=name, login=login, email=email, cached=cached)
    finally:
        _clear_git_auth_cache()


def upload_dsc():  # NOSONAR
    if request.method == "GET":
        return render_template("upload_dsc.html", csrf=_ensure_csrf())

    # POST: enforce CSRF header for JS-driven API
    _require_csrf_header()

    env = (request.form.get("environment") or "").upper().strip()
    country = (request.form.get("country") or "").upper().strip()
    domain = (request.form.get("domain") or "").upper().strip()
    action = (request.form.get("action") or "check").lower().strip()

    allowed, msg, rate_meta = _check_dsc_rate(action)
    if not allowed:
        # Return rate-limit details in both response shapes so the UI can surface them cleanly.
        return (
            jsonify(
                ok=False,
                error=msg,
                rate_limit=rate_meta,
                result={
                    "env": env,
                    "country": country,
                    "domain": domain,
                    "action": action,
                    "rate_limit": rate_meta,
                    "workflow": {"status_required": True, "status_ok": False},
                },
            ),
            429,
        )

    try:
        base = _trust_base_url(env)
    except ValueError as e:
        return jsonify(ok=False, error=str(e), rate_limit=rate_meta), 400

    status_url = f"{base}/trustList/certificate?country={country}"
    trusted_url = f"{base}/trustedCertificate"

    api_endpoints = {
        "status_url": status_url,
        "upload_url": trusted_url,
        "delete_url": trusted_url,
    }

    # Last status check gate
    status_ctx = session.get("dsc_status_ctx") or {}

    result = {
        "env": env,
        "country": country,
        "domain": domain,
        "host": base,
        "action": action,
        "status_call": None,
        "upload_call": None,
        "delete_call": None,
        "rate_limit": rate_meta,
        "api_endpoints": api_endpoints,
        "workflow": {
            "status_required": True,
            "status_ok": bool(status_ctx.get("ok")),
        },
    }

    # Store mTLS passphrase only in ephemeral server memory
    ep = _get_ephemeral_for_current_session(create=True) or {}

    success_flag = True

    if action == "check":
        # Accept either legacy names (check_cert_*) or the newer names (tls_cert_*)
        check_pem = request.files.get("check_cert_pem") or request.files.get(
            "tls_cert_pem"
        )
        check_key = request.files.get("check_cert_key") or request.files.get(
            "tls_cert_key"
        )
        password = _tls_key_passphrase_from_request()

        cert_path = None
        key_path = None

        if check_pem and check_key:
            cert_path, key_path = _save_tls_pair(check_pem, check_key)
        else:
            cert_path, key_path = _load_saved_tls_pair()

        if not cert_path or not key_path:
            return (
                jsonify(
                    ok=False,
                    error="Missing TLS files. Please upload TLS PEM and TLS KEY and try again.",
                    result=result,
                    rate_limit=rate_meta,
                ),
                400,
            )

        password = password or ep.get("dsc_mtls_password")
        key_ok, key_error, key_code = _validate_tls_private_key_passphrase(
            key_path,
            password,
        )
        if not key_ok:
            return (
                jsonify(
                    ok=False,
                    error=key_error,
                    code=key_code,
                    result=result,
                    rate_limit=rate_meta,
                ),
                400,
            )

        if password:
            ep["dsc_mtls_password"] = password

        result["status_call"] = _mtls_http_call(
            "GET", status_url, cert_path=cert_path, key_path=key_path, password=password
        )

        st = result["status_call"] or {}
        status_ok = bool(st.get("ok")) and 200 <= int(st.get("status") or 0) < 300

        session["dsc_status_ctx"] = {
            "ok": status_ok,
            "env": env,
            "country": country,
            "ts": int(time.time()),
        }
        result["workflow"]["status_ok"] = status_ok
        success_flag = status_ok

    elif action in ("upload", "delete"):
        # Enforce required flow: must run status check successfully first.
        status_ctx = session.get("dsc_status_ctx") or {}
        if not status_ctx.get("ok"):
            return (
                jsonify(
                    ok=False,
                    error="Please click 'Check status' first and ensure it succeeds before Upload/Delete.",
                    result=result,
                    rate_limit=rate_meta,
                ),
                403,
            )
        if (status_ctx.get("env") != env) or (status_ctx.get("country") != country):
            return (
                jsonify(
                    ok=False,
                    error="The last successful status check was for a different Environment/Country. Please run 'Check status' again.",
                    result=result,
                    rate_limit=rate_meta,
                ),
                403,
            )

        dsc_file = request.files.get("dsc_b64")
        if not dsc_file:
            return (
                jsonify(
                    ok=False,
                    error="Missing DSC CMS file (.b64).",
                    result=result,
                    rate_limit=rate_meta,
                ),
                400,
            )

        # mTLS files are optional here; if not provided we reuse the ones saved during Check.
        tls_pem = request.files.get("tls_cert_pem")
        tls_key = request.files.get("tls_cert_key")
        password = _tls_key_passphrase_from_request()

        cert_path = None
        key_path = None
        if tls_pem and tls_key:
            cert_path, key_path = _save_tls_pair(tls_pem, tls_key)
        else:
            cert_path, key_path = _load_saved_tls_pair()

        if not cert_path or not key_path:
            return (
                jsonify(
                    ok=False,
                    error="TLS files not found in session. Please run 'Check status' again (and upload TLS files).",
                    result=result,
                    rate_limit=rate_meta,
                ),
                400,
            )

        password = password or ep.get("dsc_mtls_password")
        key_ok, key_error, key_code = _validate_tls_private_key_passphrase(
            key_path,
            password,
        )
        if not key_ok:
            return (
                jsonify(
                    ok=False,
                    error=key_error,
                    code=key_code,
                    result=result,
                    rate_limit=rate_meta,
                ),
                400,
            )

        if password:
            ep["dsc_mtls_password"] = password

        content = dsc_file.read() or b""

        if action == "upload":
            if not domain:
                return (
                    jsonify(
                        ok=False,
                        error="Please select a Domain for upload.",
                        result=result,
                        rate_limit=rate_meta,
                    ),
                    400,
                )
            cms_b64 = content.decode("utf-8", errors="ignore").strip()
            upload_body = {"cms": cms_b64, "properties": {}, "domain": domain}
            result["upload_call"] = _mtls_http_call(
                "POST",
                trusted_url,
                json_body=upload_body,
                cert_path=cert_path,
                key_path=key_path,
                password=password,
            )
            result["status_call"] = _mtls_http_call(
                "GET",
                status_url,
                cert_path=cert_path,
                key_path=key_path,
                password=password,
            )
            success_flag = bool((result["upload_call"] or {}).get("ok"))
        else:  # delete
            result["delete_call"] = _mtls_http_call(
                "DELETE",
                trusted_url,
                raw_body=content,
                content_type="application/cms",
                cert_path=cert_path,
                key_path=key_path,
                password=password,
            )
            success_flag = bool((result["delete_call"] or {}).get("ok"))

    else:
        return (
            jsonify(
                ok=False,
                error=f"Unsupported action: {action}",
                result=result,
                rate_limit=rate_meta,
            ),
            400,
        )

    try:
        SecurityEvent.dsc_operation(
            action=action,
            env=env,
            country=country,
            success=success_flag,
        )
    except Exception:
        _swallow_exception()

    return jsonify(ok=True, result=result)


# === Encryption session passphrase ============================================


def encryption_save():
    """
    Store (or update) the PEM encryption passphrase in the current session.
    POST only + CSRF header required.
    The passphrase is stored only in server memory, not in cookies.

     policy: enforce minimal length so the UI gets fast feedback.
    """
    _require_csrf_header()

    val = _decode_secret_header("X-PEM-Passphrase") or ""

    if val and len(val) < MIN_PEM_PASSPHRASE_LEN:
        return (
            jsonify(
                ok=False,
                error=f"Passphrase must be at least {MIN_PEM_PASSPHRASE_LEN} characters.",
                code="passphrase_too_short",
            ),
            400,
        )

    ctx = _get_ephemeral_for_current_session(create=True)
    if ctx is not None:
        if val:
            ctx["pem_passphrase"] = val
        else:
            ctx.pop("pem_passphrase", None)
    return jsonify(ok=True, set=bool(val))


def encryption_status():
    ctx = _get_ephemeral_for_current_session(create=False)
    val = ctx.get("pem_passphrase") if ctx else None
    return jsonify(ok=True, set=bool(val))


def encryption_clear():
    """
    Clear any stored PEM encryption passphrase from the current session.
    POST only + CSRF header required.
    """
    _require_csrf_header()
    ctx = _get_ephemeral_for_current_session(create=False)
    if ctx is not None:
        ctx.pop("pem_passphrase", None)
    return jsonify(ok=True, set=False)


def gpg_signing_page():
    _r = _guard_step(2)
    if _r:
        return _r
    from flask import render_template as _rt

    return _rt(
        "gpg_step3_signing.html",
        csrf=_ensure_csrf(),
        github_name="",
        github_email="",
        identity_source="",
    )


# --- Register DSC blueprint & configure additional DSC routes -----------------


try:
    application.register_blueprint(dsc_bp)
except NameError:
    _swallow_exception()
try:
    configure_dsc(application)
except NameError:
    _swallow_exception()


# --- Secure session wipe ---------------------------------------------------


def _wipe_session_impl(*, require_email: bool) -> tuple[object, int] | object:  # NOSONAR
    """
    Secure Wipe (no backups):
    1. Delete the active application workspace under ~/.who-wizard-data.
    2. Delete the wizard temp root used for backend/runtime work.
    3. Clear the Flask session and regenerate a fresh CSRF token so the UI can continue to function.
    """
    _require_csrf_header()

    if require_email and not (session.get("email_sent") or session.get("wizard_step5_done")):
        return (
            jsonify(
                ok=False,
                error="Please click Send email first, then wipe the session.",
                code="email_required",
            ),
            403,
        )

    base = BASE.resolve()
    tmpbase = Path(os.environ.get("TMPDIR") or tempfile.gettempdir()).resolve()
    old_sid = session.get("sid")

    def _onerror(func, path, exc_info):
        try:
            os.chmod(path, stat.S_IWRITE)
            func(path)
        except Exception:
            _swallow_exception()

    errors = []

    if base.exists():
        try:
            for child in base.iterdir():
                try:
                    if child.is_dir():
                        shutil.rmtree(child, onerror=_onerror)
                    else:
                        child.unlink(missing_ok=True)
                except TypeError:
                    try:
                        if child.exists():
                            child.unlink()
                    except Exception:
                        _swallow_exception()
                except Exception as e:
                    errors.append(f"Failed to remove {child}: {e}")
        except Exception as e:
            errors.append(f"Failed to wipe appdata: {e}")

        for name in (SIGNING_JSON_NAME, SIGNING_LOG_NAME):
            try:
                p = base / name
                if p.exists() and p.is_file():
                    p.unlink()
            except Exception:
                _swallow_exception()

        try:
            base.mkdir(parents=True, exist_ok=True)
        except Exception:
            _swallow_exception()

    try:
        if os.name == "nt":
            for env_name in ("APPDATA", "LOCALAPPDATA"):
                root_dir = os.environ.get(env_name)
                if not root_dir:
                    continue
                wizard_dir = Path(root_dir) / "wizard_gpg"
                if wizard_dir.exists():
                    try:
                        shutil.rmtree(wizard_dir, onerror=_onerror)
                    except Exception as e:
                        errors.append(f"Failed to wipe {wizard_dir}: {e}")
    except Exception:
        _swallow_exception()

    wizard_tmp = tmpbase / APP_TEMP_ROOT_NAME
    if wizard_tmp.exists():
        try:
            shutil.rmtree(wizard_tmp, onerror=_onerror)
        except Exception as e:
            errors.append(f"Failed to wipe temp root: {e}")

    temp_root = TEMP_ROOT_DIR.resolve()
    if temp_root.exists():
        try:
            shutil.rmtree(temp_root, onerror=_onerror)
        except Exception as e:
            errors.append(f"Failed to wipe workspace temp: {e}")

    _clear_session_secret_state(old_sid)
    session.clear()
    new_token = generate_csrf()
    session["_csrf"] = new_token

    wipe_ok = not errors
    try:
        SecurityEvent.wipe(full=True, ok=wipe_ok, errors=errors)
    except Exception:
        _swallow_exception()

    if errors:
        logger.warning("Wipe completed with warnings: %s", errors)

    return jsonify(ok=True, wiped=True, new_csrf=new_token, backup=None, warnings=errors)




def reset_onboarding():  # NOSONAR
    """Clear onboarding-only state so a new onboarding can start safely."""
    _require_csrf_header()
    new_token, errors = _reset_onboarding_state()
    return jsonify(
        ok=True,
        reset=True,
        new_csrf=new_token,
        warnings=errors,
        redirect=url_for("navigation_routes.pre_onboarding"),
    )


def wipe_session():  # NOSONAR
    return _wipe_session_impl(require_email=True)


def wipe_session_post_onboarding():  # NOSONAR
    return _wipe_session_impl(require_email=False)


def wipe_session_gpg():  # NOSONAR
    """Wipe only user GPG/signing artifacts. Keeps the session directory."""
    _require_csrf_header()

    base = BASE
    session_gpg = _session_dir() / "GPG"
    gnupg = base / "gnupg"
    bin_dir = base / "bin"
    sid = session.get("sid")
    state = None
    if sid:
        state = BASE / "signing_sessions" / sid / SIGNING_JSON_NAME
    log_file = base / SIGNING_LOG_NAME

    def _onerror(func, path, exc_info):
        try:
            os.chmod(path, stat.S_IWRITE)
            func(path)
        except Exception:
            _swallow_exception()

    # Windows-only: also remove Roaming/LocalAppData\wizard_gpg (GNUPGHOME used by this app)
    try:
        if os.name == "nt":
            for env_name in ("APPDATA", "LOCALAPPDATA"):
                root_dir = os.environ.get(env_name)
                if not root_dir:
                    continue
                wizard_dir = Path(root_dir) / "wizard_gpg"
                if wizard_dir.exists():
                    shutil.rmtree(wizard_dir, onerror=_onerror)
    except Exception:
        _swallow_exception()

    try:
        if session_gpg and session_gpg.exists():
            shutil.rmtree(session_gpg, ignore_errors=True)
        if gnupg.exists():
            shutil.rmtree(gnupg, ignore_errors=True)
        if bin_dir.exists():
            shutil.rmtree(bin_dir, ignore_errors=True)
        if state and state.exists():
            try:
                state.unlink()
            except Exception:
                _swallow_exception()
        try:
            clear_signing_state(sid)
        except Exception:
            _swallow_exception()
        if log_file.exists():
            try:
                log_file.unlink()
            except Exception:
                _swallow_exception()
    except Exception:
        _swallow_exception()

    try:
        SecurityEvent.wipe(full=False, ok=True, errors=[])
    except Exception:
        _swallow_exception()

    return jsonify(ok=True, wiped=True)


# Git hooks isolation (Hotfix)

SAFE_GIT_HOOKS_DIR = BASE / "_git_nohooks"


def _ensure_safe_git_hooks_dir() -> Path:
    """
    Create an empty hooks directory owned by the wizard.

    We use this directory with `git -c core.hooksPath=...` for wizard-managed
    commits/pushes to avoid:
      - global corporate core.hooksPath policies
      - broken hook paths
      - the Windows "cannot spawn pre-commit" edge case

    This does not modify repository config on disk; it is a per-command override.
    """
    try:
        SAFE_GIT_HOOKS_DIR.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(SAFE_GIT_HOOKS_DIR, 0o700)
        except Exception:
            _swallow_exception()
    except Exception:
        _swallow_exception()
    return SAFE_GIT_HOOKS_DIR


def _git_nohooks_cmd(git_bin: str, args: list[str]) -> list[str]:
    """
    Build a git command list that forces an empty hooks directory for this invocation.
    """
    hooks_dir = _ensure_safe_git_hooks_dir()
    return [git_bin, "-c", f"core.hooksPath={str(hooks_dir)}"] + list(args)


def rungit(cmd, cwd=None, check=True):  # NOSONAR
    """
    Run git (or other) command with a hidden console window on Windows.

    Logging behavior (for the "Logs" button):
    - Writes ONE entry when a command starts (type=command_start)
    - Writes ONE entry when it ends (type=command_end) including a short, scrubbed summary
      (output_summary / errors_summary). This avoids noisy line-by-line logs.
    """
    # Normalize command into a mutable list so we can inject per-command config
    if isinstance(cmd, (tuple, list)):
        cmd_list = [str(x) for x in cmd]
    else:
        cmd_list = [str(cmd)]

    # If this is a git invocation, inject config flags that disable all
    # credential helpers and interactive prompts for THIS command only.
    if cmd_list:
        exe_name = os.path.basename(str(cmd_list[0])).lower()
        if exe_name.startswith("git"):
            already_has_credential_cfg = any(
                isinstance(a, str) and "credential.helper=" in a for a in cmd_list
            )
            if not already_has_credential_cfg:
                extra_cfg = [
                    "-c",
                    "credential.helper=",
                    "-c",
                    "core.askpass=",
                    "-c",
                    "credential.interactive=never",
                    # Windows trust store integration for enterprise environments
                    "-c",
                    "http.sslBackend=schannel",
                ]
                disable_revocation = str(
                    os.environ.get("WIZARD_GIT_DISABLE_REVOCATION_CHECK", "")
                ).strip().lower() in {"1", "true", "yes", "on"}
                if disable_revocation:
                    extra_cfg += ["-c", "http.schannelCheckRevoke=false"]
                # Proxy support (manual/auto)
                try:
                    _mode, _hp, _hsp, _no_proxy, _src = _get_effective_proxy_values()
                    if _hp:
                        extra_cfg += ["-c", f"http.proxy={_hp}"]
                    if _hsp:
                        extra_cfg += ["-c", f"https.proxy={_hsp}"]
                    if _no_proxy:
                        extra_cfg += ["-c", f"http.noProxy={_no_proxy}"]
                except Exception:
                    _swallow_exception()

                cmd_list = [cmd_list[0]] + extra_cfg + cmd_list[1:]

    env_vars = os.environ.copy()

    # Drop sensitive application secrets from child processes
    for key in ["FLASK_SECRET_KEY", "SESSION_KEY", "SHUTDOWN_TOKEN", "APP_SESSION_ID"]:
        env_vars.pop(key, None)

    # Force git and Git Credential Manager into fully non-interactive mode.
    env_vars["GIT_TERMINAL_PROMPT"] = "0"
    env_vars.setdefault("GCM_INTERACTIVE", "never")
    env_vars.setdefault("GIT_ASKPASS", "echo")
    env_vars.setdefault("GIT_CREDENTIAL_MANAGER_DISABLE", "1")

    # Proxy env for child processes (git, curl, etc.)
    try:
        _mode, _hp, _hsp, _no_proxy, _src = _get_effective_proxy_values()
        if _hp:
            env_vars["HTTP_PROXY"] = _hp
            env_vars["http_proxy"] = _hp
        if _hsp:
            env_vars["HTTPS_PROXY"] = _hsp
            env_vars["https_proxy"] = _hsp
        if _no_proxy:
            env_vars["NO_PROXY"] = _no_proxy
            env_vars["no_proxy"] = _no_proxy
    except Exception:
        _swallow_exception()

    # Ensure PATH is inherited but not overridden in strange ways
    if "PATH" in os.environ:
        env_vars["PATH"] = os.environ["PATH"]

    pat_in_session = ""
    try:
        pat_in_session = _get_current_pat() or ""
    except Exception:
        pat_in_session = ""

    cmd_id = uuid.uuid4().hex[:12]
    _append_command_log(
        {
            "ts": datetime.datetime.now(datetime.timezone.utc)
            .isoformat()
            .replace(UTC_Z_SUFFIX, UTC_Z_REPLACEMENT),
            "ts_local": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "type": "command_start",
            "cmd_id": cmd_id,
            "cmd": _scrub_cmd_list(cmd_list, pat_in_session),
            "cwd": str(cwd) if cwd else None,
        }
    )

    _ensure_secure_directory(TEMP_ROOT_DIR)
    with tempfile.TemporaryDirectory(prefix="wizard-git-", dir=str(TEMP_ROOT_DIR)) as git_tmp:
        try:
            os.chmod(git_tmp, 0o700)
        except Exception:
            _swallow_exception()
        env_vars["TMPDIR"] = git_tmp
        env_vars["TEMP"] = git_tmp
        env_vars["TMP"] = git_tmp
        cp = run_command(
            cmd_list,
            cwd=str(cwd) if cwd else None,
            env=env_vars,
            text=True,
        )

    stdout = cp.stdout or ""
    stderr = cp.stderr or ""

    def _shorten(s: str, limit: int = 900) -> str:
        s = (s or "").strip()
        if not s:
            return ""
        if len(s) <= limit:
            return s
        return s[:limit] + "\n…(truncated)…"

    def _tail_lines(s: str, n: int = 8) -> str:
        lines = [ln.rstrip() for ln in (s or "").splitlines() if ln.strip()]
        if not lines:
            return ""
        return "\n".join(lines[-n:])

    # Special-case: git ls-remote --tags (can be extremely noisy)
    output_summary = ""
    errors_summary = ""

    try:
        is_ls_remote_tags = (
            len(cmd_list) >= 3
            and os.path.basename(cmd_list[0]).lower().startswith("git")
            and "ls-remote" in cmd_list
            and "--tags" in cmd_list
        )
        if is_ls_remote_tags and stdout:
            # Summarize tags count + latest semver (if any), avoid printing all refs.
            tags = _extract_remote_tags(stdout)
            latest = ""
            vers = []
            for t in tags:
                m = _SEMVER_TAG_RE.match((t or "").strip())
                if m:
                    try:
                        vers.append((int(m.group(1)), int(m.group(2)), int(m.group(3))))
                    except Exception:
                        _swallow_exception()
            if vers:
                maj, mi, pa = max(vers)
                latest = f"V{maj}.{mi}.{pa}"
            if tags:
                output_summary = f"Found {len(tags)} tags" + (
                    f". Latest: {latest}" if latest else "."
                )
            else:
                output_summary = "No tags found."
        else:
            output_summary = _shorten(_tail_lines(stdout, 10))
            errors_summary = _shorten(_tail_lines(stderr, 10))
    except Exception:
        output_summary = _shorten(_tail_lines(stdout, 10))
        errors_summary = _shorten(_tail_lines(stderr, 10))

    # Scrub secrets from summaries
    output_summary = _mask_secrets(output_summary, pat_in_session)
    errors_summary = _mask_secrets(errors_summary, pat_in_session)

    _append_command_log(
        {
            "ts": datetime.datetime.now(datetime.timezone.utc)
            .isoformat()
            .replace(UTC_Z_SUFFIX, UTC_Z_REPLACEMENT),
            "ts_local": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "type": "command_end",
            "cmd_id": cmd_id,
            "returncode": int(cp.returncode),
            "output_summary": output_summary,
            "errors_summary": errors_summary,
        }
    )

    if check and cp.returncode != 0:
        safe_cmd = _mask_secrets(" ".join(map(str, cmd_list)), pat_in_session)
        safe_err = errors_summary or output_summary or ""
        raise RuntimeError(f"{safe_cmd} failed\n{safe_err}")

    return cp


def _copytree(src: Path, dst: Path):
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_file():
        shutil.copy2(src, dst)
        return
    for root, dirs, files in os.walk(src):
        rel = Path(root).relative_to(src)
        (dst / rel).mkdir(parents=True, exist_ok=True)
        for f in files:
            if f.endswith((".pyc", ".pyo")) or f.lower() == "thumbs.db":
                continue
            shutil.copy2(Path(root) / f, (dst / rel) / f)


def _find_latest_onboarding_domain():
    best = None
    best_mtime = -1
    for root, dirs, files in os.walk(BASE):
        if Path(root).name.lower() == "onboarding":
            for d in dirs:
                domdir = Path(root) / d
                pems = list(domdir.rglob("*.pem"))
                if pems:
                    mt = max(p.stat().st_mtime for p in pems)
                    if mt > best_mtime:
                        best_mtime = mt
                        best = domdir
    return best


def gitpush_page():

    _r = _guard_step(4)
    if _r:
        return _r
    return render_template(
        "gitpush.html",
        csrf=_ensure_csrf(),
        current_step=4,
        max_step=_first_incomplete_step(),
        repo=session.get("gitpush_repo", ""),
        env=session.get("environment", ""),
    )


def gitpush_exec():  # NOSONAR
    _require_csrf_header()
    allowed, msg = _check_rate_limit("git_push", max_requests=10, window=3600)
    if not allowed:
        try:
            SecurityEvent.rate_limit("git_push")
        except Exception:
            _swallow_exception()
        return jsonify(ok=False, error=msg, code="rate_limit"), 429

    # Enforce the expected wizard order before allowing a git push.
    st = _wizard_state()
    if not (st.get("step1_done") and st.get("step2_done") and st.get("step3_done")):
        return (
            jsonify(
                ok=False,
                error="Complete previous steps first (Repository + Local Signing + Key Material).",
                code="step_locked",
            ),
            400,
        )

    pat = ""
    repo_url = ""
    raw_branch = ""

    try:
        git_bin = _detect_git()

        data = request.get_json(force=True, silent=False) or {}
        repo_url = (data.get("repo") or "").strip()
        raw_branch = (data.get("branch") or "main").strip() or "main"
        raw_message = (data.get("message") or "").strip()
        pat = _resolve_session_git_pat(data.get("pat"), create=True)

        if not repo_url:
            return (
                jsonify(
                    ok=False,
                    error="Repository URL is required.",
                    code="missing_fields",
                ),
                400,
            )
        if not pat:
            return (
                jsonify(
                    ok=False,
                    error=GITHUB_ACCESS_REQUIRED_ERROR,
                    code="missing_fields",
                ),
                400,
            )

        if not raw_message:
            return (
                jsonify(ok=False, error="message is required.", code="missing_message"),
                400,
            )

        # Sanitize git arguments
        try:
            branch = _sanitize_git_arg(raw_branch, "branch")
            message = _sanitize_git_arg(raw_message, "message")
        except ValueError as ve:
            return (
                jsonify(
                    ok=False,
                    error=str(ve),
                    code="bad_git_arg",
                ),
                400,
            )

        try:
            host, owner, repo = _parse_repo_url_strict(repo_url)
        except ValueError:
            return (
                jsonify(
                    ok=False,
                    error=PARSE_OWNER_REPO_ERROR,
                    code="bad_repo_url",
                    hint="Use https://github.com/<owner>/<repo>.git",
                ),
                400,
            )

        # SSRF / exfiltration guard
        try:
            _require_allowed_git_host(host)
        except Exception as ve:
            return (
                jsonify(ok=False, error=str(ve), code="bad_host"),
                400,
            )

        best = _find_latest_onboarding_domain()
        if not best or not best.exists():
            return (
                jsonify(
                    ok=False,
                    error="Could not locate onboarding folder.",
                    code="no_onboarding",
                    hint="Generate certificates first (Step 3/4).",
                ),
                404,
            )

        # Keep git staging under the wizard temp root so cleanup stays predictable.
        tmp = _temp_dir("gitpush", clean=True)
        repo_dir = tmp / "repo"
        repo_dir.mkdir(parents=True, exist_ok=True)

        # Store a clean remote (no credentials) to avoid persisting secrets to disk.
        remote = _build_pat_remote(host, owner, repo)

        try:
            # Compute next tag automatically (no manual input)
            try:
                tag = _compute_next_tag(repo_url, pat, git_bin)
            except Exception as te:
                return (
                    jsonify(
                        ok=False,
                        error="Failed to compute next tag.",
                        code="next_tag_failed",
                        details=_scrub_pat(_safe_error(te), pat),
                    ),
                    400,
                )

            rungit([git_bin, "init"], cwd=repo_dir)
            rungit([git_bin, "remote", "add", "origin", remote], cwd=repo_dir)

            # Detect if branch already exists on remote
            p_ls = rungit(
                _git_auth_cmd(
                    git_bin,
                    pat,
                    ["ls-remote", "--heads", "origin", f"refs/heads/{branch}"],
                ),
                cwd=repo_dir,
                check=False,
            )
            if p_ls.returncode == 0 and (p_ls.stdout or "").strip():
                # Fetch and checkout existing branch so we start from current remote state
                rungit(
                    _git_auth_cmd(
                        git_bin, pat, ["fetch", "--depth=1", "origin", branch]
                    ),
                    cwd=repo_dir,
                )
                rungit(
                    [git_bin, "checkout", "-b", branch, f"origin/{branch}"],
                    cwd=repo_dir,
                )
            else:
                # New branch – create and work on it
                rungit([git_bin, "checkout", "-b", branch], cwd=repo_dir)

            # Overlay the latest onboarding domain onto the repo working tree
            dest_dom = repo_dir / "onboarding" / best.name
            dest_dom.parent.mkdir(parents=True, exist_ok=True)
            _copytree(best, dest_dom)

            # Stage onboarding directory – add/modify files, but do not explicitly delete others
            rungit([git_bin, "add", "-A", "onboarding"], cwd=repo_dir)

            # --- Local signing (NO global Git config) -------------------------------
            state_path = (BASE / "signing_sessions" / (session.get("sid") or "") / SIGNING_JSON_NAME)
            try:
                if not state_path.exists():
                    return (
                        jsonify(
                            ok=False,
                            error="Local signing is not configured. Complete the Local Signing step first.",
                            code="signing_not_configured",
                        ),
                        400,
                    )
                sdata = json.loads(state_path.read_text(encoding="utf-8"))
            except Exception:
                sdata = {}

            signing_key = (sdata.get("keyid") or sdata.get("signingkey") or "").strip()
            signing_name = (sdata.get("name") or "").strip()
            signing_email = (sdata.get("email") or "").strip()
            signing_wrapper = (sdata.get("wrapper") or "").strip()

            if not signing_key:
                return (
                    jsonify(
                        ok=False,
                        error="Local signing key is missing. Complete the Local Signing step first.",
                        code="signing_key_missing",
                    ),
                    400,
                )

            # Configure signing locally in this repository only
            try:
                _live_log(
                    "INFO",
                    LOCAL_SIGNING_STATUS,
                    purpose=LOCAL_SIGNING_PURPOSE,
                    status="RUNNING",
                )
                if signing_name:
                    rungit([git_bin, "config", "user.name", signing_name], cwd=repo_dir)
                if signing_email:
                    rungit(
                        [git_bin, "config", "user.email", signing_email], cwd=repo_dir
                    )
                rungit(
                    [git_bin, "config", "--local", "user.signingkey", signing_key],
                    cwd=repo_dir,
                )
                if signing_wrapper:
                    rungit(
                        [git_bin, "config", "--local", "gpg.program", signing_wrapper],
                        cwd=repo_dir,
                    )
                    rungit(
                        [git_bin, "config", "--local", "gpg.format", "openpgp"],
                        cwd=repo_dir,
                        check=False,
                    )
                rungit(
                    [git_bin, "config", "--local", "commit.gpgsign", "true"],
                    cwd=repo_dir,
                )
                rungit(
                    [git_bin, "config", "--local", "tag.gpgSign", "true"], cwd=repo_dir
                )

                _live_log(
                    "INFO",
                    LOCAL_SIGNING_STATUS,
                    purpose=LOCAL_SIGNING_PURPOSE,
                    status="SUCCESS",
                    output="Local signing configured for this repository",
                )
            except Exception as e:
                _live_log(
                    "ERROR",
                    LOCAL_SIGNING_STATUS,
                    purpose=LOCAL_SIGNING_PURPOSE,
                    status="FAILED",
                    errors=_safe_error(e),
                )
                return (
                    jsonify(
                        ok=False,
                        error="Failed to configure local signing for this repo.",
                        code="signing_config_failed",
                        details=_safe_error(e),
                    ),
                    400,
                )

            # Try to create a commit; if there are no changes, reuse existing HEAD
            commit_id = None
            commit = rungit(
                _git_nohooks_cmd(git_bin, ["commit", "-S", "-m", message]),
                cwd=repo_dir,
                check=False,
            )

            if commit.returncode != 0:
                combined = (commit.stdout or "") + (commit.stderr or "")
                lower = combined.lower()
                if "nothing to commit" in lower:
                    head = rungit(
                        [git_bin, "rev-parse", "HEAD"], cwd=repo_dir, check=False
                    )
                    if head.returncode != 0 or not (head.stdout or "").strip():
                        try:
                            SecurityEvent.git_push(
                                repo_url=repo_url,
                                branch=branch,
                                tag=tag,
                                success=False,
                                code="no_head_commit",
                            )
                        except Exception:
                            _swallow_exception()
                        return (
                            jsonify(
                                ok=False,
                                error="Nothing to commit and no existing commit found.",
                                code="no_head_commit",
                            ),
                            400,
                        )
                    commit_id = head.stdout.strip()
                else:
                    try:
                        SecurityEvent.git_push(
                            repo_url=repo_url,
                            branch=branch,
                            tag=tag,
                            success=False,
                            code="commit_failed",
                        )
                    except Exception:
                        _swallow_exception()
                    safe_err = _safe_error(combined)
                    return (
                        jsonify(
                            ok=False,
                            error="Failed to create commit.",
                            code="commit_failed",
                            details=safe_err,
                        ),
                        400,
                    )
            else:
                head = rungit([git_bin, "rev-parse", "HEAD"], cwd=repo_dir, check=False)
                if head.returncode != 0 or not (head.stdout or "").strip():
                    try:
                        SecurityEvent.git_push(
                            repo_url=repo_url,
                            branch=branch,
                            tag=tag,
                            success=False,
                            code="rev_parse_failed",
                        )
                    except Exception:
                        _swallow_exception()
                commit_id = (head.stdout or "").strip()

            if not commit_id:
                return (
                    jsonify(
                        ok=False,
                        error="Failed to determine commit id.",
                        code="rev_parse_failed",
                    ),
                    400,
                )

            # Push branch (fast-forward or create)
            push_branch = rungit(
                _git_nohooks_auth_cmd(
                    git_bin, pat, ["push", "origin", f"HEAD:refs/heads/{branch}"]
                ),
                cwd=repo_dir,
                check=False,
            )

            if push_branch.returncode != 0:
                raw_err = push_branch.stderr or push_branch.stdout
                safe_err = _scrub_pat(raw_err, pat)

                try:
                    SecurityEvent.git_push(
                        repo_url=repo_url,
                        branch=branch,
                        tag=tag,
                        success=False,
                        code="push_branch_failed",
                    )
                except Exception:
                    _swallow_exception()

                return (
                    jsonify(
                        ok=False,
                        error="Failed to push branch.",
                        code="push_branch_failed",
                        hint=(
                            "If the branch is protected, your PAT must allow direct push; "
                            "otherwise push to a new branch and open a PR."
                        ),
                        details=safe_err,
                    ),
                    400,
                )

            # Check if tag already exists on remote
            tagcheck = rungit(
                _git_auth_cmd(
                    git_bin, pat, ["ls-remote", "--tags", "origin", f"refs/tags/{tag}"]
                ),
                cwd=repo_dir,
                check=False,
            )
            if tagcheck.returncode == 0 and (tagcheck.stdout or "").strip():
                try:
                    SecurityEvent.git_push(
                        repo_url=repo_url,
                        branch=branch,
                        tag=tag,
                        success=False,
                        code="tag_exists",
                    )
                except Exception:
                    _swallow_exception()
                return (
                    jsonify(
                        ok=False,
                        error="Tag already exists on remote.",
                        code="tag_exists",
                        hint="Use a new tag or delete the existing tag on GitHub.",
                    ),
                    400,
                )

            # Tag commit (signed) using the wizard's local signing key
            key = signing_key
            tag_cmd = [git_bin, "tag", "-s", "-u", key, tag, commit_id, "-m", message]
            rungit(tag_cmd, cwd=repo_dir)

            push_tag = rungit(
                _git_nohooks_auth_cmd(
                    git_bin, pat, ["push", "origin", f"refs/tags/{tag}:refs/tags/{tag}"]
                ),
                cwd=repo_dir,
                check=False,
            )
            if push_tag.returncode != 0:
                raw_err = push_tag.stderr or push_tag.stdout
                safe_err = _scrub_pat(raw_err, pat)
                try:
                    SecurityEvent.git_push(
                        repo_url=repo_url,
                        branch=branch,
                        tag=tag,
                        success=False,
                        code="push_tag_failed",
                    )
                except Exception:
                    _swallow_exception()
                return (
                    jsonify(
                        ok=False,
                        error="Failed to push tag.",
                        code="push_tag_failed",
                        details=safe_err,
                    ),
                    400,
                )

            verify = rungit([git_bin, "tag", "-v", tag], cwd=repo_dir, check=False)
            verify_text = (verify.stdout or verify.stderr or "").strip()
            links = {
                "repo": f"https://{host}/{owner}/{repo}",
                "tag": f"https://{host}/{owner}/{repo}/releases/tag/{tag}",
            }

            session["gitpush_repo"] = repo_url
            try:
                session["wizard_step4_done"] = True
            except Exception:
                _swallow_exception()

            try:
                SecurityEvent.git_push(
                    repo_url=repo_url,
                    branch=branch,
                    tag=tag,
                    success=True,
                    code="ok",
                )
            except Exception:
                _swallow_exception()

            return jsonify(
                ok=True,
                repo=f"{owner}/{repo}",
                branch=branch,
                tag=tag,
                verify=verify_text,
                remote_links=links,
            )

        finally:
            try:
                shutil.rmtree(tmp, ignore_errors=True)
            except Exception:
                _swallow_exception()
            _clear_git_auth_cache()

    except Exception as e:
        error_msg = _safe_error(e)
        try:
            SecurityEvent.git_push(
                repo_url=repo_url or "",
                branch=raw_branch or "",
                tag="",
                success=False,
                code="internal",
            )
        except Exception:
            _swallow_exception()
        return (
            jsonify(
                ok=False,
                error="Internal error during git push.",
                code="internal",
                details=error_msg,
            ),
            500,
        )


def invite_tng_bot():  # NOSONAR
    """
    Invite a bot user (e.g. tng-bot-dev) as a collaborator to the given repository.
    """
    _require_csrf_header()

    data = request.get_json(force=True, silent=False) or {}
    repo_url = (data.get("repo") or "").strip()
    pat = (data.get("pat") or "").strip()
    bot = (data.get("bot") or "").strip()

    if not repo_url or not pat or not bot:
        return (
            jsonify(
                ok=False,
                error="repo, pat and bot are required.",
                code="missing_fields",
            ),
            400,
        )

    try:
        host, owner, repo = _parse_repo_url_strict(repo_url)
    except ValueError:
        return (
            jsonify(
                ok=False,
                error=PARSE_OWNER_REPO_ERROR,
                code="bad_repo_url",
            ),
            400,
        )

    api_base = _github_api_base(host)
    if not api_base:
        return (
            jsonify(
                ok=False,
                error="Could not determine GitHub API base URL.",
                code="bad_host",
            ),
            400,
        )

    url = f"{api_base}/repos/{owner}/{repo}/collaborators/{bot}"
    result = _github_api_do_request(
        url, pat, method="PUT", payload={"permission": "push"}
    )

    invite_message = None
    if result["ok"]:
        if result.get("status") == 204:
            invite_message = "Already a collaborator"
        elif result.get("status") == 201:
            invite_message = "Invitation created"
        else:
            invite_message = "Invite request sent"

    return (
        jsonify(
            ok=result["ok"],
            host=host,
            owner=owner,
            repo=repo,
            bot=bot,
            status_code=result.get("status"),
            message=invite_message if result["ok"] else None,
            # Only include verbose body/details on errors
            error=result.get("error") if not result["ok"] else None,
            details=result.get("body", "") if not result["ok"] else "",
        ),
        200 if result["ok"] else 400,
    )


def invite_tng_bot_status():  # NOSONAR
    """
    Check the status of the bot invitation.
    """
    _require_csrf_header()

    data = request.get_json(force=True, silent=False) or {}
    repo_url = (data.get("repo") or "").strip()
    pat = (data.get("pat") or "").strip()
    bot = (data.get("bot") or "").strip()

    if not repo_url or not pat or not bot:
        return (
            jsonify(
                ok=False,
                error="repo, pat and bot are required.",
                code="missing_fields",
            ),
            400,
        )

    try:
        host, owner, repo = _parse_repo_url_strict(repo_url)
    except ValueError:
        return (
            jsonify(
                ok=False,
                error=PARSE_OWNER_REPO_ERROR,
                code="bad_repo_url",
            ),
            400,
        )

    api_base = _github_api_base(host)
    if not api_base:
        return (
            jsonify(
                ok=False,
                error="Could not determine GitHub API base URL.",
                code="bad_host",
            ),
            400,
        )

    collab_url = f"{api_base}/repos/{owner}/{repo}/collaborators/{bot}"
    collab = _github_api_do_request(collab_url, pat, method="GET")

    state = None
    if collab.get("status") == 204:
        state = "active"

    inv_body_text = ""
    if state is None:
        inv_url = f"{api_base}/repos/{owner}/{repo}/invitations"
        inv = _github_api_do_request(inv_url, pat, method="GET")
        inv_body_text = inv.get("body", "")
        if inv.get("ok") and inv.get("status") == 200:
            try:
                arr = json.loads(inv_body_text)
                for item in arr:
                    invitee = (item.get("invitee") or {}).get("login") or ""
                    if invitee.lower() == bot.lower():
                        state = "pending"
                        break
            except Exception:
                _swallow_exception()

    if state is None:
        if collab.get("status") == 404:
            state = "none"
        else:
            state = "unknown"

    ok_flag = state in {"active", "pending", "none"}
    details_text = ""
    if not ok_flag:
        details_text = inv_body_text or collab.get("body", "")

    return (
        jsonify(
            ok=ok_flag,
            host=host,
            owner=owner,
            repo=repo,
            bot=bot,
            state=state,
            # Keep success response minimal; include details only when not ok
            error=None if ok_flag else "Unable to determine invitation state",
            details=details_text,
        ),
        200,
    )


def delete_everything():
    _require_csrf_header()
    try:
        sid = session.get("sid")
        if not sid:
            _clear_session_secret_state(sid)
            session.clear()
            session["_csrf"] = secrets.token_urlsafe(32)
            return jsonify(ok=True, deleted=False, message="No active session"), 200

        base = BASE.resolve()
        d = _session_dir().resolve()
        ok, deleted, msg = delete_session_tree(base, d, _swallow_exception)
        if not ok and msg == "Unsafe path":
            return (
                jsonify(
                    ok=False,
                    deleted=False,
                    error="Unsafe path",
                    base=str(base),
                    path=str(d),
                ),
                400,
            )

        _clear_session_secret_state(sid)
        session.clear()
        session["_csrf"] = secrets.token_urlsafe(32)

        return (
            jsonify(
                ok=ok,
                deleted=deleted,
                base=str(base),
                path=str(d),
                message=msg,
            ),
            200,
        )
    except Exception as e:
        return jsonify(ok=False, deleted=False, error=_safe_error(e)), 500


def csrf_route():
    """
    Return a valid CSRF token for API clients.

    This endpoint should mirror the same token contract used by
    Flask-WTF's generate_csrf/validate_csrf so that scripted calls
    can be tested safely in dev without weakening protections.
    """
    tok = _ensure_csrf()
    return jsonify(csrf=tok)


def integrity_check():
    """
    Checks if BASE directory and the current session directory have the
    mandatory 0o700 permissions (Owner RWX only).
    """
    w = _session_dir()
    base = BASE.resolve()

    base_secure, base_msg = permission_status(base)
    session_secure, session_msg = permission_status(w)

    overall_ok = base_secure and session_secure

    return jsonify(
        ok=overall_ok,
        status="SECURE" if overall_ok else "VULNERABLE",
        base_dir={
            "path": str(base),
            "secure": base_secure,
            "message": base_msg,
        },
        session_dir={
            "path": str(w),
            "secure": session_secure,
            "message": session_msg,
        },
    )


def file_integrity():
    """
    Verify integrity of public certificate/CSR files in current session.

    Uses the .sha256 sidecar files created at generation time.
    """
    w = _session_dir()
    items = []
    overall_ok = True

    for path in w.rglob("*"):
        if not path.is_file():
            continue
        if path.suffix.lower() not in {".pem", ".csr"}:
            continue
        ok, msg = _verify_file_integrity(path)
        items.append(
            {
                "file": str(path.relative_to(w)),
                "ok": ok,
                "message": msg,
            }
        )
        if not ok:
            overall_ok = False

    return jsonify(ok=overall_ok, files=items)


def _read_pkg_version():
    try:
        pkg_path = Path(__file__).parent / "package.json"
        if pkg_path.exists():

            return _json.loads(pkg_path.read_text()).get("version", "dev")
    except Exception:
        _swallow_exception()
    return os.environ.get("APP_VERSION", "dev")


# Register modular route groups
application.register_blueprint(
    create_repository_blueprint(
        {
            "wizard_status": api_wizard_status,
            "wizard_set_env": api_wizard_set_env,
            "api_github_whoami": api_github_whoami,
            "api_repo_create": api_repo_create,
            "api_repo_set": api_repo_set,
            "api_git_next_tag": api_git_next_tag,
        }
    )
)
application.register_blueprint(
    create_certificate_blueprint(
        {
            "generate_certs": generate,
            "download_archive": download,
        }
    )
)
application.register_blueprint(
    create_gpg_blueprint(
        {
            "gpg_page": gpg_page,
            "gpg_parse": gpg_parse,
            "gpg_generate": gpg_generate,
            "gpg_download": gpg_download,
            "gpg_download_zip": gpg_download_zip,
            "gpg_step2_existing": gpg_step2_existing,
            "gpg_step2_new": gpg_step2_new,
            "gpg_output": gpg_output,
            "api_command_log": api_command_log,
            "api_command_log_download": api_command_log_download,
            "api_command_log_stream": api_command_log_stream,
            "gpg_github_public_key_status": gpg_github_public_key_status,
            "upload_dsc": upload_dsc,
            "save_encryption": encryption_save,
            "encryption_status": encryption_status,
            "clear_encryption": encryption_clear,
            "gpg_signing_page": gpg_signing_page,
        }
    )
)
application.register_blueprint(
    create_session_blueprint(
        {
            "wipe_session": wipe_session,
            "wipe_session_post_onboarding": wipe_session_post_onboarding,
            "wipe_gpg_session": wipe_session_gpg,
            "reset_onboarding": reset_onboarding,
            "gitpush_page": gitpush_page,
            "gitpush_exec": gitpush_exec,
            "invite_tng_bot": invite_tng_bot,
            "invite_tng_bot_status": invite_tng_bot_status,
            "delete_everything": delete_everything,
            "csrf_route": csrf_route,
            "integrity_check": integrity_check,
            "file_integrity": file_integrity,
        }
    )
)
application.register_blueprint(
    create_navigation_blueprint(
        {
            "ensure_csrf": _ensure_csrf,
            "first_incomplete_step": _first_incomplete_step,
            "guard_step": _guard_step,
            "require_csrf_header": _require_csrf_header,
            "check_rate_limit": _check_rate_limit,
            "swallow_exception": _swallow_exception,
            "safe_error": _safe_error,
            "find_latest_onboarding_domain": _find_latest_onboarding_domain,
            "get_gpg_public_for_session": _get_gpg_public_for_session,
            "infer_country_code_from_repo_url": _infer_country_code_from_repo_url,
            "session_dir": _session_dir,
            "build_onboarding_request_body": build_onboarding_request_body,
            "build_onboarding_subject": build_onboarding_subject,
            "normalize_environment": normalize_environment,
            "default_onboarding_recipient": default_onboarding_recipient,
            "DEFAULT_ONBOARDING_SUBJECT": DEFAULT_ONBOARDING_SUBJECT,
            "PUBLIC_ASC_NAME": PUBLIC_ASC_NAME,
            "resolve_domain_name": resolve_domain_name,
            "logger": logger,
            "error_json": error_json,
            "SecurityEvent": SecurityEvent,
        }
    )
)
application.register_blueprint(
    create_proxy_blueprint(
        {
            "load_proxy_config": _load_proxy_config,
            "save_proxy_config": _save_proxy_config,
            "merge_no_proxy": _merge_no_proxy,
            "build_url_opener": _build_url_opener,
            "proxy_label": _proxy_label,
            "validate_proxy_url": __import__("services.proxy_service", fromlist=["validate_proxy_url"]).validate_proxy_url,
            "require_csrf_header": _require_csrf_header,
            "ensure_csrf": _ensure_csrf,
            "trust_base_url": _trust_base_url,
            "swallow_exception": _swallow_exception,
            "DEFAULT_TLS_CLIENT_CONTEXT": DEFAULT_TLS_CLIENT_CONTEXT,
            "GITHUB_ACCEPT": GITHUB_ACCEPT,
            "os_environ": os.environ,
        }
    )
)
application.register_blueprint(
    create_system_blueprint(
        {
            "read_pkg_version": _read_pkg_version,
            "application_config": application.config,
            "get_shutdown_token": get_shutdown_token,
        }
    )
)


@application.errorhandler(404)
def handle_404(e):
    request_id = _current_request_id()
    if request.is_json or (request.path or "").startswith(API_PREFIX):
        return error_json("Not Found", status=404, code="not_found")
    msg = "Not Found"
    if request_id:
        msg = f"{msg} (Request ID: {request_id})"
    return msg, 404


@application.errorhandler(500)
def handle_500(e):
    request_id = _current_request_id()
    logger.error("Unhandled 500: %s", e, exc_info=False)
    if request.is_json or (request.path or "").startswith(API_PREFIX):
        return error_json("Internal Server Error", status=500, code="internal_error")
    msg = "Internal Server Error"
    if request_id:
        msg = f"{msg} (Request ID: {request_id})"
    return msg, 500
