import os
import re
import uuid
import datetime
import subprocess  # nosec B404
import json
import sys
import tempfile
import logging
import base64
from logging.handlers import RotatingFileHandler

from services.subprocess_guard import validate_subprocess_cmd
from pathlib import Path
from shutil import which
from flask import Blueprint, request, jsonify, session
from core.constants import LOCAL_SIGNING_PURPOSE, LOCAL_SIGNING_STATUS, REDACTION_MASK

# -------------------------------------------------------------------
# Blueprint
# -------------------------------------------------------------------
bp_sign = Blueprint("signing", __name__, url_prefix="/signing")

# -------------------------------------------------------------------
# Workspace (shared with app.py)
# -------------------------------------------------------------------
BASE = Path.home() / ".who-wizard-data"
BASE.mkdir(parents=True, exist_ok=True)
try:
    os.chmod(BASE, 0o700)
except OSError as exc:
    sys.stderr.write(f"[signing_local] unable to chmod base directory: {exc}\n")

LOG_FILE = BASE / "signing.log"
COMMAND_LOG_FILE = BASE / "command_log.jsonl"

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

IS_WINDOWS = os.name == "nt"
GIT_EXECUTABLE_NAME = "git.exe" if IS_WINDOWS else "git"
GPG_EXECUTABLE_NAME = "gpg.exe" if IS_WINDOWS else "gpg"

# --- Constants added to satisfy SonarLint (S1192) ---
SCRUB_MASK = REDACTION_MASK
PRIVATE_KEY_FILES = ("private.asc", "existing.asc", "private.key", "key.asc")
PUBLIC_KEY_FILES = ("public.asc", "public.key", "pub.asc", "key.asc", "existing.asc")
LBL_ENABLING = LOCAL_SIGNING_STATUS
LBL_PURPOSE = LOCAL_SIGNING_PURPOSE


def _get_signing_logger() -> logging.Logger:
    logger = logging.getLogger("who_wizard.signing_local")
    if logger.handlers:
        return logger
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    _ensure_secure_file_created(LOG_FILE)
    handler = RotatingFileHandler(
        LOG_FILE,
        maxBytes=1_000_000,
        backupCount=3,
        encoding="utf-8",
    )
    handler.setFormatter(logging.Formatter('[signing_local] %(message)s'))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    try:
        os.chmod(LOG_FILE, 0o600)
    except OSError as exc:
        sys.stderr.write(f"[signing_local] unable to chmod signing log: {exc}\n")
    return logger


def _ensure_secure_file_created(file_path: Path) -> None:
    """Create a log/state file with private permissions if it does not exist yet."""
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
        try:
            os.chmod(file_path, 0o600)
        except OSError as exc:
            sys.stderr.write(f"[signing_local] unable to chmod secure file {file_path}: {exc}\n")
    except Exception as exc:
        sys.stderr.write(f"[signing_local] unable to create secure file {file_path}: {exc}\n")




def _decode_secret_header(header_name: str) -> str:
    """Decode a base64-encoded UTF-8 secret sent in a custom request header."""
    raw = (request.headers.get(header_name) or '').strip()
    if not raw:
        return ''
    try:
        padded = raw + ('=' * ((4 - len(raw) % 4) % 4))
        return base64.b64decode(padded.encode('ascii'), validate=False).decode('utf-8')
    except Exception as exc:
        _log('decode_secret_header_failed', header=header_name, error=str(exc))
        return ''

def _session_signing_state_path() -> Path:
    """Return the per-session signing state path."""
    sid = (session.get("sid") or "").strip()
    state_root = BASE / "signing_sessions"
    if sid:
        state_root = state_root / sid
    state_root.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(state_root, 0o700)
    except OSError as exc:
        sys.stderr.write(f"[signing_local] unable to chmod signing state directory: {exc}\n")
    return state_root / "signing.json"


def clear_signing_state(sid: str | None = None) -> None:
    """Delete per-session signing state when the wizard is wiped or expires."""
    base_dir = BASE / "signing_sessions"
    if sid:
        targets = [base_dir / sid / "signing.json", base_dir / sid]
    else:
        targets = [base_dir]

    for target in targets:
        try:
            if target.is_dir():
                for child in list(target.iterdir()):
                    if child.is_dir():
                        import shutil
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)
                target.rmdir()
            elif target.exists():
                target.unlink(missing_ok=True)
        except Exception as exc:
            _log("clear_signing_state_failed", target=str(target), error=str(exc))


def _now_iso() -> str:
    """Helper to replace deprecated utcnow() (SonarLint S6903)"""
    return (
        datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    )


def _log(msg: str, **fields):
    try:
        line = str(msg)
        if fields:
            line += " " + json.dumps(fields, default=str)
        _get_signing_logger().info(line)
    except OSError as exc:
        sys.stderr.write(f"[signing_local] unable to write signing log: {exc}\n")


def _scrub_secrets(text: str) -> str:
    """Best-effort secret scrubbing for UI logs."""
    try:
        s = str(text or "")
        s = re.sub(r"ghp_[A-Za-z0-9]{20,}", SCRUB_MASK, s)
        s = re.sub(r"github_pat_\w{20,}", SCRUB_MASK, s)
        s = re.sub(r"glpat-[\w-]{10,}", SCRUB_MASK, s)
        s = re.sub(
            r"(?i)authorization:\s*(bearer|token)\s+[^\s]+",
            r"Authorization: \1 " + SCRUB_MASK,
            s,
        )
        s = re.sub(r"(?i)\b(bearer|token)\s+[^\s]+", r"\1 " + SCRUB_MASK, s)
        s = re.sub(
            r"(https?://)([^\s:@/]+):([^\s@/]+)@",
            r"\1" + SCRUB_MASK + ":" + SCRUB_MASK + "@",
            s,
        )
        s = re.sub(r"(https?://)([^\s@/]+)@", r"\1" + SCRUB_MASK + "@", s)
        s = re.sub(
            r"(?i)\b(pat|token|password|passphrase)\s*[:=]\s*[^\s]+",
            r"\1=" + SCRUB_MASK,
            s,
        )
        return s
    except Exception:
        return str(text or "")


def _append_command_log(entry: dict):
    """Append a scrubbed entry to the shared command log JSONL file."""
    try:
        BASE.mkdir(parents=True, exist_ok=True)

        def _scrub_obj(o):
            if o is None:
                return None
            if isinstance(o, str):
                return _scrub_secrets(o)
            if isinstance(o, (list, tuple)):
                return [_scrub_obj(x) for x in o]
            if isinstance(o, dict):
                return {k: _scrub_obj(v) for k, v in o.items()}
            return o

        safe_entry = (
            _scrub_obj(entry)
            if isinstance(entry, dict)
            else {"type": "log", "line": _scrub_secrets(str(entry))}
        )

        if COMMAND_LOG_FILE.exists() and COMMAND_LOG_FILE.stat().st_size > 2_000_000:
            lines = COMMAND_LOG_FILE.read_text(
                encoding="utf-8", errors="ignore"
            ).splitlines()[-800:]
            COMMAND_LOG_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")

        _ensure_secure_file_created(COMMAND_LOG_FILE)
        with COMMAND_LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(safe_entry, ensure_ascii=False) + "\n")
    except OSError as exc:
        sys.stderr.write(f"[signing_local] unable to append command log: {exc}\n")


def _live_log(level: str, message: str, **fields):
    """Structured live log entry used by the UI."""
    try:
        entry = {
            "ts": _now_iso(),
            "ts_local": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "type": "live",
            "level": (level or "INFO").upper(),
            "message": str(message or ""),
        }
        if fields:
            entry.update(fields)
        _append_command_log(entry)
    except Exception as exc:
        _log("live_log_failed", error=str(exc))


# --- Extracted from _run to reduce Cognitive Complexity ---
def _tail_lines(b: bytes, n: int = 8) -> str:
    try:
        s = (b or b"").decode("utf-8", "ignore")
    except Exception:
        s = str(b)
    lines = [ln.rstrip() for ln in (s or "").splitlines() if ln.strip()]
    if not lines:
        return ""
    return "\n".join(lines[-n:])


# ----------------------------------------------------------


def _run(cmd, input_bytes=None, cwd=None, env=None):
    _log("run", cmd=cmd, cwd=str(cwd) if cwd else None)

    cmd_id = uuid.uuid4().hex[:12]
    _append_command_log(
        {
            "ts": _now_iso(),
            "ts_local": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "type": "command_start",
            "cmd_id": cmd_id,
            "cmd": [str(x) for x in (cmd or [])],
            "cwd": str(cwd) if cwd else None,
        }
    )

    startupinfo = None
    if IS_WINDOWS:
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = subprocess.SW_HIDE

    safe_cmd = validate_subprocess_cmd(cmd)
    p = subprocess.run(
        safe_cmd,
        input=input_bytes,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=False,
        creationflags=CREATE_NO_WINDOW,
        startupinfo=startupinfo,
    )

    out_b = p.stdout or b""
    err_b = p.stderr or b""

    out_sum = _scrub_secrets(_tail_lines(out_b, 10))
    err_sum = _scrub_secrets(_tail_lines(err_b, 10))

    _append_command_log(
        {
            "ts": _now_iso(),
            "ts_local": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "type": "command_end",
            "cmd_id": cmd_id,
            "returncode": int(getattr(p, "returncode", 0) or 0),
            "output_summary": out_sum,
            "errors_summary": err_sum,
        }
    )

    if p.returncode != 0:
        _log(
            "run_failed",
            cmd=cmd,
            returncode=p.returncode,
            stderr=(
                err_b.decode("utf-8", "ignore")
                if isinstance(err_b, (bytes, bytearray))
                else str(err_b)
            ),
        )
        raise RuntimeError(
            f"Command failed: {' '.join(map(str, cmd))}\n"
            f"STDERR:\n{(err_b.decode('utf-8', 'ignore') if isinstance(err_b, (bytes, bytearray)) else str(err_b))}"
        )

    return out_b.decode("utf-8", "ignore")


def _run_capture(cmd, input_bytes=None, cwd=None, env=None):
    _log("run_capture", cmd=cmd, cwd=str(cwd) if cwd else None)

    cmd_id = uuid.uuid4().hex[:12]
    _append_command_log(
        {
            "ts": _now_iso(),
            "ts_local": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "type": "command_start",
            "cmd_id": cmd_id,
            "cmd": [str(x) for x in (cmd or [])],
            "cwd": str(cwd) if cwd else None,
        }
    )

    startupinfo = None
    if IS_WINDOWS:
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = subprocess.SW_HIDE

    safe_cmd = validate_subprocess_cmd(cmd)
    p = subprocess.run(
        safe_cmd,
        input=input_bytes,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=False,
        creationflags=CREATE_NO_WINDOW,
        startupinfo=startupinfo,
    )

    out_b = p.stdout or b""
    err_b = p.stderr or b""

    out_sum = _scrub_secrets(_tail_lines(out_b, 10))
    err_sum = _scrub_secrets(_tail_lines(err_b, 10))

    _append_command_log(
        {
            "ts": _now_iso(),
            "ts_local": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "type": "command_end",
            "cmd_id": cmd_id,
            "returncode": int(getattr(p, "returncode", 0) or 0),
            "output_summary": out_sum,
            "errors_summary": err_sum,
        }
    )

    return (
        int(getattr(p, "returncode", 0) or 0),
        out_b.decode("utf-8", "ignore"),
        err_b.decode("utf-8", "ignore"),
    )


def _kill_gpg_agent(gpg_bin: str) -> None:
    try:
        p = Path(gpg_bin)
        gpgconf_name = "gpgconf.exe" if IS_WINDOWS else "gpgconf"
        candidate = p.with_name(gpgconf_name)
        gpgconf = (
            str(candidate)
            if candidate.is_file()
            else (which(gpgconf_name) or which("gpgconf") or "")
        )
        if not gpgconf:
            return
        rc, _, err = _run_capture([gpgconf, "--kill", "gpg-agent"])
        _log("gpg_agent_killed", gpgconf=gpgconf, rc=rc, stderr=err.strip())
    except Exception as exc:
        _log("gpg_agent_kill_failed", error=str(exc))
        return


def _candidate_bases():
    try:
        if getattr(sys, "frozen", False):
            exe_dir = Path(sys.executable).resolve().parent
            for base in [exe_dir, exe_dir.parent, exe_dir.parent.parent]:
                if base:
                    yield base
    except Exception as exc:
        _log("candidate_bases_frozen_error", error=str(exc))

    try:
        project_root = Path(__file__).resolve().parents[1]
        yield project_root
        yield project_root / "resources"
    except Exception as exc:
        _log("candidate_bases_dev_error", error=str(exc))


def _tools_root() -> Path | None:
    for base in _candidate_bases():
        for sub in ["", "resources", "resources/resources"]:
            root = base / sub if sub else base
            git_candidate = root / "bin" / "git" / "bin" / GIT_EXECUTABLE_NAME
            if git_candidate.is_file():
                _log("tools_root_found", root=str(root))
                return root
    _log("tools_root_not_found")
    return None


def _detect_git() -> str:
    env_git = os.environ.get("GIT_BINARY") or os.environ.get(
        "GIT_PYTHON_GIT_EXECUTABLE"
    )
    if env_git and Path(env_git).is_file():
        _log("git_env_override", git=env_git)
        return env_git

    root = _tools_root()
    if root:
        candidate = root / "bin" / "git" / "bin" / GIT_EXECUTABLE_NAME
        if candidate.is_file():
            git_bin = str(candidate)
            git_dir = str(candidate.parent)
            os.environ["PATH"] = git_dir + os.pathsep + os.environ.get("PATH", "")
            _log("git_embedded", git=git_bin, git_dir=git_dir)
            return git_bin

    git_on_path = which(GIT_EXECUTABLE_NAME) or which("git")
    if git_on_path:
        _log("git_path", git=git_on_path)
        return git_on_path

    _log("git_not_found")
    raise RuntimeError(
        "Git not found. Expected embedded Git under bin/git/bin/git.exe "
        "or git available on PATH."
    )


def _detect_gpg() -> str:
    env_gpg = os.environ.get("GPG_BINARY")
    if env_gpg and Path(env_gpg).is_file():
        _log("gpg_env_override", gpg=env_gpg)
        return env_gpg

    root = _tools_root()
    if root:
        candidate = root / "bin" / "gnupg" / "bin" / GPG_EXECUTABLE_NAME
        if candidate.is_file():
            gpg_bin = str(candidate)
            gpg_dir = str(Path(gpg_bin).parent)
            os.environ["PATH"] = gpg_dir + os.pathsep + os.environ.get("PATH", "")
            _log("gpg_embedded", gpg=gpg_bin, gpg_dir=gpg_dir)
            return gpg_bin

    gpg_on_path = which(GPG_EXECUTABLE_NAME) or which("gpg")
    if gpg_on_path:
        _log("gpg_path", gpg=gpg_on_path)
        return gpg_on_path

    for p in [
        r"C:\Program Files\GnuPG\bin\gpg.exe",
        r"C:\Program Files (x86)\GnuPG\bin\gpg.exe",
    ]:
        if Path(p).exists():
            _log("gpg_program_files", gpg=p)
            return p

    _log("gpg_not_found")
    raise RuntimeError(
        "GnuPG (gpg) not found. Expected embedded gpg under bin/gnupg/bin/gpg.exe "
        "or gpg available on PATH."
    )


def _wizard_home() -> Path:
    if IS_WINDOWS:
        base = (
            Path(os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming")))
            / "wizard_gpg"
        )
    else:
        base = Path.home() / ".wizard_gpg"
    (base / "gnupg").mkdir(parents=True, exist_ok=True)
    _log("wizard_home", home=str(base))
    return base


def _ensure_gpg_wrapper(gpg_bin: str) -> str:
    base = _wizard_home()
    gnupg = base / "gnupg"
    if IS_WINDOWS:
        wrapper = base / "gpg-wrapper.cmd"
        wrapper.write_text(
            f"@echo off\r\n"
            f"setlocal\r\n"
            f'"{gpg_bin}" --no-options --homedir "{gnupg}" %*\r\n',
            encoding="utf-8",
        )
    else:
        wrapper = base / "gpg-wrapper"
        wrapper.write_text(
            f'#!/bin/sh\nexec "{gpg_bin}" --no-options --homedir "{gnupg}" "$@"\n',
            encoding="utf-8",
        )
        try:
            os.chmod(wrapper, 0o700)
        except Exception as exc:
            _log("chmod_wrapper_failed", error=str(exc))

    _log("gpg_wrapper", wrapper=str(wrapper), homedir=str(gnupg))
    return str(wrapper)


def _extract_gpg_version(output: str) -> str | None:
    for line in output.splitlines():
        if "GnuPG" not in line:
            continue
        for token in line.split():
            if token and token[0].isdigit():
                return token
    return None


def _parse_version(version: str) -> tuple[int, int]:
    parts = version.split(".")
    try:
        major = int(parts[0])
    except (ValueError, IndexError):
        major = 0
    try:
        minor = int(parts[1]) if len(parts) > 1 else 0
    except ValueError:
        minor = 0
    return major, minor


def _supports_loopback(gpg_bin: str) -> bool:
    try:
        out = _run([gpg_bin, "--version"])
        version = _extract_gpg_version(out)
        if not version:
            return False
        major, minor = _parse_version(version)
        ok = (major > 2) or (major == 2 and minor >= 1)
        _log("loopback_check", version=version, supports=ok)
        return ok
    except Exception:
        _log("loopback_check_error")
        return False


def _is_private_armored(txt: str) -> bool:
    u = (txt or "").upper()
    return ("BEGIN PGP PRIVATE KEY BLOCK" in u) or ("BEGIN PGP SECRET KEY BLOCK" in u)


def _is_public_armored(txt: str) -> bool:
    u = (txt or "").upper()
    return "BEGIN PGP PUBLIC KEY BLOCK" in u


def _session_key_armored() -> str | None:
    try:
        sid = session.get("sid")
        _log("session_key_lookup", sid=sid)
        if not sid:
            return None
        d = BASE / sid / "GPG"
        for name in PRIVATE_KEY_FILES:
            p = d / name
            if p.exists():
                txt = p.read_text(encoding="utf-8", errors="ignore")
                if _is_private_armored(txt):
                    _log("session_key_found", path=str(p))
                    return txt
    except Exception as e:
        _log("session_key_error", error=str(e))
    return None


def _read_armored_key_if_private(p: Path) -> str | None:
    try:
        if not p.is_file() or p.stat().st_size > 256 * 1024:
            return None
        txt = p.read_text(encoding="utf-8", errors="ignore")
        if _is_private_armored(txt):
            return txt
    except Exception:
        return None
    return None


def _read_armored_key_if_public(p: Path) -> str | None:
    try:
        if not p.is_file() or p.stat().st_size > 256 * 1024:
            return None
        txt = p.read_text(encoding="utf-8", errors="ignore")
        if _is_public_armored(txt):
            return txt
    except Exception:
        return None
    return None


def _any_uploaded_key_armored() -> str | None:
    try:
        if not BASE.exists():
            return None

        sid = session.get("sid")
        candidates: list[Path] = []

        if sid:
            candidates.extend(BASE / sid / "GPG" / n for n in PRIVATE_KEY_FILES)
        candidates.extend(BASE / "GPG" / n for n in PRIVATE_KEY_FILES)

        for n in PRIVATE_KEY_FILES:
            candidates.extend(BASE.glob(f"*/GPG/{n}"))

        best_txt: str | None = None
        best_path: Path | None = None
        best_mtime = -1.0

        for p in candidates:
            txt = _read_armored_key_if_private(p)
            if not txt:
                continue
            try:
                mtime = p.stat().st_mtime
            except OSError:
                mtime = 0.0

            if mtime > best_mtime:
                best_mtime = mtime
                best_txt = txt
                best_path = p

        if best_txt and best_path:
            _log("fallback_key_found", path=str(best_path))
            return best_txt

    except Exception as e:
        _log("fallback_key_error", error=str(e))

    return None


def _any_uploaded_public_armored() -> str | None:
    try:
        if not BASE.exists():
            return None

        sid = session.get("sid")
        candidates: list[Path] = []

        if sid:
            candidates.extend(BASE / sid / "GPG" / n for n in PUBLIC_KEY_FILES)
        candidates.extend(BASE / "GPG" / n for n in PUBLIC_KEY_FILES)

        for n in PUBLIC_KEY_FILES:
            candidates.extend(BASE.glob(f"*/GPG/{n}"))

        best_txt: str | None = None
        best_mtime = -1.0

        for p in candidates:
            txt = _read_armored_key_if_public(p)
            if not txt:
                continue
            try:
                mtime = p.stat().st_mtime
            except OSError:
                mtime = 0.0

            if mtime > best_mtime:
                best_mtime = mtime
                best_txt = txt

        if best_txt:
            return best_txt
    except Exception:
        return None
    return None


def _parse_fpr_from_dry_run(text: str) -> str:
    """Helper to parse the dry-run output and reduce cognitive complexity"""
    want_next_fpr = False
    fallback = []

    for line in text.splitlines():
        if line.startswith("sec:") or line.startswith("sec#"):
            want_next_fpr = True
            continue

        if line.startswith("fpr:"):
            parts = line.split(":")
            if len(parts) > 9 and parts[9]:
                if want_next_fpr:
                    _log("armored_key_fpr_detected", fpr=parts[9])
                    return parts[9]
                fallback.append(parts[9])

    if fallback:
        _log("armored_key_fpr_fallback", fpr=fallback[0])
        return fallback[0]

    return ""


def _extract_primary_secret_fpr_from_armored(
    gpg_bin: str, gpg_home: str, key_ascii: str
) -> str:
    if not key_ascii:
        return ""

    try:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            key_path = td_path / "wizard-key.asc"
            key_path.write_text(key_ascii, encoding="utf-8")

            _, out, err = _run_capture(
                [
                    gpg_bin,
                    "--no-options",
                    "--homedir",
                    gpg_home,
                    "--batch",
                    "--with-colons",
                    "--import-options",
                    "show-only",
                    "--dry-run",
                    "--import",
                    str(key_path),
                ]
            )

            text = (out or "") + "\n" + (err or "")
            return _parse_fpr_from_dry_run(text)

    except Exception as exc:
        _log("armored_key_fpr_error", error=str(exc))

    return ""


def _list_secret_fprs(gpg_bin: str, gpg_home: str) -> list[str]:
    try:
        out = _run(
            [
                gpg_bin,
                "--no-options",
                "--homedir",
                gpg_home,
                "--list-secret-keys",
                "--with-colons",
            ]
        )
        fprs: list[str] = []
        for line in out.splitlines():
            if not line.startswith("fpr:"):
                continue
            parts = line.split(":")
            if len(parts) > 9 and parts[9]:
                fprs.append(parts[9])
        _log("list_secret_fprs", fprs=fprs, homedir=gpg_home)
        return fprs
    except Exception as e:
        _log("list_secret_fprs_error", error=str(e), homedir=gpg_home)
        return []


def _list_existing_secret_fpr(gpg_bin: str, gpg_home: str) -> str:
    fprs = _list_secret_fprs(gpg_bin, gpg_home)
    return fprs[0] if fprs else ""


def _import_key_if_any(gpg_bin: str, gpg_home: str, key_ascii: str) -> bool:
    if not key_ascii:
        return False

    try:
        _run(
            [
                gpg_bin,
                "--no-options",
                "--homedir",
                gpg_home,
                "--batch",
                "--yes",
                "--import",
            ],
            input_bytes=key_ascii.encode("utf-8"),
        )
        _log("gpg_import_ok", homedir=gpg_home)
        return True
    except Exception as exc:
        _log("gpg_import_failed", error=str(exc), homedir=gpg_home)
        raise RuntimeError(f"GPG import failed: {exc}") from exc


def _set_ownertrust(gpg_bin: str, gpg_home: str, fpr: str) -> None:
    try:
        _run(
            [
                gpg_bin,
                "--no-options",
                "--homedir",
                gpg_home,
                "--import-ownertrust",
            ],
            input_bytes=f"{fpr}:6:\n".encode("utf-8"),
        )
        _log("ownertrust_imported", fpr=fpr)
    except Exception as exc:
        _log("ownertrust_failed", error=str(exc))


def _list_key_uids(gpg_bin: str, gpg_home: str, fpr: str) -> list[str]:
    try:
        out = _run(
            [
                gpg_bin,
                "--no-options",
                "--homedir",
                gpg_home,
                "--list-keys",
                "--with-colons",
                fpr,
            ]
        )
    except Exception as exc:
        _log("uid_list_failed", error=str(exc))
        return []

    uids: list[str] = []
    for line in out.splitlines():
        if not line.startswith("uid:"):
            continue
        fields = line.split(":")
        if len(fields) < 10:
            continue
        value = fields[9]
        if not value:
            continue
        uids.append(value)
    return uids


def _extract_identity_from_uid(uid: str, name: str, email: str) -> tuple[str, str]:
    updated_name = name
    updated_email = email

    if "<" not in uid or ">" not in uid:
        return updated_name, updated_email

    display = uid.split("<")[0].strip()
    address = uid[uid.find("<") + 1 : uid.find(">")].strip()

    if not updated_name:
        updated_name = display
    if not updated_email:
        updated_email = address

    return updated_name, updated_email


def _derive_identity_from_key(
    gpg_bin: str, gpg_home: str, fpr: str, name: str, email: str
) -> tuple[str, str]:
    if name and email:
        return name, email

    try:
        uids = _list_key_uids(gpg_bin, gpg_home, fpr)
        for uid in uids:
            name, email = _extract_identity_from_uid(uid, name, email)
            if name and email:
                break
    except Exception as exc:
        _log("uid_parse_failed", error=str(exc))

    return name, email


def _optional_smoke_sign(gpg_bin: str, gpg_home: str, fpr: str, key_pass: str) -> None:
    try:
        if not _supports_loopback(gpg_bin):
            _log("smoke_sign_skipped_no_loopback")
            return

        _kill_gpg_agent(gpg_bin)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            msg_path = td_path / "wizard-smoke.txt"
            sig_path = td_path / "wizard-smoke.asc"
            msg_path.write_text("wizard-smoke", encoding="utf-8")

            cmd = [
                gpg_bin,
                "--no-options",
                "--homedir",
                gpg_home,
                "--batch",
                "--yes",
                "--no-tty",
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
                "--local-user",
                fpr,
                "--output",
                str(sig_path),
                "--clearsign",
                str(msg_path),
            ]

            pass_bytes = ((key_pass or "") + "\n").encode("utf-8")
            rc, _, err = _run_capture(cmd, input_bytes=pass_bytes)

            if rc == 0:
                _log("smoke_sign_ok")
                return

            err_u = (err or "").upper()
            passphrase_indicators = [
                "BAD_PASSPHRASE",
                "NO_PASSPHRASE",
                "NEED_PASSPHRASE",
                "MISSING_PASSPHRASE",
                "PASSPHRASE",
                "DECRYPTION FAILED",
                "SIGNING FAILED",
            ]
            looks_passphrase_related = any(x in err_u for x in passphrase_indicators)

            if not key_pass:
                _log("smoke_sign_failed_no_passphrase", rc=rc, stderr=err.strip())
                if looks_passphrase_related:
                    raise RuntimeError(
                        "This private key is protected by a passphrase. Please enter the passphrase to enable Local Signing."
                    )
                raise RuntimeError(
                    f"Signing smoke test failed: {err.strip() or 'unknown error'}"
                )

            _log("smoke_sign_failed_with_passphrase", rc=rc, stderr=err.strip())
            if looks_passphrase_related:
                raise RuntimeError("Incorrect passphrase for the selected private key.")
            raise RuntimeError(
                f"Signing smoke test failed: {err.strip() or 'unknown error'}"
            )

    except RuntimeError:
        raise
    except Exception as exc:
        _log("smoke_sign_failed_exception", error=str(exc))
        raise RuntimeError(f"Signing smoke test failed: {exc}") from exc


def _write_state(state: dict) -> None:
    try:
        state_path = _session_signing_state_path()
        state_path.write_text(json.dumps(state), encoding="utf-8")
        _log("state_written", state_path=str(state_path))
    except Exception as exc:
        _log("state_write_failed", error=str(exc))


def _perform_enable_flow(
    gpg_bin: str,
    provided_ascii: str,
    key_pass: str,
    name: str,
    email: str,
) -> dict:
    gpg_home = str((_wizard_home() / "gnupg").resolve())
    wrapper = _ensure_gpg_wrapper(gpg_bin)

    key_ascii = (
        provided_ascii or _session_key_armored() or _any_uploaded_key_armored() or ""
    )
    if not key_ascii and (
        (provided_ascii and _is_public_armored(provided_ascii))
        or _any_uploaded_public_armored()
    ):
        raise RuntimeError(
            "A PUBLIC GPG key was found, but no PRIVATE (secret) key is available for signing. "
            "Please upload/export your secret key in ASCII armor (e.g. 'gpg --export-secret-keys --armor <KEYID> > private.asc')."
        )
    _log("key_resolved", length=len(key_ascii))

    target_fpr = _extract_primary_secret_fpr_from_armored(gpg_bin, gpg_home, key_ascii)
    imported = _import_key_if_any(gpg_bin, gpg_home, key_ascii)

    after_fprs = _list_secret_fprs(gpg_bin, gpg_home)

    fpr = ""
    if target_fpr and target_fpr in after_fprs:
        fpr = target_fpr
    elif after_fprs:
        fpr = after_fprs[0]

    if not fpr:
        raise RuntimeError(
            "No secret key available. Upload the ASCII-armored private key "
            "in Step-2 or paste it here."
        )

    _set_ownertrust(gpg_bin, gpg_home, fpr)

    name_final, email_final = _derive_identity_from_key(
        gpg_bin, gpg_home, fpr, name, email
    )
    if not name_final or not email_final:
        raise RuntimeError(
            "Missing name/email; provide them explicitly or embed them in the "
            "GPG UID."
        )

    _log("local_signing_prepared", name=name_final, email=email_final, keyid=fpr)
    _optional_smoke_sign(gpg_bin, gpg_home, fpr, key_pass)

    state = {
        "keyid": fpr,
        "name": name_final,
        "email": email_final,
        "gpg": gpg_bin,
        "home": gpg_home,
        "wrapper": wrapper,
        "imported": imported,
    }
    return state


# -------------------------------------------------------------------
# Flask routes
# -------------------------------------------------------------------
@bp_sign.post("/enable")
def enable():
    from flask import g  # noqa: F401

    payload = request.get_json(silent=True) or request.form or {}
    provided_ascii = (payload.get("key_ascii") or "").strip()
    key_pass = _decode_secret_header("X-GPG-Key-Passphrase")
    name = (payload.get("name") or payload.get("git_name") or "").strip()
    email = (payload.get("email") or payload.get("git_email") or "").strip()

    _live_log(
        "INFO",
        LBL_ENABLING,
        purpose=LBL_PURPOSE,
        status="RUNNING",
    )

    _log(
        "enable_called",
        has_provided_ascii=bool(provided_ascii),
        name=name,
        email=email,
        sid=session.get("sid"),
    )

    try:
        gpg_bin = _detect_gpg()
        _detect_git()  # Still detecting git to fail early if missing
    except Exception as exc:
        _log("tool_detection_failed", error=str(exc))
        _live_log(
            "ERROR",
            LBL_ENABLING,
            purpose=LBL_PURPOSE,
            status="FAILED",
            errors=str(exc),
        )
        return jsonify(ok=False, error=str(exc)), 500

    try:
        state = _perform_enable_flow(
            gpg_bin=gpg_bin,
            provided_ascii=provided_ascii,
            key_pass=key_pass,
            name=name,
            email=email,
        )
    except RuntimeError as controlled_err:
        _live_log(
            "ERROR",
            LBL_ENABLING,
            purpose=LBL_PURPOSE,
            status="FAILED",
            errors=str(controlled_err),
        )
        return jsonify(ok=False, error=str(controlled_err))

    _write_state(state)

    try:
        session["wizard_step2_done"] = True
    except Exception as exc:
        _log("session_set_failed", error=str(exc))

    try:
        _live_log(
            "INFO",
            LBL_ENABLING,
            purpose=LBL_PURPOSE,
            status="SUCCESS",
            output=f"Local signing configured (Key ID {state.get('keyid') or state.get('signingkey') or ''})",
        )
    except Exception as exc:
        _log("live_log_final_failed", error=str(exc))

    return jsonify(ok=True, configured=True, **state)


@bp_sign.get("/status")
def status():
    state_path = _session_signing_state_path()
    if not state_path.exists():
        return jsonify(ok=True, enabled=False, configured=False)

    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _log("state_read_failed", error=str(exc))
        return jsonify(ok=True, enabled=False, configured=False)

    keyid = (data.get("keyid") or data.get("signingkey") or "").strip()

    return jsonify(
        ok=True,
        enabled=True,
        configured=True,
        keyid=keyid,
        signingkey=keyid,
        name=(data.get("name") or ""),
        email=(data.get("email") or ""),
        gpg=(data.get("gpg") or ""),
        home=(data.get("home") or ""),
        wrapper=(data.get("wrapper") or ""),
        imported=bool(data.get("imported")),
    )
