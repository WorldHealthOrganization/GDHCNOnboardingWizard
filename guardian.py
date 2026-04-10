import hashlib
import hmac
import json
import os
import time
from functools import wraps
from pathlib import Path

from flask import has_request_context, jsonify, redirect, request, session, url_for
from werkzeug.routing import BuildError

EXEMPT_PATHS = {
    "/healthz",
    "/version",
    "/dsc-health",
    "/__guardian/status",
}

EXEMPT_PREFIXES = ("/static/",)

SHUTDOWN_PATHS = (
    "/__shutdown__",
    "/__control/shutdown",
    "/shutdown",
)

# GET endpoints that can leak sensitive data (downloads, logs).
SENSITIVE_GET_PREFIXES = ("/download", "/api/command-log")


_GUARDIAN_TOKEN = None
_HMAC_SECRET = None
_SHUTDOWN_TOKEN = None
_BOOTSTRAP_LOADED = False
_BOOTSTRAP_REQUIRED = False
_BOOTSTRAP_ERROR = ""


def _load_bootstrap_secrets() -> None:
    global _GUARDIAN_TOKEN, _HMAC_SECRET, _SHUTDOWN_TOKEN, _BOOTSTRAP_LOADED, _BOOTSTRAP_REQUIRED, _BOOTSTRAP_ERROR
    if _BOOTSTRAP_LOADED:
        return
    _BOOTSTRAP_LOADED = True

    env_bootstrap_path = os.environ.get("WIZARD_BOOTSTRAP_SECRETS_FILE")
    env_guardian_token = os.environ.get("WIZARD_GUARDIAN_TOKEN") or os.environ.get("GUARDIAN_TOKEN")
    env_hmac_secret = os.environ.get("WIZARD_HMAC_SECRET")
    env_shutdown_token = os.environ.get("WIZARD_SHUTDOWN_TOKEN") or os.environ.get("SHUTDOWN_TOKEN")
    require_env = (os.environ.get("WIZARD_REQUIRE_GUARDIAN") or "").strip().lower()
    _BOOTSTRAP_REQUIRED = require_env in {"1", "true", "yes", "on"} or any(
        [env_bootstrap_path, env_guardian_token, env_hmac_secret, env_shutdown_token]
    )

    bootstrap_path = os.environ.pop("WIZARD_BOOTSTRAP_SECRETS_FILE", None)
    payload = {}
    if bootstrap_path:
        try:
            path = Path(bootstrap_path)
            raw = path.read_text(encoding="utf-8")
            payload = json.loads(raw) if raw else {}
        except Exception as exc:
            payload = {}
            _BOOTSTRAP_ERROR = str(exc)
        finally:
            try:
                Path(bootstrap_path).unlink(missing_ok=True)
            except Exception:
                pass

    _GUARDIAN_TOKEN = str(payload.get("guardianToken") or "").strip() or os.environ.pop("WIZARD_GUARDIAN_TOKEN", None) or os.environ.pop("GUARDIAN_TOKEN", None)
    _HMAC_SECRET = str(payload.get("hmacSecret") or "").strip() or os.environ.pop("WIZARD_HMAC_SECRET", None)
    _SHUTDOWN_TOKEN = str(payload.get("shutdownToken") or "").strip() or os.environ.pop("WIZARD_SHUTDOWN_TOKEN", None) or os.environ.pop("SHUTDOWN_TOKEN", None)

    if _BOOTSTRAP_REQUIRED and (not _GUARDIAN_TOKEN or not _HMAC_SECRET or not _SHUTDOWN_TOKEN):
        if not _BOOTSTRAP_ERROR:
            _BOOTSTRAP_ERROR = "guardian bootstrap secrets are missing or incomplete"


def get_guardian_token() -> str | None:
    _load_bootstrap_secrets()
    return _GUARDIAN_TOKEN


def get_hmac_secret() -> str | None:
    _load_bootstrap_secrets()
    return _HMAC_SECRET


def get_shutdown_token() -> str | None:
    _load_bootstrap_secrets()
    return _SHUTDOWN_TOKEN


def guardian_bootstrap_required() -> bool:
    _load_bootstrap_secrets()
    return _BOOTSTRAP_REQUIRED


def guardian_bootstrap_healthy() -> bool:
    _load_bootstrap_secrets()
    return bool(_GUARDIAN_TOKEN and _HMAC_SECRET and _SHUTDOWN_TOKEN)


def guardian_bootstrap_error() -> str:
    _load_bootstrap_secrets()
    return _BOOTSTRAP_ERROR


def _is_exempt(path: str) -> bool:
    if not path:
        return True
    if path in EXEMPT_PATHS:
        return True
    if path.startswith(EXEMPT_PREFIXES):
        return True
    if path.startswith(SHUTDOWN_PATHS):
        return True
    return False


def _path_with_query() -> str:
    qs = request.query_string.decode("utf-8", "ignore")
    return f"{request.path}?{qs}" if qs else (request.path or "")


_NONCES: dict[str, int] = {}
_NONCE_TTL_S = 30
_NONCE_MAX = 2048


def _nonce_seen(nonce: str, now_s: int) -> bool:
    # Cheap replay guard; single-user app so in-memory is enough.
    if nonce in _NONCES:
        return True

    _NONCES[nonce] = now_s

    if len(_NONCES) < _NONCE_MAX:
        return False

    cutoff = now_s - _NONCE_TTL_S
    # Fixed SonarLint S7504: Build a list of keys to delete to avoid dictionary size change during iteration
    expired_keys = [k for k, v in _NONCES.items() if v < cutoff]
    for k in expired_keys:
        _NONCES.pop(k, None)
    return False


def _deny(msg: str = "Access Denied"):
    return jsonify(ok=False, error=msg), 403


def _verify_signature(secret: str, token: str):
    ts = (request.headers.get("X-Wizard-TS") or "").strip()
    nonce = (request.headers.get("X-Wizard-Nonce") or "").strip()
    sig = (request.headers.get("X-Wizard-Signature") or "").strip()

    if not ts or not nonce or not sig:
        return _deny()

    try:
        ts_i = int(ts)
    except (TypeError, ValueError):
        return _deny()

    now = int(time.time())
    if abs(now - ts_i) > 30:
        return _deny()

    if not (16 <= len(nonce) <= 128):
        return _deny()
    if any(c not in "0123456789abcdefABCDEF" for c in nonce):
        return _deny()
    if _nonce_seen(nonce, now):
        return _deny()

    payload = f"{request.method}\n{_path_with_query()}\n{ts}\n{nonce}\n{token}"
    expected = hmac.new(
        secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(expected, sig):
        return _deny()

    return None


def _needs_token(strict: bool, method: str, path: str) -> bool:
    """Helper to determine if the current request requires token validation."""
    if strict or method in ("POST", "PUT", "PATCH", "DELETE"):
        return True
    if method == "GET" and path.startswith(SENSITIVE_GET_PREFIXES):
        return True
    return False


def enforce_guardian_attestation():
    token = get_guardian_token()
    secret = get_hmac_secret()
    path = request.path or ""

    if _is_exempt(path):
        return None

    required = guardian_bootstrap_required()
    healthy = guardian_bootstrap_healthy()

    if required and not healthy:
        return _deny("Application bootstrap security is unavailable")

    strict = bool(secret)

    # 1. Handle missing tokens upfront
    if not token:
        if strict or required:
            return _deny()
        return None

    # 2. Check if this specific route/method requires a token
    if not _needs_token(strict or required, request.method, path):
        return None

    # 3. Validate the token header
    hdr = request.headers.get("X-Wizard-Token") or request.headers.get(
        "X-Guardian-Token"
    )
    if hdr != token:
        return _deny()

    # 4. Validate HMAC signature if in strict mode
    if strict or required:
        if secret is None:
            return _deny()
        return _verify_signature(secret, token)

    return None


_GUARDIAN_FLOWS_KEY = "_guardian_flows"


def _get_flows(create: bool = False) -> dict:
    flows = session.get(_GUARDIAN_FLOWS_KEY)
    if not isinstance(flows, dict):
        flows = {}
    if create:
        session[_GUARDIAN_FLOWS_KEY] = flows
    return flows


def mark_flow_step(flow: str, step: str) -> None:
    if not flow or not step:
        return

    flows = _get_flows(create=True)
    done = set(flows.get(flow) or [])
    done.add(step)
    flows[flow] = sorted(done)
    session[_GUARDIAN_FLOWS_KEY] = flows


def clear_flow_steps(flow: str | None = None) -> None:
    flows = session.get(_GUARDIAN_FLOWS_KEY)
    if not isinstance(flows, dict):
        return

    if flow is None:
        session.pop(_GUARDIAN_FLOWS_KEY, None)
        return

    flows.pop(flow, None)
    session[_GUARDIAN_FLOWS_KEY] = flows


# Fixed Pylance typing: change `redirect_endpoint: str = None` to `redirect_endpoint: str | None = None`
def require_flow_steps(
    flow: str, *required_steps: str, redirect_endpoint: str | None = None
):
    required = {s for s in required_steps if s}

    def missing_steps():
        flows = _get_flows()
        completed = set(flows.get(flow) or [])
        return sorted(required - completed)

    def deny(missing):
        if redirect_endpoint:
            try:
                return redirect(url_for(redirect_endpoint))
            except BuildError:
                # Fixed Bandit B110: Catch specific Werkzeug BuildError instead of broad Exception
                pass
        return (
            jsonify(
                ok=False,
                error="Guardian flow enforcement: missing prerequisite steps.",
                flow=flow,
                missing=missing,
            ),
            403,
        )

    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            missing = missing_steps()
            if missing:
                return deny(missing)
            return fn(*args, **kwargs)

        return wrapped

    if has_request_context():
        missing = missing_steps()
        if missing:
            return deny(missing)
        return None

    return decorator
