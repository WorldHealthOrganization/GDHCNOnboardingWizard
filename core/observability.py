import json
import logging
import logging.handlers
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from flask import g, has_request_context, request, session


class RequestContextFilter(logging.Filter):
    """Attach request metadata to log records when a request context exists."""

    def __init__(self, swallow_exception: Callable[[], None]):
        super().__init__()
        self._swallow_exception = swallow_exception

    def filter(self, record: logging.LogRecord) -> bool:  # pragma: no cover - tiny shim
        record.request_id = "-"
        record.request_method = "-"
        record.request_path = "-"
        if has_request_context():
            try:
                record.request_id = getattr(g, "request_id", None) or "-"
                record.request_method = request.method or "-"
                record.request_path = request.path or "-"
            except Exception:
                self._swallow_exception()
        return True


def make_log_formatter(fmt: str) -> logging.Formatter:
    return logging.Formatter(fmt)


def ensure_secure_file_exists(path: Path, secure_file_permissions: Callable[[Path], None]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags, 0o600)
    os.close(fd)
    secure_file_permissions(path)


def current_request_id() -> str | None:
    if not has_request_context():
        return None
    rid = getattr(g, "request_id", None)
    if not rid:
        return None
    return str(rid)


def coerce_request_id(value: str | None) -> str:
    raw = (value or "").strip()
    if raw and re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", raw):
        return raw
    return f"req-{uuid.uuid4().hex}"


def configure_application_logging(
    audit_log_dir: Path,
    ensure_private_dir: Callable[[Path], None],
    secure_file_permissions: Callable[[Path], None],
    swallow_exception: Callable[[], None],
) -> logging.Logger:
    ensure_private_dir(audit_log_dir)

    app_logger = logging.getLogger("wizard")
    if app_logger.handlers:
        return app_logger

    app_logger.setLevel(logging.INFO)

    stream_handler = logging.StreamHandler()
    stream_handler.addFilter(RequestContextFilter(swallow_exception))
    stream_handler.setFormatter(
        make_log_formatter("%(asctime)s %(levelname)s [rid=%(request_id)s] %(message)s")
    )
    app_logger.addHandler(stream_handler)

    try:
        app_log_path = audit_log_dir / "application.log"
        ensure_secure_file_exists(app_log_path, secure_file_permissions)
        file_handler = logging.handlers.RotatingFileHandler(
            app_log_path,
            maxBytes=10 * 1024 * 1024,
            backupCount=20,
            encoding="utf-8",
        )
        file_handler.addFilter(RequestContextFilter(swallow_exception))
        file_handler.setFormatter(
            make_log_formatter(
                "%(asctime)s %(levelname)s [rid=%(request_id)s] %(message)s"
            )
        )
        app_logger.addHandler(file_handler)
        secure_file_permissions(app_log_path)
    except Exception:
        swallow_exception()

    app_logger.propagate = False
    return app_logger


def setup_security_logging(
    audit_log_dir: Path,
    secure_file_permissions: Callable[[Path], None],
    swallow_exception: Callable[[], None],
) -> logging.Logger:
    """Configure rotating JSON-based security audit logger."""
    try:
        audit_log_dir.mkdir(parents=True, exist_ok=True)
    except Exception:
        swallow_exception()

    security_logger = logging.getLogger("security_audit")
    if security_logger.handlers:
        return security_logger

    try:
        audit_log_path = audit_log_dir / "security_audit.log"
        ensure_secure_file_exists(audit_log_path, secure_file_permissions)
        handler = logging.handlers.RotatingFileHandler(
            audit_log_path,
            maxBytes=10 * 1024 * 1024,
            backupCount=50,
            encoding="utf-8",
        )
        handler.addFilter(RequestContextFilter(swallow_exception))
        formatter = make_log_formatter(
            '{"timestamp":"%(asctime)s","level":"%(levelname)s","request_id":"%(request_id)s","event":%(message)s}'
        )
        handler.setFormatter(formatter)
        security_logger.addHandler(handler)
        secure_file_permissions(audit_log_path)
        security_logger.setLevel(logging.INFO)
        security_logger.propagate = False
    except Exception:
        swallow_exception()

    return security_logger


class SecurityEventLogger:
    """Centralized security event logging (no secrets)."""

    def __init__(
        self,
        security_audit: logging.Logger,
        swallow_exception: Callable[[], None],
        request_id_getter: Callable[[], str | None] = current_request_id,
    ):
        self._security_audit = security_audit
        self._swallow_exception = swallow_exception
        self._request_id_getter = request_id_getter

    def _log(self, event_type: str, **fields: Any) -> None:
        try:
            payload = {
                "event_type": event_type,
                "session_id": session.get("sid"),
                "ip": request.remote_addr,
                "path": request.path,
                "user_agent": request.headers.get("User-Agent"),
                "timestamp": time.time(),
                "request_id": self._request_id_getter(),
                "method": request.method,
            }
            payload.update(fields)
            self._security_audit.info(json.dumps(payload))
        except Exception:
            self._swallow_exception()

    def cert_generation(self, env: str, domain: str, cert_names, dn_fields: dict) -> None:
        self._log(
            "CERT_GENERATED",
            env=env,
            domain=domain,
            cert_names=list(cert_names or []),
            dn=dn_fields or {},
        )

    def gpg_generation(self, mode: str, fingerprint: str, key_id: str) -> None:
        self._log(
            "GPG_GENERATED",
            mode=mode,
            fingerprint=fingerprint,
            key_id=key_id,
        )

    def git_push(
        self, repo_url: str, branch: str, tag: str, success: bool, code: str | None = None
    ) -> None:
        self._log(
            "GIT_PUSH",
            repo=repo_url,
            branch=branch,
            tag=tag,
            success=success,
            code=code,
        )

    def dsc_operation(self, action: str, env: str, country: str, success: bool) -> None:
        self._log(
            "DSC_OPERATION",
            action=action,
            env=env,
            country=country,
            success=success,
        )

    def wipe(self, full: bool, ok: bool, errors=None) -> None:
        self._log(
            "SESSION_WIPE",
            full=full,
            ok=ok,
            errors=errors or [],
        )

    def csrf_failure(self, reason: str) -> None:
        self._log(
            "CSRF_FAILURE",
            reason=reason,
        )

    def rate_limit(self, endpoint: str) -> None:
        self._log(
            "RATE_LIMIT",
            endpoint=endpoint,
        )

    def intrusion(self, kind: str, details: dict | None = None) -> None:
        self._log(
            "INTRUSION",
            kind=kind,
            details=details or {},
        )
