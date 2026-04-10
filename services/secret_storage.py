from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Callable

DeviceProtect = Callable[[bytes], bytes] | None
DeviceUnprotect = Callable[[bytes], bytes] | None

_DEVICE_MAGIC = b"WBDP2"
_LEGACY_DEVICE_MAGICS = {b"WBDP1"}


class SecretStorageError(RuntimeError):
    """Raised when a persisted app secret cannot be recovered safely."""


def _safe_chmod(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_or_create_app_secret(
    secret_file: Path,
    *,
    env_secret: str | None = None,
    protect_bytes: DeviceProtect = None,
    unprotect_bytes: DeviceUnprotect = None,
    logger=None,
) -> bytes | str:
    """Return the Flask secret key without persisting plaintext on disk.

    Behavior:
    1. Use explicit environment override when present.
    2. Read a device-protected secret from disk when possible.
    3. On Windows/DPAPI-capable hosts, persist only protected bytes.
    4. If secure persistence is unavailable, fall back to a process-local secret
       rather than writing plaintext to disk.
    """
    if env_secret:
        return env_secret

    try:
        if secret_file.exists():
            data = secret_file.read_bytes()
            if data:
                if any(data.startswith(prefix) for prefix in _LEGACY_DEVICE_MAGICS):
                    if logger:
                        logger.warning("legacy_insecure_secret_detected", extra={"path": str(secret_file)})
                    raise SecretStorageError("Legacy insecure app secret detected")
                if protect_bytes is not None and not data.startswith(_DEVICE_MAGIC):
                    if logger:
                        logger.warning("legacy_plaintext_secret_detected", extra={"path": str(secret_file)})
                    raise SecretStorageError("Legacy plaintext app secret detected")
                if unprotect_bytes is None:
                    if logger:
                        logger.warning("secret_file_present_but_no_unprotect_support", extra={"path": str(secret_file)})
                    return secrets.token_bytes(32)
                try:
                    unwrapped = unprotect_bytes(data)
                except Exception as exc:  # pragma: no cover - platform-specific
                    if logger:
                        logger.warning("device_secret_unprotect_failed", extra={"path": str(secret_file), "error": str(exc)})
                    raise SecretStorageError("Stored app secret could not be unprotected") from exc
                if unwrapped:
                    return unwrapped
    except SecretStorageError:
        raise
    except OSError as exc:
        if logger:
            logger.warning("secret_file_read_failed", extra={"path": str(secret_file), "error": str(exc)})

    secret = secrets.token_bytes(32)

    if protect_bytes is None:
        if logger:
            logger.warning(
                "device_secret_persistence_unavailable",
                extra={"path": str(secret_file), "reason": "no_device_protection"},
            )
        return secret

    try:
        protected = protect_bytes(secret)
        if not protected:
            raise SecretStorageError("Device protection returned empty payload")
        secret_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = secret_file.with_suffix(secret_file.suffix + ".tmp")
        tmp.write_bytes(protected)
        _safe_chmod(tmp)
        tmp.replace(secret_file)
        _safe_chmod(secret_file)
        return secret
    except Exception as exc:
        if logger:
            logger.warning("device_secret_protect_failed", extra={"path": str(secret_file), "error": str(exc)})
        return secret
