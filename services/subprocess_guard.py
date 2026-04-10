from __future__ import annotations

import os
from pathlib import Path

_ALLOWED_BINARIES = {
    "git",
    "git.exe",
    "gpg",
    "gpg.exe",
    "gpgconf",
    "gpgconf.exe",
    "python",
    "python.exe",
    "python3",
}


class UnsafeSubprocessError(ValueError):
    """Raised when a subprocess invocation fails policy checks."""


def _is_safe_executable(executable: str) -> bool:
    name = Path(executable).name.lower()
    if name in _ALLOWED_BINARIES:
        return True
    # Allow absolute paths to embedded tools under resources/bin or Python envs.
    try:
        path = Path(executable)
        if not path.is_absolute():
            return False
        parts = {part.lower() for part in path.parts}
        return bool(parts.intersection({"resources", "bin", "python", "gnupg", "git"}))
    except Exception:
        return False


def validate_subprocess_cmd(cmd: list[str] | tuple[str, ...]) -> list[str]:
    if not cmd:
        raise UnsafeSubprocessError("Empty command")
    normalized = [str(part) for part in cmd]
    executable = normalized[0].strip()
    if not executable:
        raise UnsafeSubprocessError("Missing executable")
    if not _is_safe_executable(executable):
        raise UnsafeSubprocessError(f"Executable not allowed: {executable}")
    for part in normalized:
        if any(ch in part for ch in ("\x00", "\n", "\r")):
            raise UnsafeSubprocessError("Command arguments contain prohibited control characters")
        if len(part) > 8192:
            raise UnsafeSubprocessError("Command argument too long")
    return normalized
