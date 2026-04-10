from __future__ import annotations

import os
import shutil
import stat
from pathlib import Path
from typing import Callable

DeleteResult = tuple[bool, bool, str]


def is_path_within(base: Path, target: Path) -> bool:
    try:
        target.resolve().relative_to(base.resolve())
        return True
    except Exception:
        return False


def delete_session_tree(
    base: Path, target: Path, swallow_exception: Callable[[], None]
) -> DeleteResult:
    if not is_path_within(base, target):
        return False, False, "Unsafe path"

    def _onerror(func, path, exc_info):
        try:
            os.chmod(path, stat.S_IWRITE)
            func(path)
        except Exception:
            swallow_exception()

    existed = target.exists()
    if existed:
        shutil.rmtree(target, onerror=_onerror)
    still_exists = target.exists()

    if existed and not still_exists:
        return True, True, "All session data deleted"
    if not existed:
        return True, False, "Nothing to delete"
    return False, False, "Delete attempted but directory still exists"


def permission_status(path: Path) -> tuple[bool, str]:
    if not path.exists():
        return False, f"Path not found: {path.name}"
    try:
        current_mode = stat.S_IMODE(os.stat(path).st_mode)
        is_secure = current_mode == 0o700
        return is_secure, f"Mode: {oct(current_mode)}"
    except Exception as exc:
        return False, f"Error checking mode: {exc}"
