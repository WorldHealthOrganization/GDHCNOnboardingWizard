from __future__ import annotations

import os
import subprocess
from typing import Any

from services.subprocess_guard import validate_subprocess_cmd


def build_hidden_subprocess_kwargs() -> dict[str, Any]:
    startupinfo = None
    creationflags = 0
    if os.name == "nt":
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = subprocess.SW_HIDE
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return {
        "startupinfo": startupinfo,
        "creationflags": creationflags,
    }


def run_command(
    cmd: list[str],
    *,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    text: bool = True,
    timeout: float | None = 120,
) -> subprocess.CompletedProcess[str]:
    kwargs = build_hidden_subprocess_kwargs()
    safe_cmd = validate_subprocess_cmd(cmd)
    return subprocess.run(
        safe_cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        env=env,
        timeout=timeout,
        creationflags=kwargs["creationflags"],
        startupinfo=kwargs["startupinfo"],
    )
