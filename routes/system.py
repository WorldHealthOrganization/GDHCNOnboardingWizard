from __future__ import annotations

import os
import threading
import time
from typing import Any, Callable

from flask import Blueprint, jsonify, request

HelperMap = dict[str, Any]


def create_system_blueprint(helpers: HelperMap) -> Blueprint:
    bp = Blueprint("system_routes", __name__)
    _read_pkg_version: Callable[[], str] = helpers["read_pkg_version"]
    _get_shutdown_token: Callable[[], str | None] = helpers["get_shutdown_token"]

    @bp.get("/healthz")
    def healthz():
        return jsonify(ok=True, status="healthy")

    @bp.get("/version")
    def version():
        return jsonify(ok=True, version=_read_pkg_version())

    @bp.post("/__shutdown__")
    def shutdown():
        token = request.headers.get("X-Auth", "")
        expected = _get_shutdown_token() or helpers["application_config"].get("SHUTDOWN_TOKEN", "")
        if not expected or token != expected:
            return jsonify(ok=False, error="forbidden"), 403

        def _do_exit() -> None:
            try:
                time.sleep(0.25)
            finally:
                os._exit(0)

        try:
            threading.Thread(target=_do_exit, daemon=True).start()
        except Exception:
            os._exit(0)
        return jsonify(ok=True)

    return bp
