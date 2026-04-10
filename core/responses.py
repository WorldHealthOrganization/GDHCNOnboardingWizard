from __future__ import annotations

from typing import Any
from flask import g, has_request_context, jsonify


def _response_request_id() -> str | None:
    if not has_request_context():
        return None
    rid = getattr(g, "request_id", None)
    if not rid:
        return None
    return str(rid)


def ok_json(*, status: int = 200, **data: Any):
    payload = {"ok": True}
    request_id = _response_request_id()
    if request_id:
        payload["request_id"] = request_id
    payload.update(data)
    return jsonify(payload), status


def error_json(
    message: str, *, status: int = 400, code: str | None = None, **data: Any
):
    payload = {"ok": False, "error": message}
    request_id = _response_request_id()
    if request_id:
        payload["request_id"] = request_id
    if code:
        payload["code"] = code
    payload.update(data)
    return jsonify(payload), status
