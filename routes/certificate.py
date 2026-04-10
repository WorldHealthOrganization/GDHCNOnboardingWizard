from __future__ import annotations

from typing import Any
from flask import Blueprint

HelperMap = dict[str, Any]


def create_certificate_blueprint(helpers: HelperMap) -> Blueprint:
    bp = Blueprint("certificate_routes", __name__)
    bp.add_url_rule(
        "/generate",
        view_func=helpers["generate_certs"],
        methods=["POST"],
        endpoint="generate_certs",
    )
    bp.add_url_rule(
        "/download/<kind>", view_func=helpers["download_archive"], methods=["GET"]
    )
    return bp
