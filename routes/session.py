from __future__ import annotations

from typing import Any
from flask import Blueprint

HelperMap = dict[str, Any]


def create_session_blueprint(helpers: HelperMap) -> Blueprint:
    bp = Blueprint("session_routes", __name__)
    bp.add_url_rule(
        "/session/wipe", view_func=helpers["wipe_session"], methods=["POST"]
    )
    bp.add_url_rule(
        "/session/wipe-post-onboarding",
        view_func=helpers["wipe_session_post_onboarding"],
        methods=["POST"],
    )
    bp.add_url_rule(
        "/session/wipe-gpg", view_func=helpers["wipe_gpg_session"], methods=["POST"]
    )
    bp.add_url_rule(
        "/session/onboarding/reset",
        view_func=helpers["reset_onboarding"],
        methods=["POST"],
    )
    bp.add_url_rule("/gitpush", view_func=helpers["gitpush_page"], methods=["GET"])
    bp.add_url_rule(
        "/gitpush",
        view_func=helpers["gitpush_exec"],
        methods=["POST"],
        endpoint="gitpush_exec",
    )
    bp.add_url_rule(
        "/invite-tng-bot", view_func=helpers["invite_tng_bot"], methods=["POST"]
    )
    bp.add_url_rule(
        "/invite-tng-bot/status",
        view_func=helpers["invite_tng_bot_status"],
        methods=["POST"],
    )
    bp.add_url_rule(
        "/api/delete-everything",
        view_func=helpers["delete_everything"],
        methods=["POST"],
    )
    bp.add_url_rule("/csrf", view_func=helpers["csrf_route"], methods=["GET"])
    bp.add_url_rule(
        "/api/integrity_check", view_func=helpers["integrity_check"], methods=["GET"]
    )
    bp.add_url_rule(
        "/api/file_integrity", view_func=helpers["file_integrity"], methods=["GET"]
    )
    return bp
