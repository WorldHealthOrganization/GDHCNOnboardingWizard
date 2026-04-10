from __future__ import annotations

from typing import Any
from flask import Blueprint

HelperMap = dict[str, Any]


def create_gpg_blueprint(helpers: HelperMap) -> Blueprint:
    bp = Blueprint("gpg_routes", __name__)
    bp.add_url_rule("/gpg", view_func=helpers["gpg_page"], methods=["GET"])
    bp.add_url_rule("/gpg/parse", view_func=helpers["gpg_parse"], methods=["POST"])
    bp.add_url_rule(
        "/gpg/generate", view_func=helpers["gpg_generate"], methods=["POST"]
    )
    bp.add_url_rule(
        "/gpg/download", view_func=helpers["gpg_download"], methods=["POST"]
    )
    bp.add_url_rule(
        "/gpg/download/zip", view_func=helpers["gpg_download_zip"], methods=["POST"]
    )
    bp.add_url_rule(
        "/gpg/step2/existing", view_func=helpers["gpg_step2_existing"], methods=["GET"]
    )
    bp.add_url_rule(
        "/gpg/step2/new", view_func=helpers["gpg_step2_new"], methods=["GET"]
    )
    bp.add_url_rule("/gpg/output", view_func=helpers["gpg_output"], methods=["GET"])
    bp.add_url_rule(
        "/api/command-log", view_func=helpers["api_command_log"], methods=["GET"]
    )
    bp.add_url_rule(
        "/api/command-log/download",
        view_func=helpers["api_command_log_download"],
        methods=["POST"],
    )
    bp.add_url_rule(
        "/api/command-log/stream",
        view_func=helpers["api_command_log_stream"],
        methods=["GET"],
    )
    bp.add_url_rule(
        "/gpg/github",
        view_func=helpers["gpg_github_public_key_status"],
        methods=["POST"],
    )
    bp.add_url_rule(
        "/upload-dsc", view_func=helpers["upload_dsc"], methods=["GET", "POST"]
    )
    bp.add_url_rule(
        "/encryption/save", view_func=helpers["save_encryption"], methods=["POST"]
    )
    bp.add_url_rule(
        "/encryption/status", view_func=helpers["encryption_status"], methods=["GET"]
    )
    bp.add_url_rule(
        "/encryption/clear", view_func=helpers["clear_encryption"], methods=["POST"]
    )
    bp.add_url_rule(
        "/gpg/signing", view_func=helpers["gpg_signing_page"], methods=["GET"]
    )
    return bp
