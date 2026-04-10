from __future__ import annotations

from typing import Any
from flask import Blueprint

HelperMap = dict[str, Any]


def create_repository_blueprint(helpers: HelperMap) -> Blueprint:
    bp = Blueprint("repository_routes", __name__)
    bp.add_url_rule(
        "/api/wizard/status", view_func=helpers["wizard_status"], methods=["GET"]
    )
    bp.add_url_rule(
        "/api/wizard/set-env", view_func=helpers["wizard_set_env"], methods=["POST"]
    )
    bp.add_url_rule(
        "/api/github/whoami", view_func=helpers["api_github_whoami"], methods=["POST"]
    )
    bp.add_url_rule(
        "/api/repo/create", view_func=helpers["api_repo_create"], methods=["POST"]
    )
    bp.add_url_rule(
        "/api/repo/set", view_func=helpers["api_repo_set"], methods=["POST"]
    )
    bp.add_url_rule(
        "/api/git/next-tag", view_func=helpers["api_git_next_tag"], methods=["POST"]
    )
    return bp
