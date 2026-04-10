from __future__ import annotations

from email.message import EmailMessage
import datetime
import os
import subprocess
import sys
from pathlib import Path
import unicodedata
from typing import Any, Callable

from flask import Blueprint, jsonify, render_template, request, session

HelperMap = dict[str, Any]


def _extract_navigation_helpers(helpers: HelperMap) -> dict[str, Any]:
    """Extract and return navigation helpers with proper typing."""
    return {
        "_ensure_csrf": helpers["ensure_csrf"],
        "_first_incomplete_step": helpers["first_incomplete_step"],
        "_guard_step": helpers["guard_step"],
        "_require_csrf_header": helpers["require_csrf_header"],
        "_check_rate_limit": helpers["check_rate_limit"],
        "_find_latest_onboarding_domain": helpers["find_latest_onboarding_domain"],
        "_get_gpg_public_for_session": helpers["get_gpg_public_for_session"],
        "_infer_country_code_from_repo_url": helpers["infer_country_code_from_repo_url"],
        "_session_dir": helpers["session_dir"],
        "build_onboarding_request_body": helpers["build_onboarding_request_body"],
        "build_onboarding_subject": helpers["build_onboarding_subject"],
        "normalize_environment": helpers["normalize_environment"],
        "default_onboarding_recipient": helpers["default_onboarding_recipient"],
        "DEFAULT_ONBOARDING_SUBJECT": helpers["DEFAULT_ONBOARDING_SUBJECT"],
        "PUBLIC_ASC_NAME": helpers["PUBLIC_ASC_NAME"],
        "resolve_domain_name": helpers["resolve_domain_name"],
        "error_json": helpers["error_json"],
    }


def _determine_country_code(session_data: dict, infer_func: Callable[[str], str], repo_url: str) -> str:
    """Determine participant code from session or repo URL."""
    country_code = (session_data.get("participant_code") or session_data.get("repo_iso3") or "").strip().upper()
    if not country_code:
        country_code = (session_data.get("dn_country") or "").strip().upper()
    if not country_code:
        try:
            dn_ctx = session_data.get("dn") or {}
            if isinstance(dn_ctx, dict):
                country_code = (dn_ctx.get("C") or "").strip().upper()
        except Exception:
            country_code = ""
    if not country_code:
        country_code = infer_func(repo_url)
    return country_code


def _resolve_onboarding_domain(find_domain_func: Callable[[], str], resolve_func: Callable[[str], str]) -> str:
    """Resolve the latest onboarding domain."""
    try:
        latest_domain = find_domain_func()
        return resolve_func(latest_domain)
    except Exception:
        return ""



def _materialize_attachment(
    draft_dir: Path,
    filename: str,
    payload_bytes: bytes,
) -> Path:
    """Write an attachment to disk and return the path."""
    target = draft_dir / filename
    target.write_bytes(payload_bytes)
    return target


def _normalize_email_body_text(body_text: str) -> str:
    """Normalize edited email text so desktop clients render characters consistently."""
    return unicodedata.normalize("NFC", str(body_text or ""))


def _open_draft_target(eml_path: Path) -> tuple[bool, str]:
    """Open the draft file using the Windows default mail handler."""
    if os.name != "nt":
        return False, "eml"
    try:
        os.startfile(str(eml_path))  # type: ignore[attr-defined]
        return True, "eml"
    except Exception:
        return False, "eml"


def create_navigation_blueprint(helpers: HelperMap) -> Blueprint:
    bp = Blueprint("navigation_routes", __name__)

    nav_helpers = _extract_navigation_helpers(helpers)

    # Extract individual helpers for cleaner code
    _ensure_csrf = nav_helpers["_ensure_csrf"]
    _first_incomplete_step = nav_helpers["_first_incomplete_step"]
    _guard_step = nav_helpers["_guard_step"]
    _require_csrf_header = nav_helpers["_require_csrf_header"]
    _check_rate_limit = nav_helpers["_check_rate_limit"]
    _find_latest_onboarding_domain = nav_helpers["_find_latest_onboarding_domain"]
    _get_gpg_public_for_session = nav_helpers["_get_gpg_public_for_session"]
    _infer_country_code_from_repo_url = nav_helpers["_infer_country_code_from_repo_url"]
    _session_dir = nav_helpers["_session_dir"]
    build_onboarding_request_body = nav_helpers["build_onboarding_request_body"]
    build_onboarding_subject = nav_helpers["build_onboarding_subject"]
    normalize_environment = nav_helpers["normalize_environment"]
    default_onboarding_recipient = nav_helpers["default_onboarding_recipient"]
    DEFAULT_ONBOARDING_SUBJECT = nav_helpers["DEFAULT_ONBOARDING_SUBJECT"]
    PUBLIC_ASC_NAME = nav_helpers["PUBLIC_ASC_NAME"]
    resolve_domain_name = nav_helpers["resolve_domain_name"]
    error_json = nav_helpers["error_json"]

    @bp.get("/")
    def home():
        return render_template("home.html", csrf=_ensure_csrf())

    @bp.get("/manual")
    @bp.get("/user-guidance")
    def user_guidance_page():
        section = (request.args.get("section") or "home").strip().lower()
        valid_sections = {"home", "onboarding", "post-onboarding", "dsc", "repo", "gpg"}
        if section not in valid_sections:
            section = "home"
        return render_template("user_guidance.html", csrf=_ensure_csrf(), section=section)

    @bp.get("/pre-onboarding")
    def pre_onboarding():
        current = _first_incomplete_step()
        return render_template(
            "pre_onboarding.html",
            csrf=_ensure_csrf(),
            current_step=current,
            max_step=current,
        )

    @bp.get("/api/onboarding/state")
    def onboarding_state():
        step1_done = bool(session.get("wizard_step1_done"))
        step2_done = bool(session.get("wizard_step2_done"))
        step3_done = bool(session.get("wizard_step3_done"))
        step4_done = bool(session.get("wizard_step4_done"))
        step5_done = bool(session.get("wizard_step5_done"))

        first_incomplete = _first_incomplete_step()
        continue_map = {
            1: "/repo",
            2: "/gpg",
            3: "/wizard",
            4: "/gitpush",
            5: "/onboarding-request",
        }

        has_context = any(
            str(session.get(key) or "").strip()
            for key in ("gitpush_repo", "participant_code", "environment", "repo_mode")
        )
        try:
            workspace = _session_dir()
            has_context = has_context or any(workspace.iterdir())
        except Exception:
            has_context = has_context or False

        if step5_done:
            status = "completed"
        elif any((step1_done, step2_done, step3_done, step4_done)) or has_context:
            status = "in_progress"
        else:
            status = "not_started"

        return jsonify(
            ok=True,
            status=status,
            step_state={
                "step1_done": step1_done,
                "step2_done": step2_done,
                "step3_done": step3_done,
                "step4_done": step4_done,
                "step5_done": step5_done,
            },
            first_incomplete=first_incomplete,
            continue_url=continue_map.get(first_incomplete, "/pre-onboarding"),
            fresh_url="/pre-onboarding",
        )

    @bp.get("/wizard")
    def wizard():
        guarded = _guard_step(3)
        if guarded:
            return guarded
        return render_template(
            "index.html",
            csrf=_ensure_csrf(),
            env=session.get("environment", ""),
            env_locked=bool(session.get("env_locked")),
        )

    @bp.get("/post-onboarding")
    def post_onboarding():
        return render_template(
            "post_onboarding.html",
            csrf=_ensure_csrf(),
        )

    @bp.get("/repo")
    def repo_setup():
        return render_template(
            "repo_setup.html",
            csrf=_ensure_csrf(),
            current_step=1,
            max_step=_first_incomplete_step(),
            repo=session.get("gitpush_repo", ""),
            env=session.get("environment", ""),
            repo_mode=session.get("repo_mode", "existing"),
            repo_iso3=session.get("repo_iso3", ""),
            repo_created=bool(session.get("repo_created", False)),
            repo_message=session.get("repo_message", ""),
        )

    @bp.get("/onboarding-request")
    def onboarding_request_page():
        guarded = _guard_step(5)
        if guarded:
            return guarded

        public_text, _ = _get_gpg_public_for_session()
        repo_url = session.get("gitpush_repo") or ""
        default_to = default_onboarding_recipient()
        base_subject = DEFAULT_ONBOARDING_SUBJECT

        country_code = _determine_country_code(session, _infer_country_code_from_repo_url, repo_url)
        environment = normalize_environment(session.get("environment") or "")
        default_subject = build_onboarding_subject(
            country_code, environment, base_subject
        )

        domain = _resolve_onboarding_domain(_find_latest_onboarding_domain, resolve_domain_name)

        default_body = build_onboarding_request_body(
            environment=environment,
            domain=domain,
            repo_url=repo_url,
            public_text=public_text,
            include_public_key=True,
        )

        return render_template(
            "onboarding_request.html",
            csrf=_ensure_csrf(),
            current_step=5,
            max_step=_first_incomplete_step(),
            default_to=default_to,
            default_cc="",
            default_subject=default_subject,
            default_body=default_body,
            repo_url=repo_url,
            default_environment=environment,
            default_country=country_code,
        )

    @bp.post("/onboarding-request/send")
    def onboarding_request_send():
        _require_csrf_header()

        allowed, msg = _check_rate_limit(
            "onboarding_request_send", max_requests=5, window=3600
        )
        if not allowed:
            return error_json(msg, status=429, code="rate_limit")

        guarded = _guard_step(5)
        if guarded:
            return error_json(
                "Please complete the earlier onboarding steps before sending the email.",
                status=409,
                code="wizard_step_incomplete",
            )

        payload = request.get_json(force=True, silent=True) or request.form.to_dict()
        to_addr = (payload.get("to") or "").strip()
        cc_addr = (payload.get("cc") or "").strip()
        subject = (payload.get("subject") or DEFAULT_ONBOARDING_SUBJECT).strip()
        body = payload.get("body") or ""
        attach_gpg = bool(payload.get("attach_gpg", True))
        attach_repo = bool(payload.get("attach_repo", True))

        if not to_addr:
            return error_json("Recipient is required.", status=400, code="missing_to")

        draft_dir = _session_dir() / "email_drafts"
        draft_dir.mkdir(parents=True, exist_ok=True)


        attached: list[str] = []
        mail = EmailMessage()
        mail["To"] = to_addr
        if cc_addr:
            mail["Cc"] = cc_addr
        mail["Subject"] = subject or DEFAULT_ONBOARDING_SUBJECT
        mail["X-Unsent"] = "1"
        body_text = _normalize_email_body_text(str(body))
        mail.set_content(body_text or "Onboarding/participation request from WHO Onboarding Wizard.")

        public_text, public_path = _get_gpg_public_for_session()
        if attach_gpg and public_text:
            filename = PUBLIC_ASC_NAME
            payload_bytes = public_text.encode("utf-8", "ignore")
            if public_path is not None and Path(public_path).exists():
                filename = Path(public_path).name or filename
                payload_bytes = Path(public_path).read_bytes()
                attachment_path = Path(public_path)
            else:
                attachment_path = _materialize_attachment(draft_dir, filename, payload_bytes)
            mail.add_attachment(
                payload_bytes,
                maintype="application",
                subtype="pgp-keys",
                filename=filename,
            )
            attached.append(filename)

        repo_url = (session.get("gitpush_repo") or "").strip()
        if attach_repo and repo_url:
            repo_name = "repository.txt"
            repo_file = _materialize_attachment(
                draft_dir,
                repo_name,
                (repo_url + "\n").encode("utf-8"),
            )
            mail.add_attachment(
                repo_file.read_bytes(),
                maintype="text",
                subtype="plain",
                filename=repo_name,
            )
            attached.append(repo_name)

        timestamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%d-%H%M%S")
        eml_path = draft_dir / f"onboarding-request-{timestamp}.eml"
        eml_path.write_bytes(mail.as_bytes())

        opened = False
        opened_mode = "eml"
        try:
            opened, opened_mode = _open_draft_target(eml_path)
        except Exception:
            opened = False
            opened_mode = "eml"


        session["wizard_step5_done"] = True
        session["email_sent"] = True
        return jsonify(
            ok=True,
            opened=opened,
            opened_mode=opened_mode,
            eml=str(eml_path),
            attached=attached,
        )



    return bp
