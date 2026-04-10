from __future__ import annotations

from typing import Any, Callable
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request

from flask import Blueprint, jsonify, redirect, render_template, request, session

HelperMap = dict[str, Any]


def create_proxy_blueprint(helpers: HelperMap) -> Blueprint:
    bp = Blueprint("proxy_routes", __name__)

    _load_proxy_config: Callable[[], dict[str, Any]] = helpers["load_proxy_config"]
    _save_proxy_config: Callable[[dict[str, Any]], None] = helpers["save_proxy_config"]
    _merge_no_proxy: Callable[[str], str] = helpers["merge_no_proxy"]
    _build_url_opener = helpers["build_url_opener"]
    _proxy_label = helpers["proxy_label"]
    _require_csrf_header: Callable[[], None] = helpers["require_csrf_header"]
    _ensure_csrf: Callable[[], str] = helpers["ensure_csrf"]
    _trust_base_url: Callable[[str], str] = helpers["trust_base_url"]
    _swallow_exception: Callable[[], None] = helpers["swallow_exception"]
    _validate_proxy_url: Callable[[str], tuple[bool, str]] = helpers["validate_proxy_url"]
    DEFAULT_TLS_CLIENT_CONTEXT = helpers["DEFAULT_TLS_CLIENT_CONTEXT"]
    GITHUB_ACCEPT = helpers["GITHUB_ACCEPT"]

    def _proxy_test_github() -> dict[str, Any]:
        opener, pinfo = _build_url_opener(DEFAULT_TLS_CLIENT_CONTEXT)
        url = "https://api.github.com/rate_limit"
        req = urllib.request.Request(url, method="GET")
        req.add_header("Accept", GITHUB_ACCEPT)
        req.add_header("User-Agent", "who-onboarding-wizard/1.0")
        try:
            with opener.open(req, timeout=20) as resp:  # nosec B310
                return {
                    "ok": True,
                    "status": int(getattr(resp, "status", 200) or 200),
                    "proxy": _proxy_label(pinfo),
                }
        except urllib.error.HTTPError as exc:  # type: ignore[attr-defined]
            return {
                "ok": False,
                "status": int(getattr(exc, "code", 0) or 0),
                "proxy": _proxy_label(pinfo),
                "error": str(exc),
            }
        except Exception as exc:
            return {
                "ok": False,
                "status": None,
                "proxy": _proxy_label(pinfo),
                "error": str(exc),
            }

    def _proxy_test_trust() -> dict[str, Any]:
        env = (session.get("environment") or "DEV").strip().upper()
        try:
            base = _trust_base_url(env)
        except Exception:
            base = _trust_base_url("DEV")
        url = base.rstrip("/") + "/"

        host = urllib.parse.urlsplit(url).hostname or ""
        try:
            addrs = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
            ips = sorted(
                {str(addr[4][0]) for addr in addrs if addr and addr[4] and addr[4][0]}
            )
            dns_info = "OK " + (", ".join(ips[:6]) if ips else "")
        except Exception as exc:
            dns_info = "FAIL " + str(exc)

        opener, pinfo = _build_url_opener(DEFAULT_TLS_CLIENT_CONTEXT)
        req = urllib.request.Request(url, method="GET")
        try:
            with opener.open(req, timeout=15) as resp:  # nosec B310
                return {
                    "ok": True,
                    "status": int(getattr(resp, "status", 200) or 200),
                    "host": host,
                    "dns": dns_info,
                    "proxy": _proxy_label(pinfo),
                }
        except urllib.error.HTTPError as exc:  # type: ignore[attr-defined]
            return {
                "ok": True,
                "status": int(getattr(exc, "code", 0) or 0),
                "host": host,
                "dns": dns_info,
                "proxy": _proxy_label(pinfo),
                "error": str(exc),
            }
        except Exception as exc:
            msg = str(exc)
            up = msg.upper()
            mtls_like = False
            try:
                if isinstance(exc, ssl.SSLError) and (
                    "CERTIFICATE_REQUIRED" in up
                    or "ALERT CERTIFICATE REQUIRED" in up
                    or "TLSV13_ALERT_CERTIFICATE_REQUIRED" in up
                    or "HANDSHAKE FAILURE" in up
                ):
                    mtls_like = True
            except Exception:
                _swallow_exception()

            if (
                mtls_like
                or "WINERROR 10053" in up
                or ("10053" in up and "ABORT" in up)
                or "WINERROR 10054" in up
                or ("10054" in up and ("RESET" in up or "CONNECTION" in up))
                or "ECONNRESET" in up
                or "CONNECTION RESET" in up
                or "CONNECTION WAS ABORTED" in up
            ):
                return {
                    "ok": True,
                    "status": None,
                    "host": host,
                    "dns": dns_info,
                    "proxy": _proxy_label(pinfo),
                    "mtls": "required",
                    "note": (
                        "Reachable. Server requires a client certificate (mTLS). "
                        "This is expected. Upload TLS PEM + TLS KEY during the DSC status check step. "
                        "If DSC status check still fails after uploading cert, ask IT to bypass SSL inspection/endpoint security for this host."
                    ),
                    "detail": msg,
                }

            return {
                "ok": False,
                "status": None,
                "host": host,
                "dns": dns_info,
                "proxy": _proxy_label(pinfo),
                "error": msg,
            }

    @bp.get("/proxy-settings")
    def proxy_settings_page():
        return render_template(
            "proxy_settings.html",
            csrf=_ensure_csrf(),
            system_proxy_raw=helpers["os_environ"].get("WIZARD_SYSTEM_PROXY_RAW", ""),
            system_proxy_url=helpers["os_environ"].get("WIZARD_SYSTEM_PROXY_URL", ""),
        )

    @bp.get("/proxy")
    @bp.get("/settings")
    def proxy_settings_legacy():
        return redirect("/proxy-settings", code=302)

    @bp.get("/api/proxy/get")
    def api_proxy_get():
        cfg = _load_proxy_config()
        mode = (cfg.get("mode") or "auto").strip().lower()
        if mode not in ("auto", "manual", "off"):
            mode = "auto"
        return jsonify(
            ok=True,
            mode=mode,
            http_proxy=(cfg.get("http_proxy") or ""),
            https_proxy=(cfg.get("https_proxy") or ""),
            no_proxy=_merge_no_proxy(cfg.get("no_proxy") or ""),
            system_proxy_raw=helpers["os_environ"].get("WIZARD_SYSTEM_PROXY_RAW", ""),
            system_proxy_url=helpers["os_environ"].get("WIZARD_SYSTEM_PROXY_URL", ""),
        )

    @bp.post("/api/proxy/set")
    def api_proxy_set():
        _require_csrf_header()
        data = request.get_json(force=True, silent=False) or {}
        mode = (data.get("mode") or "auto").strip().lower()
        http_proxy = (data.get("http_proxy") or "").strip()
        https_proxy = (data.get("https_proxy") or "").strip()
        no_proxy = (data.get("no_proxy") or "").strip()

        if mode not in ("auto", "manual", "off"):
            return jsonify(ok=False, error="mode must be auto, manual, or off"), 400

        for val in [http_proxy, https_proxy]:
            ok, error = _validate_proxy_url(val)
            if not ok:
                return jsonify(ok=False, error=error), 400

        _save_proxy_config(
            {
                "mode": mode,
                "http_proxy": http_proxy,
                "https_proxy": https_proxy,
                "no_proxy": no_proxy,
            }
        )
        return jsonify(ok=True)

    @bp.post("/api/proxy/test")
    def api_proxy_test():
        _require_csrf_header()
        payload = request.get_json(force=True, silent=False) or {}
        test = (payload.get("test") or "all").strip().lower()
        out: dict[str, Any] = {}
        if test in ("github", "all"):
            out["github"] = _proxy_test_github()
        if test in ("trust", "all"):
            out["trust"] = _proxy_test_trust()
        return jsonify(ok=True, **out)

    return bp
