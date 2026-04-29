import atexit
import os
import shutil
import socket
import sys
import tempfile
from pathlib import Path

from werkzeug.serving import run_simple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import application as app  # noqa: E402
from services.tls_runtime import build_persistent_ssl_context  # noqa: E402


def _configure_assets() -> None:
    """Point Flask to bundled static/templates when running from PyInstaller."""
    meipass = getattr(sys, "_MEIPASS", None)
    if not meipass:
        return

    base = Path(meipass)
    static_dir = base / "static"
    templates_dir = base / "templates"

    if static_dir.exists():
        app.static_folder = str(static_dir)
    if templates_dir.exists():
        app.template_folder = str(templates_dir)


def _make_app_tmp() -> Path:
    tmp_root = Path(os.environ.get("TMPDIR") or (Path.home() / ".who-wizard-data" / "tmp-runtime"))
    tmp_root.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(tmp_root, 0o700)
    except OSError as exc:
        print(f"[backend] unable to chmod tmp root: {exc}", file=sys.stderr)
    return tmp_root


def _pick_port(host: str) -> int:
    port_str = os.environ.get("PORT") or os.environ.get("WIZARD_PORT") or "0"
    try:
        port = int(port_str)
    except ValueError:
        port = 0

    if port:
        return port

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def _serve(host: str, port: int) -> None:
    tls_enabled = (os.environ.get("WIZARD_TLS") or "0").strip().lower() not in {"0", "false", "no", "off"}
    tls_required = (os.environ.get("WIZARD_ENFORCE_TLS") or "0").strip().lower() not in {"0", "false", "no", "off"}

    if tls_required and not tls_enabled:
        raise RuntimeError("Packaged release requires HTTPS. Refusing to start backend without TLS.")

    if tls_enabled:
        cert_path = Path(os.environ.get("WIZARD_TLS_CERT_FILE") or (Path.home() / ".who-wizard-data" / "backend.crt"))
        key_path = Path(os.environ.get("WIZARD_TLS_KEY_FILE") or (Path.home() / ".who-wizard-data" / "backend.key"))
        ssl_context = build_persistent_ssl_context(cert_path, key_path)
        run_simple(
            hostname=host,
            port=port,
            application=app,
            use_reloader=False,
            use_debugger=False,
            threaded=True,
            ssl_context=ssl_context,
        )
        return

    use_waitress = (os.environ.get("WIZARD_WSGI") or "waitress").lower() == "waitress"
    if use_waitress:
        try:
            from waitress import serve  # type: ignore

            threads = int(os.environ.get("WIZARD_THREADS") or "8")
            serve(app, host=host, port=port, threads=max(2, threads))
            return
        except Exception as exc:
            print(
                f"[backend] waitress unavailable, falling back to werkzeug: {exc}",
                file=sys.stderr,
            )

    run_simple(
        hostname=host,
        port=port,
        application=app,
        use_reloader=False,
        use_debugger=False,
        threaded=True,
    )


def main() -> None:
    _configure_assets()
    app_tmp = _make_app_tmp()
    atexit.register(lambda: shutil.rmtree(app_tmp, ignore_errors=True))

    host = "127.0.0.1"
    port = _pick_port(host)

    tls_required = (os.environ.get("WIZARD_ENFORCE_TLS") or "0").strip().lower() not in {"0", "false", "no", "off"}
    tls_enabled = tls_required or (os.environ.get("WIZARD_TLS") or "0").strip().lower() not in {"0", "false", "no", "off"}
    scheme = "https" if tls_enabled else "http"
    print(f"[backend] {scheme}://{host}:{port}", flush=True)
    _serve(host, port)


if __name__ == "__main__":
    main()
