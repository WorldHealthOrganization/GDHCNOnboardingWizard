import json
import os
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable
from contextlib import contextmanager


def validate_proxy_url(url: str) -> tuple[bool, str]:
    candidate = (url or '').strip()
    if not candidate:
        return True, ''
    if '://' in candidate:
        scheme_sep = candidate.find('://')
        if '@' in candidate[scheme_sep + 3:]:
            return False, (
                'Do not include username/password in proxy URL. '
                'Use a proxy that allows passthrough or configure credentials in corporate policy.'
            )
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        return False, 'Invalid proxy URL format'
    if parsed.username or parsed.password:
        return False, (
            'Do not include username/password in proxy URL. '
            'Use a proxy that allows passthrough or configure credentials in corporate policy.'
        )
    if parsed.scheme and parsed.scheme not in {'http', 'https', 'socks5'}:
        return False, 'Proxy URL must use http, https, or socks5'
    return True, ''


def redact_proxy_url(url: str, swallow_exception: Callable[[], None]) -> str:
    """Remove credentials from proxy URLs before logging / returning to UI."""
    s = (url or "").strip()
    if not s:
        return ""
    try:
        p = urllib.parse.urlsplit(s)
        if p.username or p.password:
            netloc = p.hostname or ""
            if p.port:
                netloc = f"{netloc}:{p.port}"
            return urllib.parse.urlunsplit(
                (p.scheme, netloc, p.path, p.query, p.fragment)
            )
    except ValueError:
        swallow_exception()
    return s


def merge_no_proxy(*items: str) -> str:
    vals: list[str] = []
    for it in items:
        it = (it or "").strip()
        if not it:
            continue
        for part in it.split(","):
            part = part.strip()
            if part and part not in vals:
                vals.append(part)
    for must in ["127.0.0.1", "localhost"]:
        if must not in vals:
            vals.insert(0, must)
    return ",".join(vals)


def load_proxy_config(proxy_config_file: Path) -> dict:
    try:
        if proxy_config_file.exists():
            return (
                json.loads(proxy_config_file.read_text(encoding="utf-8") or "{}") or {}
            )
    except Exception:
        return {}
    return {}


def save_proxy_config(
    cfg: dict,
    proxy_config_file: Path,
    init_workspace: Callable[[], None],
    swallow_exception: Callable[[], None],
) -> None:
    init_workspace()
    safe = {
        "mode": (cfg.get("mode") or "auto").strip().lower(),
        "http_proxy": (cfg.get("http_proxy") or "").strip(),
        "https_proxy": (cfg.get("https_proxy") or "").strip(),
        "no_proxy": (cfg.get("no_proxy") or "").strip(),
    }
    if safe["mode"] not in ("auto", "manual", "off"):
        safe["mode"] = "auto"
    safe["no_proxy"] = merge_no_proxy(safe["no_proxy"])

    tmp = proxy_config_file.with_suffix(".tmp")
    tmp.write_text(json.dumps(safe, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        swallow_exception()
    tmp.replace(proxy_config_file)
    try:
        os.chmod(proxy_config_file, 0o600)
    except Exception:
        swallow_exception()


def get_effective_proxy_values(proxy_config_file: Path):  # NOSONAR
    """
    Returns (mode, http_proxy, https_proxy, no_proxy, source)
    mode: auto|manual|off
    source: manual|system_proxy|env_proxy|direct|off
    """
    cfg = load_proxy_config(proxy_config_file)
    mode = (cfg.get("mode") or "auto").strip().lower()
    if mode not in ("auto", "manual", "off"):
        mode = "auto"

    no_proxy = merge_no_proxy(
        cfg.get("no_proxy") or "",
        os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or "",
    )

    if mode == "off":
        return ("off", "", "", no_proxy, "off")

    if mode == "manual":
        hp = (cfg.get("http_proxy") or "").strip()
        hsp = (cfg.get("https_proxy") or "").strip()
        if hp and not hsp:
            hsp = hp
        if hsp and not hp:
            hp = hsp
        return ("manual", hp, hsp, no_proxy, "manual")

    sys_proxy = (os.environ.get("WIZARD_SYSTEM_PROXY_URL") or "").strip()
    hp = (os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy") or "").strip()
    hsp = (os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or "").strip()

    source = "direct"
    if sys_proxy and not (hp or hsp):
        hp = sys_proxy
        hsp = sys_proxy
        source = "system_proxy"
    elif hp or hsp:
        source = "env_proxy"

    if hp and not hsp:
        hsp = hp
    if hsp and not hp:
        hp = hsp

    return ("auto", hp, hsp, no_proxy, source)




@contextmanager
def _scoped_no_proxy(no_proxy: str):
    previous_upper = os.environ.get("NO_PROXY")
    previous_lower = os.environ.get("no_proxy")
    try:
        if no_proxy:
            os.environ["NO_PROXY"] = no_proxy
            os.environ["no_proxy"] = no_proxy
        else:
            os.environ.pop("NO_PROXY", None)
            os.environ.pop("no_proxy", None)
        yield
    finally:
        if previous_upper is None:
            os.environ.pop("NO_PROXY", None)
        else:
            os.environ["NO_PROXY"] = previous_upper
        if previous_lower is None:
            os.environ.pop("no_proxy", None)
        else:
            os.environ["no_proxy"] = previous_lower


class ScopedUrlOpener:
    def __init__(self, opener, no_proxy: str):
        self._opener = opener
        self._no_proxy = no_proxy

    def open(self, *args, **kwargs):
        with _scoped_no_proxy(self._no_proxy):
            return self._opener.open(*args, **kwargs)

    def __getattr__(self, item):
        return getattr(self._opener, item)


def build_url_opener(
    tls_context,
    proxy_config_file: Path,
    swallow_exception: Callable[[], None],
):
    """
    Build a urllib opener that respects proxy config and TLS context.
    Returns (opener, proxy_info_dict).
    """
    mode, hp, hsp, no_proxy, source = get_effective_proxy_values(proxy_config_file)

    proxies = {}
    if mode != "off":
        if hp:
            proxies["http"] = hp
        if hsp:
            proxies["https"] = hsp

    opener = ScopedUrlOpener(
        urllib.request.build_opener(
            urllib.request.ProxyHandler(proxies),
            urllib.request.HTTPSHandler(context=tls_context),
        ),
        no_proxy,
    )

    pinfo = {
        "mode": mode,
        "source": source,
        "http_proxy": redact_proxy_url(hp, swallow_exception),
        "https_proxy": redact_proxy_url(hsp, swallow_exception),
        "no_proxy": no_proxy,
    }
    return opener, pinfo
