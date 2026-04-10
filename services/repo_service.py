from __future__ import annotations

import re
import urllib.parse
from pathlib import Path

from core.constants import PARSE_OWNER_REPO_ERROR

_SEMVER_TAG_RE = re.compile(r"^[vV](\d+)\.(\d+)\.(\d+)$")


def parse_repo_url(repo_url: str) -> tuple[str | None, str | None, str | None]:
    s = (repo_url or "").strip()
    if not s:
        return None, None, None

    ssh_match = re.match(r"^git@([^:]+):([^/]+)/([^/]+?)(?:\.git)?/?$", s)
    if ssh_match:
        host = ssh_match.group(1).strip().lower()
        owner = ssh_match.group(2).strip()
        repo = ssh_match.group(3).strip()
        if any(part in ('.', '..') for part in (owner, repo)):
            return None, None, None
        return host, owner, repo

    if not s.lower().startswith("https://"):
        return None, None, None

    try:
        parsed = urllib.parse.urlsplit(s)
    except Exception:
        return None, None, None

    if parsed.scheme.lower() != 'https' or not parsed.hostname:
        return None, None, None

    raw_parts = [part for part in (parsed.path or '').split('/') if part]
    if len(raw_parts) != 2:
        return None, None, None

    try:
        owner = urllib.parse.unquote(raw_parts[0]).strip()
        repo = urllib.parse.unquote(raw_parts[1]).strip()
    except Exception:
        return None, None, None

    if repo.lower().endswith('.git'):
        repo = repo[:-4]

    invalid = {'', '.', '..'}
    if owner in invalid or repo in invalid:
        return None, None, None
    if any('/' in part or '\\' in part for part in (owner, repo)):
        return None, None, None
    if any('%2f' in part.lower() or '%5c' in part.lower() for part in raw_parts):
        return None, None, None

    return parsed.hostname.strip().lower(), owner, repo


def parse_repo_url_strict(repo_url: str) -> tuple[str, str, str]:
    host, owner, repo = parse_repo_url(repo_url)
    if not host or not owner or not repo:
        raise ValueError(PARSE_OWNER_REPO_ERROR)
    return host, owner, repo


def build_pat_remote(host: str, owner: str, repo: str) -> str:
    safe_owner = urllib.parse.quote(owner, safe="")
    safe_repo = urllib.parse.quote(repo, safe="")
    safe_host = urllib.parse.quote(host, safe="")
    return f"https://{safe_host}/{safe_owner}/{safe_repo}.git"


def next_semver_tag(existing_tags: set[str]) -> str:
    versions: list[tuple[int, int, int]] = []
    for tag in existing_tags:
        match = _SEMVER_TAG_RE.match(tag.strip())
        if not match:
            continue
        versions.append((int(match.group(1)), int(match.group(2)), int(match.group(3))))
    if not versions:
        return "V1.0.0"
    major, minor, patch = max(versions)
    return f"V{major}.{minor}.{patch + 1}"


def infer_country_code_from_repo_url(repo_url: str) -> str:
    try:
        url = (repo_url or "").strip()
        if not url:
            return ""
        name = url.rstrip("/").split("/")[-1]
        if name.lower().endswith(".git"):
            name = name[:-4]
        upper_name = name.upper()
        tokens = [token for token in re.split(r"[-_]", upper_name) if token]

        nation = re.search(r"NATION([A-Z]{3})", upper_name)
        if nation:
            return nation.group(1).upper()

        for idx, token in enumerate(tokens):
            if token in {"DEV", "UAT"} and idx + 1 < len(tokens):
                candidate = tokens[idx + 1]
                if re.fullmatch(r"[A-Z]{3}", candidate):
                    return candidate

        if len(tokens) >= 2 and tokens[:2] == ["TNG", "PARTICIPANT"]:
            candidate = tokens[-1]
            if re.fullmatch(r"[A-Z]{3}", candidate) and candidate not in {"DEV", "UAT"}:
                return candidate

        prefixed = re.match(r"^([A-Z]{3})[_-]", upper_name)
        if prefixed and prefixed.group(1) not in {"TNG", "NATION"}:
            return prefixed.group(1)
        return ""
    except (AttributeError, IndexError, TypeError, ValueError):
        return ""


def resolve_domain_name(latest_domain: str | Path | None) -> str:
    if latest_domain is None:
        return ""
    if isinstance(latest_domain, Path):
        return latest_domain.name.strip()
    return str(latest_domain).strip()
