from __future__ import annotations

DEFAULT_ONBOARDING_SUBJECT = "Onboarding request"
_ALLOWED_ENVIRONMENTS = {"DEV", "UAT"}


def normalize_country_code(value: str | None) -> str:
    """Return a normalized participant code for countries or organizations."""
    raw = "".join(ch for ch in (value or "").strip().upper() if ch.isalnum())
    if 2 <= len(raw) <= 12:
        return raw
    return ""


def normalize_environment(value: str | None) -> str:
    """Return a normalized supported environment, or an empty string."""
    raw = (value or "").strip().upper()
    return raw if raw in _ALLOWED_ENVIRONMENTS else ""


def build_onboarding_subject(
    country_code: str | None,
    environment: str | None,
    base_subject: str = DEFAULT_ONBOARDING_SUBJECT,
) -> str:
    """Build the onboarding mail subject in the required wizard format."""
    parts: list[str] = []
    country = normalize_country_code(country_code)
    env = normalize_environment(environment)
    if country:
        parts.append(country)
    if env:
        parts.append(env)
    parts.append(
        (base_subject or DEFAULT_ONBOARDING_SUBJECT).strip()
        or DEFAULT_ONBOARDING_SUBJECT
    )
    return "-".join(parts)
