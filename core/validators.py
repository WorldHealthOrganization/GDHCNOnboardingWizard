from __future__ import annotations

import re
from typing import Iterable

from core.constants import DEFAULT_ALLOWED_ENVS, GITHUB_HOST

_GITHUB_CLONE_RE = re.compile(r"^https://github\.com/[^/]+/[^/]+\.git$", re.IGNORECASE)
_PARTICIPANT_CODE_RE = re.compile(r"^[A-Z]{3}$")
ISO3_VALID = {
    'ABW','AFG','AGO','AIA','ALA','ALB','AND','ARE','ARG','ARM','ASM','ATA','ATF','ATG','AUS','AUT','AZE',
    'BDI','BEL','BEN','BES','BFA','BGD','BGR','BHR','BHS','BIH','BLM','BLR','BLZ','BMU','BOL','BRA','BRB','BRN','BTN','BVT','BWA',
    'CAF','CAN','CCK','CHE','CHL','CHN','CIV','CMR','COD','COG','COK','COL','COM','CPV','CRI','CUB','CUW','CXR','CYM','CYP','CZE',
    'DEU','DJI','DMA','DNK','DOM','DZA',
    'ECU','EGY','ERI','ESH','ESP','EST','ETH',
    'FIN','FJI','FLK','FRA','FRO','FSM',
    'GAB','GBR','GEO','GGY','GHA','GIB','GIN','GLP','GMB','GNB','GNQ','GRC','GRD','GRL','GTM','GUF','GUM','GUY',
    'HKG','HMD','HND','HRV','HTI','HUN',
    'IDN','IMN','IND','IOT','IRL','IRN','IRQ','ISL','ISR','ITA',
    'JAM','JEY','JOR','JPN',
    'KAZ','KEN','KGZ','KHM','KIR','KNA','KOR','KWT',
    'LAO','LBN','LBR','LBY','LCA','LIE','LKA','LSO','LTU','LUX','LVA',
    'MAC','MAF','MAR','MCO','MDA','MDG','MDV','MEX','MHL','MKD','MLI','MLT','MMR','MNE','MNG','MNP','MOZ','MRT','MSR','MTQ','MUS','MWI','MYS','MYT',
    'NAM','NCL','NER','NFK','NGA','NIC','NIU','NLD','NOR','NPL','NRU','NZL',
    'OMN',
    'PAK','PAN','PCN','PER','PHL','PLW','PNG','POL','PRI','PRK','PRT','PRY','PSE','PYF',
    'QAT',
    'REU','ROU','RUS','RWA',
    'SAU','SDN','SEN','SGP','SGS','SHN','SJM','SLB','SLE','SLV','SMR','SOM','SPM','SRB','SSD','STP','SUR','SVK','SVN','SWE','SWZ','SXM','SYC','SYR',
    'TCA','TCD','TGO','THA','TJK','TKL','TKM','TLS','TON','TTO','TUN','TUR','TUV','TWN','TZA',
    'UGA','UKR','UMI','URY','USA','UZB',
    'VAT','VCT','VEN','VGB','VIR','VNM','VUT',
    'WLF','WSM',
    'YEM',
    'ZAF','ZMB','ZWE'
}


def normalize_upper_text(value: str | None) -> str:
    return (value or "").strip().upper()


def is_valid_environment(
    value: str | None, allowed: Iterable[str] = DEFAULT_ALLOWED_ENVS
) -> bool:
    return normalize_upper_text(value) in set(allowed)


_WHO_TEST_ISO3_RE = re.compile(r"^XX[A-Z]$")


def _is_allowed_iso3(normalized: str) -> bool:
    # Backward-compatible helper name. The release now accepts a broader
    # participant code so countries and organizations can both onboard.
    return bool(_PARTICIPANT_CODE_RE.match(normalized))


def is_valid_iso3(value: str | None) -> bool:
    normalized = clean_iso3(value)
    return bool(_PARTICIPANT_CODE_RE.match(normalized)) and _is_allowed_iso3(normalized)


def clean_iso3(value: str | None) -> str:
    return re.sub(r"[^A-Za-z]", "", value or "").upper()[:3]


def is_valid_github_clone_url(url: str | None) -> bool:
    return bool(_GITHUB_CLONE_RE.match((url or "").strip()))


def detect_environment_from_repo_name(repo_name: str | None) -> str:
    tokens = [
        part.strip().upper() for part in (repo_name or "").split("-") if part.strip()
    ]
    for token in tokens:
        if token in DEFAULT_ALLOWED_ENVS:
            return token
    return ""


def is_github_host(host: str | None) -> bool:
    return (host or "").strip().lower() == GITHUB_HOST


def validate_environment(
    value: str | None, allowed: Iterable[str] = DEFAULT_ALLOWED_ENVS
) -> tuple[bool, str]:
    normalized = normalize_upper_text(value)
    allowed_values = sorted(set(allowed))
    if not normalized:
        return False, "Environment is required"
    if normalized not in allowed_values:
        return False, f"Environment must be one of: {', '.join(allowed_values)}"
    return True, ""


def validate_iso3(value: str | None) -> tuple[bool, str]:
    normalized = clean_iso3(value)
    if not normalized:
        return False, "Participant code is required"
    if not _PARTICIPANT_CODE_RE.match(normalized):
        return False, "Participant code must be exactly 3 letters"
    if not _is_allowed_iso3(normalized):
        return False, "Participant code format is invalid"
    return True, ""


def validate_github_clone_url(url: str | None) -> tuple[bool, str]:
    candidate = (url or '').strip()
    if not candidate:
        return False, "GitHub clone URL is required"
    if not _GITHUB_CLONE_RE.match(candidate):
        return False, "GitHub clone URL must look like https://github.com/<owner>/<repo>.git"
    return True, ""
