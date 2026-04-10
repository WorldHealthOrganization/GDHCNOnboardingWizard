from __future__ import annotations

from core.constants import DEFAULT_TO_EMAIL


def build_onboarding_request_body(
    *,
    environment: str,
    domain: str,
    repo_url: str,
    public_text: str = "",
    include_public_key: bool = True,
) -> str:
    body_lines = [
        "Dear GDHCN support team,",
        "",
        "Please find below my onboarding/participation request.",
        "",
        f"Environment:  {environment or '<add environment here>'}",
        "",
        f"domain:  {domain or '<add domain here>'}",
        "",
        f"repo:  {repo_url or '<add your repository URL here>'}",
    ]

    if include_public_key:
        body_lines.extend(
            [
                "",
                "Public GPG key (armored):",
                "",
            ]
        )
        if public_text:
            body_lines.append(public_text.strip())
        else:
            body_lines.append(
                "<public key not found in this wizard session – please paste or attach your public key>"
            )

    body_lines.extend(
        [
            "",
            "Best regards,",
            "",
            "",
        ]
    )
    return "\n".join(body_lines)


def default_onboarding_recipient() -> str:
    return DEFAULT_TO_EMAIL
