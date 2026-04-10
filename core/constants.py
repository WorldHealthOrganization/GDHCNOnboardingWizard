from __future__ import annotations

UTC_Z_SUFFIX = "+00:00"
UTC_Z_REPLACEMENT = "Z"

GITHUB_HOST = "github.com"
GITHUB_ACCEPT = "application/vnd.github+json"
GITHUB_USER_API_URL = "https://api.github.com/user"
GITHUB_USER_EMAILS_API_URL = "https://api.github.com/user/emails"

REDACTION_PLACEHOLDER = "[REDACTED]"
REDACTION_MASK = "*******"

GPG_CREATION_MESSAGE = "Creating GPG Key"
GPG_LOCAL_SIGNING_PURPOSE = "Local signing key"
GPG_KEYS_ZIP_NAME = "gpg keys.zip"

GITHUB_ACCESS_REQUIRED_ERROR = "GitHub access credential is required."
GITHUB_INVALID_REPO_URL_ERROR = (
    "Repository URL must be a valid GitHub HTTPS clone URL ending with .git."
)
PARSE_OWNER_REPO_ERROR = "Could not parse owner/repo from repository URL."
ALREADY_REPO_EXISTED_MESSAGE = "Already repo existed."
WHO_TRUST_DNS_ERROR = (
    "Cannot resolve the WHO trust service hostname. Please check Internet/DNS, VPN, "
    "or corporate proxy settings."
)

LOCAL_SIGNING_STATUS = "Configuring Local Signing (repo-local)"
LOCAL_SIGNING_PURPOSE = "git config for signing"

DEFAULT_ALLOWED_ENVS = ("DEV", "UAT")
DEFAULT_TO_EMAIL = "gdhcn-support@who.int"
DEFAULT_REPO_READY_MESSAGE = "Repository ready."
DEFAULT_CREATED_SUCCESS_MESSAGE = "Created successfully."
