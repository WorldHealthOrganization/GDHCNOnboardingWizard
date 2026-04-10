from __future__ import annotations


class WizardError(Exception):
    """Base exception for expected wizard failures."""


class ValidationError(WizardError):
    """Raised when user input fails validation."""


class GitHubApiError(WizardError):
    """Raised when GitHub API operations fail."""


class WorkspaceError(WizardError):
    """Raised for local workspace and artifact storage issues."""


class TrustServiceError(WizardError):
    """Raised when WHO trust-service actions fail."""
