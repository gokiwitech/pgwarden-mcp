"""Exceptions raised by the policy layer."""

from __future__ import annotations


class PolicyError(ValueError):
    """Base class for all policy errors.

    Derives from ``ValueError`` so that existing call sites which already
    handle ``ValueError`` from :class:`~pgwarden_mcp.sql.safe_sql.SafeSqlDriver`
    keep working unchanged.
    """


class PolicyViolation(PolicyError):  # noqa: N818 - named for the concept, not the suffix convention
    """Raised when a statement attempts something the active policy forbids.

    The message is surfaced verbatim to the calling agent, so it must be
    actionable: name the offending object and say what would be allowed.
    """


class PolicyConfigError(PolicyError):
    """Raised when a policy configuration file cannot be read or validated."""
