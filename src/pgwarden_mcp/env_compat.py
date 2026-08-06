"""Backward compatibility for the environment variables renamed to ``PGWARDEN_*``.

When this project was renamed from ``postgres-mcp`` to ``pgwarden-mcp`` its
environment variables were renamed too. The old names still work so that an
existing deployment keeps starting after an upgrade; reading one logs a
deprecation warning that names its replacement.

This lives in its own module rather than in ``server`` because the variables
are not all read there - the mask salt is resolved inside
``policy.masking`` and the Langfuse toggle inside ``index.presentation``,
neither of which can import ``server`` without a cycle. One table and one
reader keeps the fallback uniform: a name is either aliased for every consumer
or for none.
"""

from __future__ import annotations

import logging
import os
from typing import Mapping
from typing import Optional

logger = logging.getLogger(__name__)

#: Current name -> the pre-rename name that still works.
#:
#: ``DATABASE_URI`` and ``POSTGRES_MCP_INCLUDE_LANGFUSE_TRACE`` are upstream's
#: names. ``POSTGRES_MCP_CONFIG`` and ``POSTGRES_MCP_MASK_SALT`` were only ever
#: used by this fork before the rename, but they are aliased on the same terms:
#: they may already be exported by a deployment tracking this branch, and a
#: missing salt is a hard startup failure for any policy that uses ``hash``.
DEPRECATED_ENV_ALIASES: dict[str, str] = {
    "PGWARDEN_DATABASE_URI": "DATABASE_URI",
    "PGWARDEN_CONFIG": "POSTGRES_MCP_CONFIG",
    "PGWARDEN_MASK_SALT": "POSTGRES_MCP_MASK_SALT",
    "PGWARDEN_INCLUDE_LANGFUSE_TRACE": "POSTGRES_MCP_INCLUDE_LANGFUSE_TRACE",
}


def get_env_with_legacy_fallback(name: str, env: Optional[Mapping[str, str]] = None) -> str | None:  # noqa: UP007
    """Read ``name`` from the environment, falling back to its legacy alias.

    Args:
        name: The current ``PGWARDEN_*`` variable name.
        env: Mapping to read instead of ``os.environ``. Used by callers that
            already take an injectable environment (the policy loader and the
            masking layer both do) so the fallback is testable without
            mutating the process environment.

    Returns:
        ``None`` only when neither the current name nor its pre-rename alias is
        present. An explicitly empty value is returned as-is so that the caller
        keeps the "set but blank" semantics of ``os.environ.get``.
    """
    environ: Mapping[str, str] = os.environ if env is None else env

    value = environ.get(name)
    if value is not None:
        return value

    legacy_name = DEPRECATED_ENV_ALIASES.get(name)
    if legacy_name is None:
        return None

    legacy_value = environ.get(legacy_name)
    if legacy_value is not None:
        logger.warning(
            "The %s environment variable is deprecated and support for it will be removed in a future release. Rename it to %s.",
            legacy_name,
            name,
        )
    return legacy_value
