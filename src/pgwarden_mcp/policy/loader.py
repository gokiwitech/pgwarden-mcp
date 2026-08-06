"""Loading and validating policy configuration files."""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Any
from typing import Mapping
from typing import MutableSequence
from typing import Optional
from typing import Sequence

import yaml
from pydantic import ValidationError

from .exceptions import PolicyConfigError
from .masking import MaskConfigError
from .masking import validate_mask_rule
from .models import DEFAULT_DATABASE_ALIAS
from .models import WILDCARD
from .models import DatabasePolicy
from .models import PolicyConfig
from .models import TablePolicy

logger = logging.getLogger(__name__)

# ${VAR} references are substituted from the process environment.
ENV_VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _substitute(raw: str, environ: Mapping[str, str], missing: MutableSequence[str]) -> str:
    """Expand the ``${VAR}`` references in one string.

    Unset names are appended to ``missing`` and left in place rather than
    blanked, so that the caller can report all of them at once and refuse the
    config instead of running with a hole in it.
    """

    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        value = environ.get(name)
        if value is None:
            missing.append(name)
            return match.group(0)
        return value

    return ENV_VAR_PATTERN.sub(_replace, raw)


def _missing_env_vars_error(missing: Sequence[str]) -> PolicyConfigError:
    """The one error raised for every unset variable a config referenced."""
    unique = sorted(set(missing))
    return PolicyConfigError(
        f"Policy config references environment variable(s) that are not set: {', '.join(unique)}. "
        "Set them before starting the server, or replace the ${...} reference with a literal value."
    )


def interpolate_env_vars(raw: str, env: Optional[Mapping[str, str]] = None) -> str:  # noqa: UP007
    """Replace every ``${VAR}`` in ``raw`` with the environment value.

    Missing variables are an error rather than an empty substitution: silently
    blanking out a ``${PGPASSWORD}`` would produce a broken connection URL and
    a confusing runtime failure far from the real cause.

    This operates on flat text and is *not* used to load a policy file - see
    :func:`interpolate_parsed_env_vars` for why. It remains for callers that
    interpolate a single value they already know the shape of.

    Raises:
        PolicyConfigError: If any referenced variable is unset.
    """
    environ: Mapping[str, str] = os.environ if env is None else env

    missing: list[str] = []
    result = _substitute(raw, environ, missing)

    if missing:
        raise _missing_env_vars_error(missing)

    return result


def interpolate_parsed_env_vars(data: Any, env: Optional[Mapping[str, str]] = None) -> Any:  # noqa: UP007
    """Expand ``${VAR}`` references inside an *already parsed* YAML document.

    Interpolating the file as text before handing it to the YAML parser makes
    the environment part of the document's syntax: a value holding a quote and
    a newline closes its scalar and everything after it is parsed as policy.
    ``DB_URI='postgres://u:p@h/d"\\n    enforce_row_limits: false\\n    #'``
    against a config that reads ``connection_url: "${DB_URI}"`` is enough to
    turn off row limits, and a longer one appends a whole extra database with
    ``allowed_schemas: ["*"]``. ``extra="forbid"`` cannot catch it - the
    injected keys are real policy fields.

    Substituting after parsing removes the class of bug rather than quoting
    around it. The document structure is fixed by the time any environment
    value is read, so a value can only ever become the content of the one
    scalar that referenced it, whatever characters it contains.

    Values are substituted inside string scalars and inside mapping keys.
    A scalar that is entirely a reference stays a string - ``default_row_limit:
    ${LIMIT}`` yields ``"500"`` - and is coerced to the field's type by
    pydantic, the same way a quoted ``"500"`` in the file would be.

    Raises:
        PolicyConfigError: If any referenced variable is unset, or if two
            mapping keys collide once expanded.
    """
    environ: Mapping[str, str] = os.environ if env is None else env

    missing: list[str] = []
    result = _interpolate_node(data, environ, missing)

    if missing:
        raise _missing_env_vars_error(missing)

    return result


def _interpolate_node(node: Any, environ: Mapping[str, str], missing: MutableSequence[str]) -> Any:
    """Recursively rebuild ``node`` with its string scalars interpolated."""
    if isinstance(node, str):
        return _substitute(node, environ, missing)
    if isinstance(node, Mapping):
        expanded: dict[Any, Any] = {}
        for key, value in node.items():
            new_key = _substitute(key, environ, missing) if isinstance(key, str) else key
            if new_key in expanded:
                raise PolicyConfigError(
                    f"Policy config has two keys that both expand to '{new_key}'. One would silently replace the "
                    "other - rename one of them, or point them at different environment variables."
                )
            expanded[new_key] = _interpolate_node(value, environ, missing)
        return expanded
    if isinstance(node, list):
        return [_interpolate_node(item, environ, missing) for item in node]
    return node


def load_policy_config(path: str | os.PathLike[str], env: Optional[Mapping[str, str]] = None) -> PolicyConfig:  # noqa: UP007
    """Read, interpolate and validate a YAML policy file.

    Args:
        path: Path to the YAML policy file.
        env: Environment mapping used for ``${VAR}`` interpolation. Defaults to
            ``os.environ``.

    Returns:
        The validated :class:`PolicyConfig`.

    Raises:
        PolicyConfigError: If the file is missing, unreadable, not valid YAML,
            references an unset environment variable, or fails validation.
    """
    config_path = Path(path)

    try:
        raw = config_path.read_text(encoding="utf-8")
    except FileNotFoundError as e:
        raise PolicyConfigError(f"Policy config file not found: {config_path}") from e
    except OSError as e:
        raise PolicyConfigError(f"Could not read policy config file {config_path}: {e}") from e

    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as e:
        raise PolicyConfigError(f"Policy config file {config_path} is not valid YAML: {e}") from e

    if data is None:
        raise PolicyConfigError(f"Policy config file {config_path} is empty")
    if not isinstance(data, dict):
        raise PolicyConfigError(f"Policy config file {config_path} must contain a YAML mapping at the top level")

    # After the parse, never before it: an environment value must not be able
    # to add or change policy keys. See interpolate_parsed_env_vars.
    interpolated = interpolate_parsed_env_vars(data, env)

    config = parse_policy_config(interpolated, source=str(config_path), env=env)
    logger.info("Loaded policy config from %s with databases: %s", config_path, ", ".join(sorted(config.databases)))
    return config


def parse_policy_config(
    data: Mapping[str, Any],
    source: str = "<policy config>",
    env: Optional[Mapping[str, str]] = None,  # noqa: UP007
) -> PolicyConfig:
    """Validate an already-parsed mapping into a :class:`PolicyConfig`."""
    try:
        config = PolicyConfig.model_validate(dict(data))
    except ValidationError as e:
        # `from None`, not `from e`: the chained ValidationError would print the
        # very input this summary exists to drop. Nothing is lost - the summary
        # carries every location and message the exception had.
        raise PolicyConfigError(f"Invalid policy config in {source}:\n{format_validation_error(e)}") from None

    validate_mask_rules(config, source=source, env=env)
    log_config_warnings(config, source=source)
    return config


def format_validation_error(error: ValidationError) -> str:
    """Render a pydantic error for an operator without echoing the input.

    ``str(ValidationError)`` appends ``input_value=...`` to every line. For a
    ``@model_validator(mode="after")`` on :class:`DatabasePolicy` that input is
    the whole database mapping, ``connection_url`` and all - so a config typo
    as harmless as ``default_row_limit > max_row_limit`` prints the password to
    stderr and into the logs. Only pydantic's ~50 character truncation of that
    repr keeps it off the first line today, which is luck, not a guarantee.

    So the summary is rebuilt from the structured errors with the input (and
    the context that quotes it) dropped, keeping the location and the message,
    which is the part that tells the operator what to fix.
    """
    details = error.errors(include_url=False, include_input=False, include_context=False)
    if not details:  # pragma: no cover - pydantic always reports at least one
        return f"{error.title}: validation failed"

    plural = "" if len(details) == 1 else "s"
    lines = [f"{len(details)} validation error{plural} for {error.title}"]
    for detail in details:
        lines.append(f"  {_format_error_location(tuple(detail['loc']))}: {detail['msg']}")
    return "\n".join(lines)


def _format_error_location(location: tuple[Any, ...]) -> str:
    """Render a pydantic ``loc`` tuple as ``databases.main.max_row_limit``."""
    if not location:
        return "(top level)"
    parts: list[str] = []
    for item in location:
        if isinstance(item, int):
            parts.append(f"[{item}]")
        else:
            parts.append(f".{item}" if parts else str(item))
    return "".join(parts)


def validate_mask_rules(
    config: PolicyConfig,
    source: str = "<policy config>",
    env: Optional[Mapping[str, str]] = None,  # noqa: UP007
) -> None:
    """Check every masking rule in a config, raising if any is unusable.

    The model validates only the strategy *name*, because a ``MaskRule`` cannot
    see the ``mask_salt`` of the database that encloses it - and the ``hash``
    strategy is unusable without a salt. Full validation therefore lives here,
    where both are in hand.

    Doing it at load time is the whole point: a typo in a parameter name, an
    unsupported digest, an invalid regex or a missing salt should stop the
    server from starting, not surface halfway through an agent's query when the
    only safe response left is to abort it.

    Raises:
        PolicyConfigError: If a rule names an unknown parameter, gives one the
            wrong type or range, or asks for ``hash`` with no salt available.
    """
    for alias, database in config.databases.items():
        for table_name, table in database.tables.items():
            for column, rule in table.mask.items():
                try:
                    validate_mask_rule(rule, salt=database.mask_salt_value(), env=env)
                except MaskConfigError as e:
                    raise PolicyConfigError(
                        f"Invalid masking rule in {source} for column '{column}' of table '{table_name}' in database '{alias}': {e}"
                    ) from e


def log_config_warnings(config: PolicyConfig, source: str = "<policy config>") -> None:
    """Warn about config that is suspicious but has a legitimate reading.

    The model rejects the settings that cannot mean anything sensible. What is
    left here are the two that can: a catalog allowlist parked next to a
    temporary ``system_catalog_access: allow``, and a bare table key whose
    rules were written with one schema in mind. Both are silent in the sense
    that matters - the config looks stricter than it is - so they are logged
    rather than ignored, and logged rather than raised, because refusing to
    start would be wrong for the operator who meant it.
    """
    for alias, database in config.databases.items():
        _warn_about_unused_catalog_allowlist(alias, database, source)
        _warn_about_unqualified_table_rules(alias, database, source)


def _warn_about_unused_catalog_allowlist(alias: str, database: DatabasePolicy, source: str) -> None:
    """Note an ``allowed_system_catalogs`` list that ``allow`` never consults."""
    if database.system_catalog_access != "allow":
        return
    # Only an explicitly written list is worth mentioning: the field's default
    # is present on every policy, including the permissive fallback one.
    if "allowed_system_catalogs" not in database.model_fields_set:
        return

    logger.warning(
        "Policy config %s: database '%s' sets system_catalog_access: allow, which reaches every catalog in "
        "pg_catalog and information_schema, so its allowed_system_catalogs list (%d entries) has no effect - "
        "the allow branch never consults it. Set system_catalog_access: deny to make that list the allowlist "
        "it looks like, or delete the list so the blanket grant is unambiguous.",
        source,
        alias,
        len(database.allowed_system_catalogs),
    )


def _warn_about_unqualified_table_rules(alias: str, database: DatabasePolicy, source: str) -> None:
    """Note a bare table key whose rules silently cover several schemas.

    A key written without a schema matches that table name in *every* allowed
    schema. With one schema allowed that is just shorthand, but with several it
    fails open: ``customers: {columns: {mode: exclude, list: [ssn]}}`` written
    for ``public.customers`` also grants ``reporting.customers``, whose other
    columns were never reviewed and are all readable.
    """
    schemas = list(database.allowed_schemas)
    if len(schemas) <= 1 and WILDCARD not in schemas:
        return

    hint_schema = next((schema for schema in schemas if schema != WILDCARD), "public")

    for name, table in database.tables.items():
        if name == WILDCARD or "." in name:
            continue
        rules = table.rule_names()
        if not rules:
            continue
        logger.warning(
            "Policy config %s: table key '%s' in database '%s' is not schema-qualified, so its rules (%s) and "
            "the access it grants apply to a table named '%s' in ANY allowed schema (%s). A same-named table in "
            "another schema has different columns, so an exclude list or a mask written for one of them leaves "
            "the other's columns exposed. Qualify the key as '%s.%s' if only that one was meant.",
            source,
            name,
            alias,
            ", ".join(rules),
            name,
            ", ".join(schemas),
            hint_schema,
            name,
        )


def build_default_policy_config(connection_url: str, alias: str = DEFAULT_DATABASE_ALIAS) -> PolicyConfig:
    """Build the permissive fallback policy for a bare ``PGWARDEN_DATABASE_URI`` run.

    This preserves the server's pre-policy behavior for users who have not
    opted into a config file: every schema, every table and every system
    catalog is allowed. It exists so that the rest of the code always has a
    :class:`PolicyConfig` to describe (for example ``list_databases``).
    """
    return PolicyConfig(
        databases={
            alias: DatabasePolicy(
                connection_url=connection_url,
                allowed_schemas=[WILDCARD],
                tables={WILDCARD: TablePolicy()},
                system_catalog_access="allow",
            )
        }
    )
