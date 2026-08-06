"""Pydantic models describing the policy configuration file.

Every field modelled here is enforced. The database / schema / table allowlist
and the system catalog denylist gate which relations a statement may reference;
row limits are injected onto (or clamped on) agent-supplied SQL;
``require_predicate_on`` demands an AND-reachable predicate per query level;
``columns`` rejects any reference to a hidden column; and ``mask`` rewrites
values on their way back to the agent.

Validation is deliberately eager, and some of it is cross-field. A policy that
contradicts itself - a required predicate on a column the same table hides or
masks, a rule attached to the ``"*"`` key that is matched by name and therefore
never applies - is rejected at load time. The alternative is a table that
quietly rejects every query, or a restriction that quietly does nothing, with
no diagnostic pointing back at the config that caused it.
"""

from __future__ import annotations

from enum import Enum
from typing import Any
from typing import Dict
from typing import Iterator
from typing import List
from typing import Literal
from typing import Optional
from typing import Tuple

from pydantic import BaseModel
from pydantic import ConfigDict
from pydantic import Field
from pydantic import SecretStr
from pydantic import field_validator
from pydantic import model_validator

from .catalogs import DEFAULT_ALLOWED_SYSTEM_CATALOGS
from .masking import MASK_STRATEGIES
from .masking import MASK_STRATEGY_NAMES


class AccessMode(str, Enum):
    """SQL access modes for a database.

    ``UNRESTRICTED`` means *unpoliced*: the engine only understands SELECT, so
    a database that also carried policy rules would have them silently not
    apply to INSERT, UPDATE or DELETE. ``DatabasePolicy`` enforces the
    contrapositive - an unrestricted database may not carry those rules -
    rather than let the config look enforced when it is not.
    """

    UNRESTRICTED = "unrestricted"
    RESTRICTED = "restricted"


# Matches every table (or schema) name. Used by the permissive fallback policy
# that preserves the pre-policy behavior of a bare PGWARDEN_DATABASE_URI invocation.
WILDCARD = "*"

# Alias used for the implicit single database when no config file is supplied.
DEFAULT_DATABASE_ALIAS = "default"

# Stand-in printed instead of a secret. Matches what pydantic's SecretStr shows,
# so a redacted MaskRule salt and a redacted connection_url read the same way.
REDACTED = "**********"

# The pre-release name of ``TablePolicy.require_predicate_on``. Renamed because
# "required filters" reads as a promise of row-level isolation that the rule
# cannot keep: it forces a query to *name* the values it wants for a column, but
# nothing stops it naming another tenant's. Kept here only so that a config
# written against the old name gets that explanation instead of the bare
# "extra inputs are not permitted" that extra="forbid" would otherwise produce.
LEGACY_REQUIRE_PREDICATE_ON = "required_filters"


class ColumnPolicy(BaseModel):
    """Which columns of a table an agent may read.

    ``mode='all'`` (the default) restricts nothing and ignores ``list``.
    ``include`` makes ``list`` the only readable columns; ``exclude`` makes it
    the only unreadable ones.

    A hidden column may not be selected, filtered on, joined on, grouped by or
    ordered by: a WHERE clause on it still leaks its values through which rows
    come back. Once a table restricts its columns, a wildcard over it
    (``SELECT *``, ``t.*``, a whole-row reference) is refused rather than
    expanded, because the policy layer has no catalog to expand it against and
    a stale expansion would fail open.
    """

    model_config = ConfigDict(extra="forbid")

    mode: Literal["all", "include", "exclude"] = "all"
    list: List[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_list_present(self) -> ColumnPolicy:
        if self.mode in ("include", "exclude") and not self.list:
            raise ValueError(f"columns.mode='{self.mode}' requires a non-empty columns.list")
        return self

    def allows_column(self, column: str) -> bool:
        """Return True if ``column`` is readable under this policy.

        Matching is case-insensitive, the same way the engine matches an
        unquoted identifier from a parsed statement.
        """
        if self.mode == "all":
            return True
        listed = column.lower() in {name.lower() for name in self.list}
        return listed if self.mode == "include" else not listed


class MaskRule(BaseModel):
    """How to mask a column's value before returning it.

    Extra keys are accepted so that strategy-specific parameters can be given
    inline (``strategy: partial, show_last: 2``) as well as nested under
    ``params``; :mod:`pgwarden_mcp.policy.masking` folds both together.

    Only the strategy *name* is checked here. Full parameter validation (and
    the hash salt requirement) happens in the loader, where the enclosing
    database policy - and therefore ``mask_salt`` - is known.
    """

    model_config = ConfigDict(extra="allow")

    strategy: str
    params: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("strategy", mode="before")
    @classmethod
    def _reject_yaml_null_strategy(cls, value: Any) -> Any:
        """Turn an unquoted YAML ``null`` into an answer rather than a type error.

        ``null`` is both YAML's absent value and the name of a real masking
        strategy, so ``strategy: null`` reads as "no strategy given" and would
        otherwise surface as a bare pydantic "input should be a valid string".
        """
        if value is None:
            raise ValueError(
                "masking strategy is null. An unquoted 'null' in YAML is the absent value, not the 'null' "
                'masking strategy. Quote it - write strategy: "null" - to replace the column\'s value with '
                f"NULL, or name another strategy. Available strategies: {', '.join(MASK_STRATEGY_NAMES)}"
            )
        return value

    @field_validator("strategy")
    @classmethod
    def _check_strategy(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in MASK_STRATEGIES:
            raise ValueError(f"unknown masking strategy '{value}'. Available strategies: {', '.join(MASK_STRATEGY_NAMES)}")
        return normalized

    def __repr_args__(self) -> Iterator[Tuple[Optional[str], Any]]:  # noqa: UP006, UP007
        """Redact a per-rule salt so a repr of this model cannot leak it.

        ``hash`` takes its salt either inline (``salt: ...``, which ``extra=
        "allow"`` parks in ``model_extra``) or under ``params``. Either way it
        is a secret with the same value as ``mask_salt``, so it must not reach
        a log line, a traceback frame or a pydantic error the way a plain
        string field would.
        """
        for key, value in super().__repr_args__():
            if key == "salt":
                yield key, REDACTED
            elif key == "params" and isinstance(value, dict) and "salt" in value:
                yield key, {**value, "salt": REDACTED}
            else:
                yield key, value


class TablePolicy(BaseModel):
    """Per-table rules, narrowing the access that listing the table grants.

    Listing a table under ``tables`` is what makes it referenceable at all; the
    fields below restrict what may then be done with it. A table written as
    ``{}`` is therefore fully readable.
    """

    model_config = ConfigDict(extra="forbid")

    # Which of the table's columns may be referenced anywhere in a statement.
    columns: ColumnPolicy = Field(default_factory=ColumnPolicy)
    # Columns every query level touching this table must constrain with an
    # AND-reachable predicate against values the query names (e.g. "tenant_id"),
    # so that no agent can read the table whole. A guardrail against an
    # unqualified sweep, *not* tenant isolation: the predicate is checked for
    # its shape, never for which value it pins the column to.
    require_predicate_on: List[str] = Field(default_factory=list)
    # Column name -> how its values are rewritten before the agent sees them.
    mask: Dict[str, MaskRule] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _reject_legacy_require_predicate_on(cls, data: Any) -> Any:
        """Name the rename when a config still uses ``required_filters``.

        ``extra="forbid"`` already refuses the old key, but it refuses it as
        "extra inputs are not permitted", which tells an operator that the
        setting is unknown - not that it was renamed, and certainly not why.
        The rename is the whole point of the message: the rule was never tenant
        isolation, and an operator who believed it was needs to read that here
        rather than infer a typo.
        """
        if not isinstance(data, dict) or LEGACY_REQUIRE_PREDICATE_ON not in data:
            return data
        raise ValueError(
            f"'{LEGACY_REQUIRE_PREDICATE_ON}' has been renamed to 'require_predicate_on'. Rename the key; the "
            "list of columns and the enforcement are unchanged. The old name implied a guarantee this rule does "
            "not provide: it forces a query to constrain the column against values the query itself names, which "
            "stops an accidental whole-table sweep, but nothing checks *which* values - an agent can write "
            "another tenant's id and the predicate is satisfied. Use Postgres row-level security (with a "
            "per-session SET LOCAL) if you need real per-tenant isolation."
        )

    def rule_names(self) -> List[str]:
        """Names of the fields that narrow the grant, in declaration order.

        Empty for a table listed as ``{}``, which grants access and nothing
        else. Used to explain what is being rejected under the ``"*"`` key.
        """
        names: List[str] = []
        if self.columns.mode != "all" or self.columns.list:
            names.append("columns")
        if self.require_predicate_on:
            names.append("require_predicate_on")
        if self.mask:
            names.append("mask")
        return names


def _ignored_column_list_message(table_name: str, columns: ColumnPolicy) -> str:
    """Explain a ``columns.list`` that ``columns.mode='all'`` throws away."""
    listed = ", ".join(f"'{name}'" for name in columns.list)
    return (
        f"table '{table_name}' sets columns.mode='all' but also names {listed} in columns.list. mode='all' makes "
        f"every column readable and ignores columns.list entirely, so those columns would stay readable while the "
        f"config reads as though they were restricted. Set columns.mode of '{table_name}' to 'exclude' to hide the "
        f"listed columns, or to 'include' to make them the only readable ones - or delete columns.list from "
        f"'{table_name}' if every column really should be readable."
    )


def _empty_allowed_schemas_message(tables: Dict[str, TablePolicy]) -> str:
    """Explain an ``allowed_schemas: []`` that locks the whole database away."""
    listed = sorted(name for name in tables if name != WILDCARD)
    consequence = f", including the tables listed under 'tables' ({', '.join(listed)})" if listed else ""
    return (
        f"allowed_schemas is empty, so no schema is readable and every table reference is rejected{consequence}. "
        f"A relation is matched against allowed_schemas before any per-table rule is consulted, so listing a table "
        f"cannot bring it back (only system catalogs are unaffected - they are governed by system_catalog_access). "
        f"List the schemas the agent may read, for example ['public'], or write ['{WILDCARD}'] to allow every "
        f"schema. Omitting allowed_schemas altogether falls back to ['public']."
    )


#: Fields that only mean anything under an enforced policy. Setting any of
#: these on a database whose access_mode is UNRESTRICTED would look like a
#: restriction while the engine that would apply it does not exist.
_POLICED_ONLY_FIELDS = (
    "tables",
    "allowed_schemas",
    "default_row_limit",
    "max_row_limit",
    "enforce_row_limits",
    "system_catalog_access",
    "allowed_system_catalogs",
    "mask_salt",
)


def _unrestricted_carries_policy_rules_message(offending: List[str]) -> str:
    """Explain an ``access_mode: unrestricted`` database that also sets policed-only fields."""
    listed = ", ".join(offending)
    return (
        f"access_mode: unrestricted runs this database with no policy engine at all - the engine only "
        f"understands SELECT, so a rule written here would silently not apply to INSERT, UPDATE or DELETE. "
        f"Remove {listed}, or set access_mode: restricted to keep them enforced."
    )


def _unreadable_required_predicate_message(table_name: str, columns: ColumnPolicy, column: str) -> str:
    """Explain a required predicate on a column the table's ``ColumnPolicy`` hides."""
    listed = ", ".join(columns.list)
    if columns.mode == "include":
        conflict = f"columns.mode='include' and columns.list ({listed}) does not list it"
        fix = f"Add '{column}' to the columns.list of '{table_name}'"
    else:
        conflict = f"columns.mode='exclude' and columns.list ({listed}) hides it"
        fix = f"Remove '{column}' from the columns.list of '{table_name}'"
    return (
        f"table '{table_name}' lists column '{column}' in require_predicate_on, but {conflict}, so '{column}' is not "
        f"readable. Every query on '{table_name}' would then be rejected - the filter is mandatory and referencing "
        f"the column is forbidden - leaving the table unqueryable by anyone. {fix}, or remove '{column}' from the "
        f"require_predicate_on of '{table_name}'."
    )


class DatabasePolicy(BaseModel):
    """Everything the policy layer knows about one database."""

    model_config = ConfigDict(extra="forbid")

    # Held as a SecretStr, not a str: every ``@model_validator(mode="after")``
    # below reports the whole database mapping as the offending input, model
    # reprs land in logs and tracebacks, and the URL carries the password. Call
    # :meth:`connection_dsn` to hand the real value to a driver.
    connection_url: SecretStr
    # None = inherit the server's --access-mode flag. UNRESTRICTED opts this
    # database out of the policy engine entirely; see _POLICED_ONLY_FIELDS.
    access_mode: Optional[AccessMode] = None  # noqa: UP007
    # Row guardrails.
    default_row_limit: int = Field(default=500, gt=0)
    max_row_limit: int = Field(default=5000, gt=0)
    # Inject (or clamp) a LIMIT on agent-supplied SQL. On by default: an agent
    # that asks for a whole table should not get one. Only statements from the
    # execute_sql tool are rewritten - the server's own analysis tools (index
    # tuning, health checks, top queries) run server-authored SQL through the
    # same driver with agent_sql=False, so their result sets are never
    # truncated. Turn this off only if an agent legitimately needs unbounded
    # result sets.
    enforce_row_limits: bool = True
    allowed_schemas: List[str] = Field(default_factory=lambda: ["public"])
    tables: Dict[str, TablePolicy] = Field(default_factory=dict)
    system_catalog_access: Literal["deny", "allow"] = "deny"
    allowed_system_catalogs: List[str] = Field(default_factory=lambda: list(DEFAULT_ALLOWED_SYSTEM_CATALOGS))
    # Salt for the 'hash' masking strategy. Write it as ${PGWARDEN_MASK_SALT}
    # in the config file rather than inline; an unsalted or shared-secret hash of
    # a low cardinality column is trivially reversed by brute force. Secret for
    # the same reason as connection_url - see :meth:`mask_salt_value`.
    mask_salt: Optional[SecretStr] = None  # noqa: UP007

    @field_validator("connection_url")
    @classmethod
    def _check_connection_url(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().strip():
            raise ValueError("connection_url must not be empty")
        return value

    def connection_dsn(self) -> str:
        """The libpq connection URI, unwrapped for a driver.

        The only supported way to read ``connection_url``. Keeping the unwrap
        explicit at each call site is the point: it makes the two places that
        legitimately need the plaintext greppable, and it means every other
        use - a log line, an f-string, a repr - gets the redacted SecretStr.
        """
        return self.connection_url.get_secret_value()

    def mask_salt_value(self) -> Optional[str]:  # noqa: UP007
        """The configured hash salt, unwrapped, or None if there is none."""
        return None if self.mask_salt is None else self.mask_salt.get_secret_value()

    @model_validator(mode="after")
    def _check_unrestricted_carries_no_policy_rules(self) -> DatabasePolicy:
        """Reject ``access_mode: unrestricted`` alongside fields that only a policy engine would apply.

        Such a database gets a plain ``SqlDriver`` and no engine (see
        :func:`pgwarden_mcp.server.get_sql_driver`), so any of these fields
        would be silently ignored rather than enforced - a restriction that
        looks written down but never runs.
        """
        if self.access_mode != AccessMode.UNRESTRICTED:
            return self
        offending = [name for name in _POLICED_ONLY_FIELDS if name in self.model_fields_set]
        if not offending:
            return self
        raise ValueError(_unrestricted_carries_policy_rules_message(offending))

    @model_validator(mode="after")
    def _check_row_limits(self) -> DatabasePolicy:
        if self.default_row_limit > self.max_row_limit:
            raise ValueError(f"default_row_limit ({self.default_row_limit}) must not exceed max_row_limit ({self.max_row_limit})")
        return self

    @model_validator(mode="after")
    def _check_allowed_schemas_not_empty(self) -> DatabasePolicy:
        """Reject ``allowed_schemas: []``, which makes the database unreachable.

        An empty list is not "no restriction" - it is the restriction that
        matches nothing. Every relation is resolved against the allowed schemas
        first, so the tables written under ``tables`` never get a chance to
        apply and every query is rejected with a message about the query.
        """
        if not self.allowed_schemas:
            raise ValueError(_empty_allowed_schemas_message(self.tables))
        return self

    @model_validator(mode="after")
    def _check_table_schemas(self) -> DatabasePolicy:
        """Catch schema-qualified table keys whose schema is not allowed.

        Without this the table would simply never match, which is a confusing
        way to find out about a typo.
        """
        if WILDCARD in self.allowed_schemas:
            return self
        allowed = {s.lower() for s in self.allowed_schemas}
        for name in self.tables:
            if name == WILDCARD or "." not in name:
                continue
            schema = name.split(".", 1)[0].lower()
            if schema not in allowed:
                raise ValueError(
                    f"table '{name}' is in schema '{schema}', which is not listed in allowed_schemas ({', '.join(self.allowed_schemas)})"
                )
        return self

    @model_validator(mode="after")
    def _check_wildcard_table_has_no_rules(self) -> DatabasePolicy:
        """Reject per-table rules written under the ``"*"`` table key.

        ``"*"`` is a blanket grant, not a table. Per-table rules are looked up
        by exact table name, so a ``columns``, ``require_predicate_on`` or ``mask``
        written under ``"*"`` matches nothing and is never applied - while an
        operator reading the file would reasonably believe the restriction now
        covers every table.
        """
        wildcard = self.tables.get(WILDCARD)
        if wildcard is None:
            return self
        rules = wildcard.rule_names()
        if not rules:
            return self
        raise ValueError(
            f"table '{WILDCARD}' carries per-table rules ({', '.join(rules)}), which would never be applied to "
            f"anything: '{WILDCARD}' only grants access to every table in the allowed schemas, and per-table rules "
            f"are matched by exact table name. List each table these rules should cover under its own key and move "
            f"them there, or write '{WILDCARD}: {{}}' to keep the blanket grant with no rules attached."
        )

    @model_validator(mode="after")
    def _check_column_list_is_used(self) -> DatabasePolicy:
        """Reject a ``columns.list`` written under ``columns.mode='all'``.

        ``mode='all'`` reads the list and discards it, so
        ``columns: {mode: all, list: [ssn]}`` leaves ``ssn`` fully readable
        while looking, in the config file, like the column is locked down. That
        fails open on exactly the columns an operator bothered to name, which
        is why it is an error rather than a warning: the intended ``include``
        or ``exclude`` cannot be guessed, but the mistake can be pointed at.
        """
        for table_name, table in self.tables.items():
            # Anything under "*" is rejected wholesale by the validator above.
            if table_name == WILDCARD:
                continue
            if table.columns.mode == "all" and table.columns.list:
                raise ValueError(_ignored_column_list_message(table_name, table.columns))
        return self

    @model_validator(mode="after")
    def _check_required_predicates_are_satisfiable(self) -> DatabasePolicy:
        """Reject a required predicate the same table's other rules make unusable.

        A required predicate is only worth anything if a query can write the
        predicate it demands. Two rules on the same table can take that away:

        * a ``ColumnPolicy`` that hides the column, since a hidden column may
          not be referenced anywhere in a statement - including in the WHERE
          clause the filter requires;
        * a ``mask`` on the column, since a masked column may not be used in
          WHERE / ORDER BY / GROUP BY - filtering on it is an oracle for the
          value the mask exists to hide.

        Either combination makes the table impossible to query by anyone, and
        the resulting query-time rejection points at the query rather than at
        the config that doomed it.
        """
        for table_name, table in self.tables.items():
            # Anything under "*" is rejected wholesale by the validator above.
            if table_name == WILDCARD:
                continue
            masked = {column.lower() for column in table.mask}
            for column in table.require_predicate_on:
                if not table.columns.allows_column(column):
                    raise ValueError(_unreadable_required_predicate_message(table_name, table.columns, column))
                if column.lower() in masked:
                    raise ValueError(
                        f"table '{table_name}' lists column '{column}' in require_predicate_on and also masks it. "
                        f"A masked column may not be used in WHERE, ORDER BY or GROUP BY - filtering on it would "
                        f"reveal the value the mask hides - so the required predicate can never be satisfied and every "
                        f"query on '{table_name}' would be rejected. Remove '{column}' from the require_predicate_on of "
                        f"'{table_name}', or remove the mask rule for '{table_name}.{column}' - keep one of the two, "
                        f"not both."
                    )
        return self


class PolicyConfig(BaseModel):
    """Top level policy document: a set of named databases."""

    model_config = ConfigDict(extra="forbid")

    databases: Dict[str, DatabasePolicy]

    @field_validator("databases")
    @classmethod
    def _check_non_empty(cls, value: Dict[str, DatabasePolicy]) -> Dict[str, DatabasePolicy]:
        if not value:
            raise ValueError("policy config must define at least one database under 'databases'")
        return value

    def get(self, alias: str) -> DatabasePolicy:
        """Look up a database policy by alias, with a helpful error message."""
        try:
            return self.databases[alias]
        except KeyError:
            known = ", ".join(sorted(self.databases)) or "(none)"
            raise KeyError(f"Unknown database alias '{alias}'. Configured databases: {known}") from None
