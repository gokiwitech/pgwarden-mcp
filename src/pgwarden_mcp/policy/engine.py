"""Policy enforcement over a parsed Postgres statement.

Four kinds of rule are enforced here. Relation access comes first: database /
schema / table allowlisting plus the system catalog denylist decide what a
statement may reference at all. Row guardrails then bound what comes back - a
LIMIT is injected (or clamped) on the outermost SELECT, and every table
configured with ``require_predicate_on`` must be constrained by an AND-reachable
predicate. Column enforcement rejects every reference to a column a table's
``ColumnPolicy`` hides, and refuses a wildcard over a restricted table rather
than expanding it.

PII masking is the fourth, and it cannot be a rewrite of the SQL - the mask
functions are Python, not SQL - so instead the engine computes a *mask plan*:
a map from each output column of the result set to the masker that must run on
its values. :meth:`PolicyEngine.build_mask_plan` does that by resolving every
output column back to the ``schema.table.column`` it came from, reusing the
same ``_Scope`` / ``_Relation`` alias machinery the column checks use. Where
provenance cannot be established with confidence the statement is rejected
rather than returned unmasked - and that is asserted rather than assumed:
:meth:`PolicyEngine._plan_for` refuses a statement that reads a masked table
but whose output columns the shape walk could not resolve.

The column checks and the mask planner resolve against the *same* scopes. A
masked column renamed on its way out of a CTE or a FROM-subquery is the same
column to both, so the predicate ban follows the rename instead of stopping at
the base table's own mask keys.

Three side channels around all of the above are closed here as well:

* the planner statistics views (``pg_stats`` and the ``pg_stats_ext`` pair) hold
  sampled values copied out of the tables they describe, so their value-bearing
  columns are refused whenever any table restricts or masks a column - see
  :meth:`PolicyEngine.check_statistics_columns`;
* a masked column used as a filter, join key, ordering or grouping key turns
  result membership into an oracle for the value the mask hides, so masking
  implies the same predicate ban column exclusion already carries - see
  :meth:`PolicyEngine.check_columns`;
* ``DECLARE CURSOR`` has no LIMIT to clamp and its rows arrive through a later
  ``FETCH``, so it is refused while row limits are enforced - see
  :meth:`PolicyEngine.apply_row_limit`.
"""

from __future__ import annotations

import logging
import re
from typing import Any
from typing import Callable
from typing import Iterable
from typing import Iterator
from typing import NamedTuple
from typing import Optional

from pglast.ast import A_ArrayExpr
from pglast.ast import A_Const
from pglast.ast import A_Expr
from pglast.ast import A_Star
from pglast.ast import BoolExpr
from pglast.ast import CaseExpr
from pglast.ast import CaseWhen
from pglast.ast import ClosePortalStmt
from pglast.ast import ColumnRef
from pglast.ast import CommonTableExpr
from pglast.ast import CreateExtensionStmt
from pglast.ast import DeallocateStmt
from pglast.ast import DeclareCursorStmt
from pglast.ast import ExplainStmt
from pglast.ast import FetchStmt
from pglast.ast import FuncCall
from pglast.ast import GroupingSet
from pglast.ast import Integer
from pglast.ast import JoinExpr
from pglast.ast import Node
from pglast.ast import ParamRef
from pglast.ast import RangeSubselect
from pglast.ast import RangeTableSample
from pglast.ast import RangeVar
from pglast.ast import RawStmt
from pglast.ast import ResTarget
from pglast.ast import SelectStmt
from pglast.ast import SortBy
from pglast.ast import String
from pglast.ast import SubLink
from pglast.ast import TypeCast
from pglast.ast import VacuumStmt
from pglast.ast import VariableShowStmt
from pglast.ast import WindowDef
from pglast.enums import A_Expr_Kind
from pglast.enums import BoolExprType
from pglast.enums import JoinType
from pglast.enums import LimitOption
from pglast.enums import SetOperation

from .catalogs import DENIED_SYSTEM_CATALOGS
from .catalogs import STATS_SUMMARY_COLUMNS
from .catalogs import STATS_VALUE_COLUMNS
from .catalogs import STATS_VALUE_VIEWS
from .catalogs import SYSTEM_SCHEMAS
from .exceptions import PolicyConfigError
from .exceptions import PolicyViolation
from .masking import build_column_maskers
from .models import DEFAULT_DATABASE_ALIAS
from .models import WILDCARD
from .models import DatabasePolicy
from .models import TablePolicy

logger = logging.getLogger(__name__)

#: Output column name (lower-cased) -> the masker to run over its values.
#: Built by :meth:`PolicyEngine.build_mask_plan` and applied by the driver once
#: the rows come back.
MaskPlan = dict[str, Callable[[Any], Any]]

#: Functions that consume a masked value without letting any of it reach the
#: result set. ``count(email)`` is a row count and reveals nothing about the
#: addresses; ``max(email)``, ``string_agg(email, ',')`` and ``upper(email)``
#: all put (part of) a real value in the output and are therefore *not* here.
#: Keep this list tiny: every entry is a promise that the function is a pure
#: cardinality measure.
NON_LEAKING_FUNCTIONS = frozenset({"count"})

# Same approach as SafeSqlDriver.PG_CATALOG_PATTERN: an explicit pg_catalog
# qualification is stripped so that `pg_catalog.pg_authid` and bare `pg_authid`
# are treated identically.
PG_CATALOG_PATTERN = re.compile(r"^pg_catalog\.(.+)$")

# How many allowed table names to list back in a violation message.
_MAX_SUGGESTED_TABLES = 20

# How many column names to list back in a violation message.
_MAX_SUGGESTED_COLUMNS = 20

# Trailing part of the serial / identity sequence naming convention:
# `CREATE TABLE users (id serial)` creates `users_id_seq`.
_SEQUENCE_SUFFIX = "_seq"

# SelectStmt slots whose column references act as a filter, an ordering or a
# grouping key rather than as a returned value. A column that is masked (or
# excluded) must not appear in any of them: which rows come back, and in what
# order, is enough to recover the underlying value one comparison at a time.
#
# Not the whole list: `FuncCall.agg_filter` is a predicate too, but it hangs off
# a target-list entry rather than off the SelectStmt, so it is handled directly
# in :meth:`PolicyEngine._check_columns_in`.
_PREDICATE_SLOTS = frozenset(
    {
        "whereClause",
        "groupClause",
        "havingClause",
        "sortClause",
        "distinctClause",
        "windowClause",
    }
)

# A_Expr shapes that can restrict a column to a known set of values. The
# operator name is checked separately: `col <> ANY (...)` and `col NOT IN (...)`
# share these kinds but restrict nothing useful. So is the other operand: only a
# literal (or a bound parameter) pins the column to a value the caller named -
# see :func:`_constrained_column`.
_CONSTRAINING_EXPR_KINDS = frozenset(
    {
        A_Expr_Kind.AEXPR_OP,  # col = <value>
        A_Expr_Kind.AEXPR_IN,  # col IN (...)
        A_Expr_Kind.AEXPR_OP_ANY,  # col = ANY (ARRAY[...])
        A_Expr_Kind.AEXPR_OP_ALL,  # col = ALL (ARRAY[...])
    }
)

# Statement types :meth:`PolicyEngine.check_statement` knows how to reason
# about. Everything else - DML, COPY, PREPARE, DDL - is refused rather than
# silently passed: the engine models a statement by finding the SELECTs inside
# it, and a statement shape it does not model would sail through every check.
# ``SafeSqlDriver.ALLOWED_STMT_TYPES`` already excludes most of these, but the
# policy layer must not depend on that allowlist to stay safe.
_MODELED_STATEMENTS: tuple[type, ...] = (
    SelectStmt,
    ExplainStmt,
    DeclareCursorStmt,
    FetchStmt,
    ClosePortalStmt,
    VariableShowStmt,
    VacuumStmt,
    CreateExtensionStmt,
    DeallocateStmt,
)


class _Relation(NamedTuple):
    """One base-table reference inside a single query level."""

    schemaname: Optional[str]  # noqa: UP007
    relname: str
    # How the query addresses this relation: the alias if it has one, else the
    # relation name. Postgres hides the real name once an alias is given.
    refname: str


# A resolved column reference: (relation refname, column), both lower-cased.
# ``None`` for the refname means "could not be attributed to a single relation".
_ColumnKey = tuple[str, str]


class _Scope(NamedTuple):
    """The relations one query level can resolve a column reference against."""

    # Base tables only. CTE references are dropped: they resolve to the CTE's
    # output columns, which are whatever its (separately checked) body selected.
    relations: tuple[_Relation, ...]
    # How many FROM items the level has, counting CTE references and subselects.
    # An unqualified column can only be attributed to a single relation when the
    # whole visible stack has exactly one.
    item_count: int


class _ColumnRule(NamedTuple):
    """A table's compiled ``ColumnPolicy``. ``mode='all'`` never produces one."""

    mode: str  # "include" or "exclude"
    names: frozenset[str]  # lower-cased, for matching
    listed: tuple[str, ...]  # as configured, for messages


class _ColumnContext(NamedTuple):
    """Statement-wide facts the column walk carries down to every query level."""

    # Names declared by a WITH clause anywhere in the statement. A RangeVar
    # naming one of them is not a real relation.
    cte_names: frozenset[str]
    # Every masked column name of every base table the statement references.
    # A masked value can be re-exported from a CTE or a FROM-subquery under the
    # same name, at which point the scope machinery no longer attributes it to
    # the table it came from - so in a predicate position the *name* is refused
    # even when the qualifier resolves to a derived relation.
    masked_anywhere: frozenset[str]


#: Default for the two column-check entry points that can be called directly
#: (tests and future callers); a real walk always threads a populated context.
_EMPTY_COLUMN_CONTEXT = _ColumnContext(frozenset(), frozenset())


class _MaskedOutputs(NamedTuple):
    """How one query level's masked columns can be named by ORDER BY / GROUP BY."""

    names: frozenset[str]  # output names (alias, else source column name)
    positions: frozenset[int]  # 1-based target list positions
    # True when this level returns masked columns whose *position* cannot be
    # pinned down - a `*` over a masking table, whose width and column order
    # only the catalog knows. A positional key is then refused outright rather
    # than compared against a position set that is known to be incomplete.
    unresolved: bool = False


#: A level with nothing to resolve an ordering or grouping key against.
_NO_MASKED_OUTPUTS = _MaskedOutputs(frozenset(), frozenset(), False)


class _MaskedColumn(NamedTuple):
    """One statically known output column of a query level."""

    # Lower-cased output name, or None when the column has no inferable name
    # (an un-aliased expression). Only masked columns need a usable name.
    name: Optional[str]  # noqa: UP007
    masker: Optional[Callable[[Any], Any]]  # noqa: UP007
    # True when the value provably comes from the statement text rather than
    # from any relation - a literal, a VALUES entry, or a column of a derived
    # relation that is itself one of those. Union-ing such a column with a
    # masked one would hand the caller the mask of a plaintext it chose, so
    # :meth:`PolicyEngine._merge_set_operation` refuses that combination.
    constant: bool = False


class _QueryShape(NamedTuple):
    """What one query level returns, from the masking layer's point of view.

    ``columns`` is the positional target list, which is what a set operation
    lines up and what a column alias list renames. ``wildcard`` covers the
    columns a ``*`` would expand to: the policy layer has no catalog, so it
    cannot enumerate them, but it *does* know the names of the masked ones -
    and those names are exactly what Postgres will label the output with.
    """

    columns: tuple[_MaskedColumn, ...]
    wildcard: dict[str, Callable[[Any], Any]]


class _MaskScope(NamedTuple):
    """One query level's visible relations, for masking provenance.

    Wraps the :class:`_Scope` the column checks resolve against (base tables
    only) and adds the derived relations that scope deliberately drops -
    subqueries in FROM and CTE references - because a masked column can surface
    through either of them under a new name.
    """

    scope: _Scope
    derived: dict[str, _QueryShape]  # refname -> what it returns


class _MaskedSource(NamedTuple):
    """A masked source column that some expression can read."""

    origin: str  # "public.users.email" or "sub.email", for messages
    column: str  # the name the value lands under, before any alias
    masker: Callable[[Any], Any]


class PolicyEngine:
    """Enforces a single :class:`DatabasePolicy` against parsed statements."""

    def __init__(self, policy: DatabasePolicy, alias: str = DEFAULT_DATABASE_ALIAS) -> None:
        """Initialize the engine.

        Args:
            policy: The policy for the database this engine guards.
            alias: The database alias, used only to make messages actionable.
        """
        self.policy = policy
        self.alias = alias

        self._allow_all_schemas = WILDCARD in policy.allowed_schemas
        self._allowed_schemas = {s.lower() for s in policy.allowed_schemas}
        self._allow_all_tables = WILDCARD in policy.tables
        # Table keys may be written bare ("orders") or qualified ("sales.orders").
        self._tables = {name.lower(): table_policy for name, table_policy in policy.tables.items()}
        self._allowed_system_catalogs = {c.lower() for c in policy.allowed_system_catalogs}

        # Column enforcement walks the whole tree, so skip it entirely when no
        # table restricts its columns - which is the common case.
        self._has_column_rules = any(t.columns.mode != "all" for t in policy.tables.values())
        # Compiled ColumnPolicy per normalized (schema, table), filled lazily.
        self._column_rules: dict[tuple[str, str], Optional[_ColumnRule]] = {}  # noqa: UP007

        # Masking. Resolving column provenance is a whole extra pass over the
        # tree, so skip it entirely when no table masks anything.
        self._has_mask_rules = any(t.mask for t in policy.tables.values())
        # Bound maskers per normalized (schema, table), filled lazily and then
        # reused for every row of every query: build_column_maskers validates
        # and closes over the parameters once.
        self._table_maskers: dict[tuple[str, str], dict[str, Callable[[Any], Any]]] = {}
        # Masked column names per normalized (schema, table). Separate from
        # _table_maskers because the predicate check only needs the *names*, and
        # building a masker validates parameters the check never uses.
        self._masked_names: dict[tuple[str, str], frozenset[str]] = {}

        # A column that is both masked and named in require_predicate_on is
        # unqueryable: the rule demands a predicate on it, masking forbids one.
        # That is a configuration contradiction, so it is caught here - at
        # engine construction, before any query runs - rather than as a
        # baffling per-query rejection.
        self._reject_mask_filter_contradictions()

    def _reject_mask_filter_contradictions(self) -> None:
        """Refuse a policy whose ``require_predicate_on`` and ``mask`` cannot both hold.

        Raises:
            PolicyConfigError: If any table masks a column it also requires a
                filter on.
        """
        for name, table_policy in self.policy.tables.items():
            if not table_policy.mask or not table_policy.require_predicate_on:
                continue
            masked = {column.lower() for column in table_policy.mask}
            clashing = sorted(column for column in table_policy.require_predicate_on if column.lower() in masked)
            if not clashing:
                continue
            columns = ", ".join(f"'{column}'" for column in clashing)
            raise PolicyConfigError(
                f"Table '{name}' in database '{self.alias}' both masks and requires a filter on {columns}, "
                "which makes the table impossible to query: 'require_predicate_on' demands a WHERE predicate on "
                "the column, and a masked column may not be filtered on (a predicate over a masked column "
                "recovers its real value from which rows come back). Remove one of the two - drop the column "
                f"from 'tables.{name}.require_predicate_on', or drop its 'tables.{name}.mask' rule."
            )

    # ------------------------------------------------------------------
    # Table level checks
    # ------------------------------------------------------------------

    def is_table_allowed(self, schema: Optional[str], table: str) -> bool:  # noqa: UP007
        """Return True if the agent may reference ``schema.table``.

        ``schema`` may be None for an unqualified reference, in which case the
        default schema (``public``) is assumed.
        """
        schema_name, table_name = self._normalize(schema, table)

        if self._is_system_schema(schema_name):
            return self._is_system_catalog_allowed(schema_name, table_name)

        if not self._allow_all_schemas and schema_name not in self._allowed_schemas:
            return False

        if self._allow_all_tables:
            return True

        if self._lookup_table_policy(schema_name, table_name) is not None:
            return True

        return self._is_owned_sequence(schema_name, table_name)

    def _is_owned_sequence(self, schema_name: str, table_name: str) -> bool:
        """True for a serial/identity sequence belonging to an allowlisted table.

        A sequence is never written under ``tables:`` - operators list tables -
        yet the server's own sequence health check reads
        ``SELECT ... FROM "public"."users_id_seq"`` directly, which any table
        allowlist would otherwise refuse.

        The engine has no catalog access inside this synchronous validation
        path, so ownership cannot be proven through ``pg_depend``. Instead the
        default naming convention Postgres uses for ``serial`` and identity
        columns is recognised: ``<table>_<column>_seq``. Because a table name
        may itself contain underscores, every split point is tried and the
        sequence is permitted as soon as one prefix names an allowlisted table
        in the same schema.

        Deliberately *not* covered: a sequence created by hand
        (``CREATE SEQUENCE order_numbers``), a renamed one, or one attached to a
        table with ``ALTER SEQUENCE ... OWNED BY`` under a name that does not
        follow the convention. Those still have to be listed under ``tables:``.
        Conversely, an ordinary table that happens to be named
        ``<allowlisted-table>_<something>_seq`` becomes readable - the engine
        cannot tell a sequence from a table by name alone.
        """
        if not table_name.endswith(_SEQUENCE_SUFFIX):
            return False

        stem = table_name[: -len(_SEQUENCE_SUFFIX)]
        position = stem.rfind("_")
        while position > 0:
            if self._lookup_table_policy(schema_name, stem[:position]) is not None:
                return True
            position = stem.rfind("_", 0, position)
        return False

    def get_table_policy(self, schema: Optional[str], table: str) -> Optional[TablePolicy]:  # noqa: UP007
        """Return the configured :class:`TablePolicy`, if the table has one.

        Returns None for wildcard-allowed tables and for system catalogs, both
        of which carry no per-table rules. The required-predicate, column and
        masking checks all reach a relation's rules through here. Row limits
        are *not* among them: they are configured per database, not per table.
        """
        schema_name, table_name = self._normalize(schema, table)
        if self._is_system_schema(schema_name):
            return None
        return self._lookup_table_policy(schema_name, table_name)

    def check_table(self, schema: Optional[str], table: str) -> None:  # noqa: UP007
        """Raise :class:`PolicyViolation` if ``schema.table`` is not allowed."""
        self._check_identifier_case(schema, table)

        if self.is_table_allowed(schema, table):
            return

        schema_name, table_name = self._normalize(schema, table)
        qualified = f"{schema_name}.{table_name}"

        if self._is_system_schema(schema_name):
            raise PolicyViolation(
                f"Access to system catalog '{qualified}' is denied by the policy for database '{self.alias}' "
                f"(system_catalog_access='{self.policy.system_catalog_access}'). "
                "It can expose credentials or other sessions' data. "
                "If this catalog is genuinely required, add it to 'allowed_system_catalogs' in the policy config."
            )

        if not self._allow_all_schemas and schema_name not in self._allowed_schemas:
            allowed_schemas = ", ".join(sorted(self._allowed_schemas)) or "(none)"
            raise PolicyViolation(
                f"Access to schema '{schema_name}' is not allowed by the policy for database '{self.alias}' "
                f"(referenced as '{qualified}'). Allowed schemas: {allowed_schemas}."
            )

        raise PolicyViolation(
            f"Access to table '{qualified}' is not allowed by the policy for database '{self.alias}'. "
            f"Allowed tables: {self._describe_allowed_tables()}."
        )

    def _check_identifier_case(self, schema: Optional[str], table: str) -> None:  # noqa: UP007
        """Refuse a relation reference that is not already lower case.

        Postgres folds an *unquoted* identifier to lower case, so ``USERS`` and
        ``users`` name the same relation - but ``"USERS"`` is a **different**
        relation, and pglast reports the de-quoted spelling either way, with no
        flag saying whether quotes were written. The two are therefore
        indistinguishable here, and the allowlist is matched case-insensitively
        (:meth:`_normalize` lower-cases both sides), so ``"USERS"`` would borrow
        the rules - the exclude list, the mask rules, the required predicates -
        that the operator wrote for ``users``, while the rewritten SQL still
        reads the quoted, entirely different table.

        Guessing which one was meant fails open, so anything that is not
        already lower case is refused outright.

        Raises:
            PolicyViolation: If the schema or table name contains an upper-case
                character.
        """
        for part in (schema, table):
            if not part or part == part.lower():
                continue
            raise PolicyViolation(
                f"Relation name '{part}' contains upper-case characters, which the policy for database "
                f"'{self.alias}' cannot resolve safely. Postgres treats an unquoted 'USERS' and a quoted "
                f"'\"USERS\"' as two different relations, and the parse tree does not record which one was "
                f"written, so the policy cannot tell whether '{part}' is the table it has rules for or a "
                f"different table that merely folds to the same name. Write the relation in lower case - "
                f"'{part.lower()}' - or, if you really do need the quoted mixed-case relation, ask the "
                "operator to rename it: a mixed-case relation name cannot be allowlisted."
            )

    # ------------------------------------------------------------------
    # Statement level checks
    # ------------------------------------------------------------------

    def check_statement(self, parsed_stmt: Any) -> None:
        """Validate every table reference in an already-parsed statement.

        Args:
            parsed_stmt: A pglast AST node (typically a ``RawStmt``).

        Raises:
            PolicyViolation: If the statement is of a kind the engine does not
                model, or if it references a table, schema or system catalog
                the policy does not allow.
        """
        self._check_statement_kind(_statement_body(parsed_stmt))

        nodes = list(_walk(parsed_stmt))

        # CTE names look like RangeVars but are not real relations. Collect them
        # first so `WITH foo AS (...) SELECT * FROM foo` is not rejected.
        cte_names = _collect_cte_names(nodes)

        for _node, schemaname, relname in _base_table_refs(nodes, cte_names):
            self.check_table(schemaname, relname)

        # Required filters. Row limits are *not* checked here - they rewrite
        # the statement, so they live in apply_row_limit() which the driver
        # calls once validation has passed.
        self.check_required_predicates(parsed_stmt, nodes=nodes, cte_names=cte_names)

        # Column include/exclude, plus the predicate ban that masking carries
        # (a masked column may be selected but not filtered, ordered or grouped
        # on). This only ever *rejects*, so it is a check rather than a rewrite
        # and belongs here rather than alongside apply_row_limit().
        self.check_columns(parsed_stmt, cte_names=cte_names)

        # The planner-statistics views hold sampled values from application
        # tables, so they are a side channel around both of the above.
        self.check_statistics_columns(parsed_stmt, nodes=nodes, cte_names=cte_names)

        # Masking is *not* checked here. It produces a plan keyed by
        # output column that the driver applies to the returned rows, so it
        # runs from build_mask_plan() alongside apply_row_limit() - and only
        # for agent-supplied SQL, whose rows are what an agent gets to see.

    def _check_statement_kind(self, body: Any) -> None:
        """Refuse a statement shape none of the checks below actually model.

        Every rule in this module reasons about the SELECTs it can find in a
        parse tree. An ``INSERT``, a ``COPY``, a ``PREPARE`` or any DDL either
        moves data by a route the checks do not describe or defers the query to
        a later statement that never reaches them - so a silent pass is a
        silent hole. Today these shapes are unreachable because
        ``SafeSqlDriver.ALLOWED_STMT_TYPES`` rejects them first, but nothing
        documents that the policy layer *depends* on that, and a policy engine
        driven from anywhere else would have no protection at all.

        Raises:
            PolicyViolation: If ``body`` is not one of
                :data:`_MODELED_STATEMENTS`.
        """
        if isinstance(body, _MODELED_STATEMENTS):
            return

        kind = type(body).__name__
        raise PolicyViolation(
            f"Statements of kind '{kind}' are not allowed by the policy for database '{self.alias}': the "
            "policy engine only models read-only queries (SELECT, EXPLAIN, SHOW, VACUUM/ANALYZE and the "
            "cursor statements), and it cannot enforce table allowlisting, column exclusion, row limits or "
            "masking on anything else. Data-modifying statements, COPY and PREPARE are refused rather than "
            "passed through unchecked. Rewrite this as a SELECT."
        )

    # ------------------------------------------------------------------
    # Row limits
    # ------------------------------------------------------------------

    def effective_row_limit(self, requested: Optional[int] = None) -> int:  # noqa: UP007
        """Return the row limit to apply, clamped to the policy's maximum."""
        # A non-positive request is a caller that meant "no preference", not a
        # request for zero rows, so it falls back to the default like None does.
        if requested is None or requested <= 0:
            return self.policy.default_row_limit
        return min(requested, self.policy.max_row_limit)

    def apply_row_limit(self, parsed_stmt: Any) -> bool:
        """Force the policy's row limit onto the outermost SELECT, in place.

        The statement is *mutated*, so the caller must deparse the tree and
        execute the resulting SQL rather than the original text.

        Only the outermost SELECT is touched. A LIMIT pushed into a subquery,
        a CTE body or one arm of a set operation would change which rows the
        query computes, not merely how many it returns.

        Args:
            parsed_stmt: A pglast ``RawStmt`` (or a bare statement node).

        Returns:
            True if the tree was modified and must be re-deparsed.

        Raises:
            PolicyViolation: If the existing LIMIT cannot be statically bounded,
                or if the statement declares a cursor.
        """
        if not self.policy.enforce_row_limits:
            return False

        select = _statement_body(parsed_stmt)

        # A cursor is a hole straight through the row limit: `DECLARE c CURSOR
        # FOR SELECT * FROM orders` has no LIMIT to clamp, and the rows arrive
        # through `FETCH ALL FROM c`, a separate statement whose result size
        # this layer cannot bound. Capping each FETCH would not help either -
        # an agent simply issues more of them, and MOVE/scroll makes even
        # counting them unreliable. Pushing a LIMIT into the cursor's own query
        # would bound it, but it silently changes what the cursor means (a
        # scrollable cursor over a truncated set), so the cursor is refused
        # instead - exactly as build_mask_plan already refuses a cursor over
        # masked data.
        if isinstance(select, DeclareCursorStmt):
            raise PolicyViolation(
                f"Declaring a cursor is not allowed by the policy for database '{self.alias}' while row limits "
                f"are enforced (default {self.policy.default_row_limit} rows, maximum {self.policy.max_row_limit}). "
                "A cursor's rows are returned by later FETCH statements, which the policy cannot bound, so the "
                "cursor would return the whole table regardless of the limit. Run the SELECT directly instead of "
                f"declaring a cursor for it, adding an explicit 'LIMIT n' (n <= {self.policy.max_row_limit}) if you "
                "need more than the default."
            )

        # EXPLAIN / SHOW / VACUUM and friends are left alone: they either return
        # no table data or have no LIMIT clause to speak of.
        if not isinstance(select, SelectStmt):
            return False

        limit_count = select.limitCount

        # `FETCH FIRST n ROWS WITH TIES` returns every row tied with the n-th,
        # which is unbounded (`ORDER BY 1 FETCH FIRST 1 ROW WITH TIES` over a
        # constant sort key returns the whole table). It cannot be capped by
        # rewriting the count, so it is refused outright.
        if select.limitOption == LimitOption.LIMIT_OPTION_WITH_TIES:
            raise PolicyViolation(
                f"'WITH TIES' is not allowed by the policy for database '{self.alias}': it can return "
                f"unboundedly many rows regardless of the row limit ({self.policy.max_row_limit} max). "
                "Use 'FETCH FIRST n ROWS ONLY' or a plain LIMIT instead."
            )

        # No LIMIT at all, or an explicit `LIMIT ALL` (which means unbounded).
        if limit_count is None or (isinstance(limit_count, A_Const) and limit_count.isnull):
            self._set_limit(select, self.policy.default_row_limit)
            logger.debug("Policy injected LIMIT %d for database '%s'", self.policy.default_row_limit, self.alias)
            return True

        literal = _integer_literal(limit_count)
        if literal is None:
            # A parameter placeholder, a scalar subquery or any computed
            # expression cannot be bounded without executing it, so there is no
            # safe way to clamp it. Refusing is the only option that cannot let
            # an unbounded result set through.
            raise PolicyViolation(
                f"The LIMIT of this query is not a plain integer literal, so the policy for database "
                f"'{self.alias}' cannot verify it stays within the maximum of {self.policy.max_row_limit} rows. "
                f"Write the limit as a literal, for example 'LIMIT {self.policy.default_row_limit}'."
            )

        if literal > self.policy.max_row_limit:
            self._set_limit(select, self.policy.max_row_limit)
            logger.debug("Policy clamped LIMIT %d down to %d for database '%s'", literal, self.policy.max_row_limit, self.alias)
            return True

        # Already within the cap (including `LIMIT 0`): leave it exactly as-is.
        return False

    @staticmethod
    def _set_limit(select: SelectStmt, count: int) -> None:
        select.limitCount = A_Const(val=Integer(count))
        select.limitOption = LimitOption.LIMIT_OPTION_COUNT

    # ------------------------------------------------------------------
    # Required filters
    # ------------------------------------------------------------------

    def check_required_predicates(
        self,
        parsed_stmt: Any,
        nodes: Optional[list[Node]] = None,  # noqa: UP007
        cte_names: Optional[set[str]] = None,  # noqa: UP007
    ) -> None:
        """Require an AND-reachable predicate for every configured filter column.

        Each query level (the outer SELECT, every subquery, every CTE body and
        every arm of a set operation) is checked independently: a predicate in
        a subquery cannot vouch for the outer query, nor the other way round.

        Args:
            parsed_stmt: A pglast ``RawStmt`` (or a bare statement node).
            nodes: Pre-computed flattened node list, to avoid walking twice.
            cte_names: Pre-computed CTE names, to avoid walking twice.

        Raises:
            PolicyViolation: If a table's ``require_predicate_on`` is unmet.
        """
        if nodes is None:
            nodes = list(_walk(parsed_stmt))
        if cte_names is None:
            cte_names = _collect_cte_names(nodes)

        for node in nodes:
            if isinstance(node, SelectStmt):
                self._check_query_level(node, cte_names)

    def _check_query_level(self, select: SelectStmt, cte_names: set[str]) -> None:
        """Enforce require_predicate_on for the tables named in one SELECT's FROM."""
        relations: list[_Relation] = []
        join_quals: list[Node] = []
        # Set-operation nodes (UNION/INTERSECT/EXCEPT) carry no FROM of their
        # own; their arms are separate SelectStmt nodes checked on their own.
        from_item_count = sum(_collect_from_item(item, relations, join_quals) for item in select.fromClause or ())

        requirements = self._collect_requirements(relations, cte_names)
        if not requirements:
            return

        # Only predicates that must hold for every returned row count. That is
        # the top-level WHERE conjuncts plus INNER JOIN ON conjuncts; anything
        # under OR or NOT, and any outer join's ON clause (which null-extends
        # instead of filtering), is ignored.
        predicates: list[Node] = list(_and_conjuncts(select.whereClause))
        for quals in join_quals:
            predicates.extend(_and_conjuncts(quals))

        # A bare `user_id = 5` can only be attributed to a relation when the
        # query level has exactly one FROM item; otherwise the policy layer
        # would have to know each table's columns to resolve it.
        sole_ref = relations[0].refname if from_item_count == 1 and len(relations) == 1 else None

        constrained: set[_ColumnKey] = set()
        # `a.tenant = b.tenant AND b.tenant = 5` also pins a.tenant, so equated
        # column pairs are tracked and the constraint propagated across them.
        equated: dict[_ColumnKey, set[_ColumnKey]] = {}
        unresolved_columns: set[str] = set()

        for predicate in predicates:
            column_ref = _constrained_column(predicate)
            if column_ref is not None:
                key = _resolve_column(column_ref, sole_ref)
                if key is None:
                    parts = _column_ref_parts(column_ref)
                    if parts is not None:
                        unresolved_columns.add(parts[1])
                else:
                    constrained.add(key)
                continue

            pair = _equated_columns(predicate)
            if pair is not None:
                left = _resolve_column(pair[0], sole_ref)
                right = _resolve_column(pair[1], sole_ref)
                if left is not None and right is not None:
                    equated.setdefault(left, set()).add(right)
                    equated.setdefault(right, set()).add(left)

        for relation, required_columns in requirements:
            for column in required_columns:
                key = (relation.refname.lower(), column.lower())
                if _reaches_constraint(key, constrained, equated):
                    continue
                raise self._required_predicate_violation(relation, column, unresolved_columns)

    def _collect_requirements(self, relations: list[_Relation], cte_names: set[str]) -> list[tuple[_Relation, list[str]]]:
        """Pair each relation in a query level with its required predicate columns."""
        requirements: list[tuple[_Relation, list[str]]] = []
        for relation in relations:
            # A CTE reference is not a real table; its body is checked as its
            # own query level.
            if relation.schemaname is None and relation.relname.lower() in cte_names:
                continue
            table_policy = self.get_table_policy(relation.schemaname, relation.relname)
            if table_policy is not None and table_policy.require_predicate_on:
                requirements.append((relation, list(table_policy.require_predicate_on)))
        return requirements

    def _required_predicate_violation(self, relation: _Relation, column: str, unresolved_columns: set[str]) -> PolicyViolation:
        schema_name, table_name = self._normalize(relation.schemaname, relation.relname)
        qualified = f"{schema_name}.{table_name}"
        ref = relation.refname

        message = (
            f"Query on table '{qualified}' must constrain column '{column}': the policy for database "
            f"'{self.alias}' lists it in require_predicate_on. Add a predicate that pins it to values you "
            f"name, such as '{ref}.{column} = <value>' or '{ref}.{column} IN (<value>, <value>)', to "
            "this query's WHERE clause. It must be reachable through AND only - a predicate inside OR "
            "or NOT, in an outer join's ON clause, or in a different subquery does not count. A "
            f"predicate that only tests for presence does not count either: '{ref}.{column} IS NOT NULL' "
            f"and '{ref}.{column} IS NULL' both leave the rows unbounded, and so does comparing the "
            "column against a subquery instead of against literal values."
        )
        if column.lower() in {c.lower() for c in unresolved_columns}:
            message += (
                f" (An unqualified '{column}' predicate was found but this query level has more than one "
                f"FROM item, so it cannot be attributed to '{qualified}'; qualify it as '{ref}.{column}'.)"
            )
        return PolicyViolation(message)

    # ------------------------------------------------------------------
    # Column include / exclude, and the predicate ban on masked columns
    # ------------------------------------------------------------------

    def check_columns(
        self,
        parsed_stmt: Any,
        cte_names: Optional[set[str]] = None,  # noqa: UP007
    ) -> None:
        """Reject every reference to a column a table's ``ColumnPolicy`` hides.

        Enforcement covers the *whole* statement, not just the target list: a
        hidden column used in WHERE, JOIN ... ON, GROUP BY, HAVING, ORDER BY or
        inside a function call leaks its values through which rows come back,
        even though it is never returned.

        A *masked* column gets the same predicate treatment, for the same
        reason. Returning ``al***@example.com`` is the whole point of masking,
        so a masked column stays selectable - but ``WHERE email = 'ceo@acme.com'``
        or ``ORDER BY email`` turns result membership (or row order) into an
        oracle that recovers the real value one comparison at a time, with the
        mask never being defeated directly. Masked columns are therefore
        rejected in exactly the positions an excluded column is rejected in,
        and allowed in exactly the one position an excluded column is not:
        the target list.

        A wildcard (``*`` or ``t.*``) over a restricted table is refused rather
        than expanded. Expanding it would need a live catalog lookup inside this
        pure, synchronous validation path, and a stale or failed lookup would
        fail *open* - it would emit a column list that no longer matches the
        table. Refusing fails closed, and the message tells the agent to name
        the columns it wants.

        Each query level resolves against its own FROM list. A CTE body is
        checked where it is written and starts from an empty scope, because it
        cannot see the enclosing query's relations; conversely a column selected
        *from* a CTE names the CTE's output, so it is not attributed to the base
        table the CTE happened to read.

        A derived relation is *not* opaque, though. The walk carries the same
        :class:`_MaskScope` provenance the mask planner builds, so a masked
        column renamed on its way out of a CTE or a FROM-subquery
        (``SELECT email AS e FROM users``) is still recognised as that column
        in ``s.e``, ``ORDER BY e`` or ``GROUP BY 1``. Sharing one notion of
        "what a derived relation exports" between the two traversals is what
        keeps the ban and the mask plan from disagreeing.

        Args:
            parsed_stmt: A pglast ``RawStmt`` (or a bare statement node).
            cte_names: Pre-computed CTE names, to avoid walking twice.

        Raises:
            PolicyViolation: If a hidden column is referenced, if a wildcard
                covers a restricted table, or if an unqualified column could
                bind to a restricted table but cannot be attributed to one.
        """
        if not self._has_column_rules and not self._has_mask_rules:
            return

        nodes = list(_walk(parsed_stmt))
        if cte_names is None:
            cte_names = _collect_cte_names(nodes)

        ctx = _ColumnContext(frozenset(cte_names), self._statement_masked_names(nodes, cte_names))
        self._check_columns_in(parsed_stmt, (), {}, ctx, predicate=False)

    def _statement_masked_names(self, nodes: list[Node], cte_names: set[str]) -> frozenset[str]:
        """Every masked column name of every base table the statement references.

        The last-resort backstop behind :class:`_MaskScope` provenance. The
        shapes resolve a renamed or re-exported masked column exactly, but only
        for derived relations they can shape - a set-returning function, a
        record variable or a FROM item this layer does not model exports
        columns it cannot enumerate. Within a statement that actually reads a
        masking table, the *name* is then refused wherever it resurfaces; an
        unrelated ``email`` column in a statement that reads no masking table
        stays usable.
        """
        if not self._has_mask_rules:
            return frozenset()

        names: set[str] = set()
        for _node, schemaname, relname in _base_table_refs(nodes, cte_names):
            names.update(self._masked_column_names(_Relation(schemaname, relname, relname)))
        return frozenset(names)

    def _check_columns_in(
        self,
        node: Any,
        scopes: tuple[_MaskScope, ...],
        ctes: dict[str, _QueryShape],
        ctx: _ColumnContext,
        predicate: bool,
    ) -> None:
        """Walk ``node``, tracking which relations are in scope at each level.

        ``predicate`` says whether the subtree sits in a filtering position -
        a WHERE / HAVING / ON clause, an ordering or grouping key - which is
        what decides whether a *masked* column reference is allowed.
        """
        if isinstance(node, (list, tuple)):
            for item in node:
                self._check_columns_in(item, scopes, ctes, ctx, predicate)
            return

        if not isinstance(node, Node):
            return

        if isinstance(node, SelectStmt):
            self._check_select_columns(node, scopes, ctes, ctx, predicate)
            return

        if isinstance(node, CommonTableExpr):
            # Reached only for a CTE that is not hanging off a SelectStmt's
            # withClause; the scope stack is reset either way.
            self._check_columns_in(node.ctequery, (), ctes, ctx, predicate=False)
            return

        if isinstance(node, WindowDef):
            # `OVER (PARTITION BY email ORDER BY email)` orders and buckets by
            # the real value, whether the window is named in windowClause or
            # written inline in the target list.
            predicate = True

        if isinstance(node, ColumnRef):
            self._check_column_ref(node, scopes, predicate, ctx)
            return

        if isinstance(node, FuncCall) and node.agg_filter is not None:
            # `count(*) FILTER (WHERE email = 'x')` decides which rows are
            # counted, so the FILTER condition is a WHERE clause in every sense
            # that matters here - even though it hangs off a target-list entry
            # rather than off the SelectStmt (see _PREDICATE_SLOTS).
            self._check_columns_in(node.agg_filter, scopes, ctes, ctx, predicate=True)

        for attr_name, attr in _node_children(node):
            # Already walked just above, as a predicate rather than a value.
            if attr_name == "agg_filter" and isinstance(node, FuncCall):
                continue
            self._check_columns_in(attr, scopes, ctes, ctx, predicate)

    def _check_select_columns(
        self,
        select: SelectStmt,
        scopes: tuple[_MaskScope, ...],
        ctes: dict[str, _QueryShape],
        ctx: _ColumnContext,
        predicate: bool,
    ) -> None:
        """Check one query level with its own FROM relations pushed on the stack.

        ``predicate`` is inherited, not reset: a sublink in a WHERE clause
        (``WHERE id IN (SELECT email FROM users)``) puts its *target list* in a
        filtering position, so the whole nested level is treated as one.
        """
        # The CTE bodies are shaped first, so that a reference to one resolves
        # to what it exports rather than to nothing.
        ctes = self._declare_ctes(select, ctes)

        # A CTE body cannot reference the enclosing query's FROM list, so it is
        # checked against an empty stack rather than inheriting this one.
        with_clause = select.withClause
        if with_clause is not None:
            for cte in with_clause.ctes or ():
                self._check_columns_in(cte, (), ctes, ctx, predicate=False)

        inner = (*scopes, self._level_scope(select, scopes, ctes, ctx))

        # A bare name in ORDER BY resolves to an output column name in
        # preference to an input column (Postgres documents that precedence),
        # so `SELECT id AS x FROM t ORDER BY x` never touches t.x. The same is
        # *not* true of GROUP BY, where the input column wins, nor of an ORDER
        # BY expression such as `ORDER BY lower(x)` - both are left to the
        # normal, conservative path.
        output_aliases = frozenset(str(t.name).lower() for t in select.targetList or () if isinstance(t, ResTarget) and t.name)
        # ... but a masked output column is still the real value as far as the
        # sort is concerned, so `SELECT email AS c FROM users ORDER BY c` and
        # `ORDER BY 1` have to be caught by position/alias instead. Resolving
        # the output columns can be as expensive as shaping the whole level, so
        # it is done only when there is a key that needs resolving.
        masked_outputs = _NO_MASKED_OUTPUTS
        if select.sortClause or select.groupClause:
            masked_outputs = self._masked_output_columns(select, inner, ctes)

        for attr_name, attr in _node_children(select):
            if attr_name == "withClause":
                # Already checked above, against an empty scope stack.
                continue
            if attr_name == "sortClause":
                self._check_sort_clause(attr, inner, ctes, ctx, output_aliases, masked_outputs)
            elif attr_name == "groupClause":
                self._check_group_clause(attr, inner, ctes, ctx, masked_outputs)
            elif attr_name == "fromClause":
                items = attr if isinstance(attr, (list, tuple)) else (attr,)
                for item in items:
                    self._reject_natural_join(item)
                # The FROM list itself is not a predicate position - a LATERAL
                # subquery inside it selects values like any other query - but
                # the JOIN ... ON quals hanging off it are.
                self._check_columns_in(attr, inner, ctes, ctx, predicate)
                quals: list[Node] = []
                for item in items:
                    _collect_all_join_quals(item, quals)
                self._check_columns_in(quals, inner, ctes, ctx, predicate=True)
            else:
                self._check_columns_in(attr, inner, ctes, ctx, predicate or attr_name in _PREDICATE_SLOTS)

    def _level_scope(
        self,
        select: SelectStmt,
        scopes: tuple[_MaskScope, ...],
        ctes: dict[str, _QueryShape],
        ctx: _ColumnContext,
    ) -> _MaskScope:
        """The relations one query level exposes: base tables plus derived ones.

        When nothing is masked there is no provenance to follow, so the derived
        half is skipped and only the base tables the include/exclude rules need
        are collected.
        """
        if self._has_mask_rules:
            return self._build_mask_scope(select, scopes, ctes)
        return _MaskScope(self._build_scope(select, ctx.cte_names), {})

    def _reject_natural_join(self, item: Any) -> None:
        """Refuse ``NATURAL JOIN`` over a table with column or mask rules.

        A natural join's join columns are whichever names the two relations
        happen to share, which only the catalog knows. This layer has none, so
        it cannot tell whether the implicit ``ON`` clause compares a hidden or
        masked column - and an implicit predicate over one is exactly the
        oracle ``JOIN ... USING`` is refused for. Guessing would fail open, so
        the join is refused whenever either side carries rules at all.

        Raises:
            PolicyViolation: If a natural join touches a restricted table.
        """
        for left, right in _natural_join_sides(item):
            for relation in (*left, *right):
                rule = self._column_rule(relation)
                masked = self._masked_column_names(relation)
                if rule is None and not masked:
                    continue
                raise self._natural_join_violation(relation)

    def _natural_join_violation(self, relation: _Relation) -> PolicyViolation:
        qualified = self._qualified_name(relation)
        logger.debug("Policy rejected a NATURAL JOIN over '%s' for database '%s'", qualified, self.alias)
        return PolicyViolation(
            f"'NATURAL JOIN' is not allowed on table '{qualified}' by the policy for database '{self.alias}': "
            "the table restricts or masks some of its columns, and a natural join is implicitly joined on every "
            "column name the two relations share. The policy layer has no catalog, so it cannot enumerate those "
            "names and cannot tell whether a restricted column is among them - and joining on one answers "
            "comparisons against its real values. Write the join condition out explicitly with 'ON', naming the "
            "columns you mean."
        )

    def _check_sort_clause(
        self,
        sort_clause: Any,
        scopes: tuple[_MaskScope, ...],
        ctes: dict[str, _QueryShape],
        ctx: _ColumnContext,
        output_aliases: frozenset[str],
        masked_outputs: _MaskedOutputs,
    ) -> None:
        """Check ORDER BY, skipping bare references to this level's own aliases."""
        for item in sort_clause or ():
            target = item.node if isinstance(item, SortBy) else item
            self._reject_masked_output_key(target, masked_outputs, "ORDER BY")
            if isinstance(target, ColumnRef) and _bare_column_name(target) in output_aliases:
                continue
            if _integer_literal(target) is not None:
                # `ORDER BY 2` is a target-list position, already checked above.
                continue
            self._check_columns_in(target, scopes, ctes, ctx, predicate=True)

    def _check_group_clause(
        self,
        group_clause: Any,
        scopes: tuple[_MaskScope, ...],
        ctes: dict[str, _QueryShape],
        ctx: _ColumnContext,
        masked_outputs: _MaskedOutputs,
    ) -> None:
        """Check GROUP BY, resolving ``GROUP BY 1`` back to its target-list entry.

        ``GROUPING SETS``, ``CUBE`` and ``ROLLUP`` wrap their keys in a
        ``GroupingSet`` node (and nest, for ``GROUPING SETS ((a), (b))``), so
        the positional form ``GROUP BY GROUPING SETS ((1))`` would otherwise
        arrive here as an opaque node and group by the real value.
        """
        for item in group_clause or ():
            if isinstance(item, GroupingSet):
                self._check_group_clause(item.content, scopes, ctes, ctx, masked_outputs)
                continue
            self._reject_masked_output_key(item, masked_outputs, "GROUP BY")
            if _integer_literal(item) is not None:
                continue
            self._check_columns_in(item, scopes, ctes, ctx, predicate=True)

    def _reject_masked_output_key(self, node: Any, masked_outputs: _MaskedOutputs, clause: str) -> None:
        """Refuse an ordering/grouping key that names a masked output column.

        Covers the two shapes the normal column walk cannot see: a reference to
        this level's own output alias, and a 1-based target-list position.
        """
        if not masked_outputs.names and not masked_outputs.positions and not masked_outputs.unresolved:
            return

        if isinstance(node, ColumnRef):
            bare = _bare_column_name(node)
            if bare is not None and bare in masked_outputs.names:
                raise self._masked_output_key_violation(bare, clause)
            return

        position = _integer_literal(node)
        if position is None:
            return
        if position in masked_outputs.positions:
            raise self._masked_output_key_violation(f"position {position}", clause)
        if masked_outputs.unresolved:
            raise self._unresolved_output_key_violation(position, clause)

    def _masked_output_columns(
        self,
        select: SelectStmt,
        scopes: tuple[_MaskScope, ...],
        ctes: dict[str, _QueryShape],
    ) -> _MaskedOutputs:
        """The output names and 1-based positions of this level's masked columns.

        Two shapes of query level produce output columns, and both are covered.

        A level with a target list is read straight off it. A *set operation*
        has no target list of its own - ``larg`` and ``rarg`` each have one, and
        the result is their positional merge - so the same
        :meth:`_shape_of` / :meth:`_merge_set_operation` walk the mask plan is
        built from is used to resolve it. That is deliberate: the merge is where
        "masked in *either* arm" is decided and where the output names are taken
        from the leftmost arm, exactly as Postgres defines them, so
        ``... UNION ALL ... ORDER BY 2`` is refused on precisely the columns the
        plan masks rather than on a second, drifting notion of them.

        Either shape can also come back *unresolved*: a ``*`` over a masking
        table contributes masked output columns whose position this layer cannot
        know, because enumerating them needs a catalog it does not have.
        """
        if not self._has_mask_rules:
            return _NO_MASKED_OUTPUTS

        if select.op is not None and select.op != SetOperation.SETOP_NONE:
            return self._set_operation_outputs(select, scopes, ctes)

        names: set[str] = set()
        positions: set[int] = set()
        unresolved = False
        for index, target in enumerate(select.targetList or (), start=1):
            if not isinstance(target, ResTarget) or not isinstance(target.val, ColumnRef):
                continue
            if _is_star_ref(target.val):
                sources, _wide = self._mask_sources(target.val, scopes, ctes)
                unresolved = unresolved or bool(sources)
                continue
            if not self._column_ref_is_masked(target.val, scopes):
                continue
            positions.add(index)
            name = str(target.name).lower() if target.name else _output_name_of(target.val)
            if name:
                names.add(name)
        return _MaskedOutputs(frozenset(names), frozenset(positions), unresolved)

    def _set_operation_outputs(
        self,
        select: SelectStmt,
        scopes: tuple[_MaskScope, ...],
        ctes: dict[str, _QueryShape],
    ) -> _MaskedOutputs:
        """The masked output columns of a ``UNION`` / ``INTERSECT`` / ``EXCEPT``.

        Nested set operations need no special handling: :meth:`_shape_of`
        recurses into both arms and merges bottom-up, so the columns handed back
        here are already the whole tree's.
        """
        shape = self._shape_of(select, scopes, ctes)
        names: set[str] = set()
        positions: set[int] = set()
        for index, column in enumerate(shape.columns, start=1):
            if column.masker is None:
                continue
            positions.add(index)
            if column.name:
                names.add(column.name)
        return _MaskedOutputs(frozenset(names), frozenset(positions), bool(shape.wildcard))

    def _column_ref_is_masked(self, column_ref: ColumnRef, scopes: tuple[_MaskScope, ...]) -> bool:
        """True if a plain column reference resolves to a masked value.

        Delegates to the mask planner's own resolution, so a masked column
        renamed by a CTE or a FROM-subquery is recognised here too - which is
        what makes ``ORDER BY e`` over ``(SELECT email AS e FROM users) s``
        refusable.
        """
        if _is_star_ref(column_ref):
            return False
        sources, _wide = self._mask_sources(column_ref, scopes, {})
        return bool(sources)

    def _derived_mask_origin(
        self,
        qualifier: Optional[str],  # noqa: UP007
        column: Optional[str],  # noqa: UP007
        scopes: tuple[_MaskScope, ...],
    ) -> Optional[str]:  # noqa: UP007
        """The derived relation in scope that exports ``column`` masked, if any.

        ``qualifier`` names the relation when the reference is qualified;
        ``None`` searches every derived relation, because a bare name could
        bind to any of them. ``column`` is ``None`` for a wildcard or whole-row
        reference, which stands for every column the relation exports.
        """
        for scope in reversed(scopes):
            for refname, shape in scope.derived.items():
                if qualifier is not None and refname != qualifier:
                    continue
                if column is None:
                    if shape.wildcard or any(candidate.masker is not None for candidate in shape.columns):
                        return refname
                elif _shape_masker(shape, column) is not None:
                    return refname
        return None

    def _build_scope(self, select: SelectStmt, cte_names: set[str]) -> _Scope:
        """Collect the base relations one SELECT's FROM clause makes visible."""
        relations: list[_Relation] = []
        join_quals: list[Node] = []
        item_count = sum(_collect_from_item(item, relations, join_quals) for item in select.fromClause or ())
        base = tuple(r for r in relations if not (r.schemaname is None and r.relname.lower() in cte_names))
        return _Scope(base, item_count)

    def _check_column_ref(
        self,
        column_ref: ColumnRef,
        scopes: tuple[_MaskScope, ...],
        predicate: bool = False,
        ctx: _ColumnContext = _EMPTY_COLUMN_CONTEXT,
    ) -> None:
        """Resolve one column reference and reject it if the policy hides it."""
        fields = list(column_ref.fields or ())
        if not fields:
            return
        names = _field_names(column_ref)

        if isinstance(fields[-1], A_Star):
            self._check_star_ref(names, scopes, predicate)
            return

        if not names:
            return

        base = _base_scopes(scopes)
        column = names[-1]
        if len(names) >= 2:
            # Qualified: the relation is named, so resolution is exact. An
            # unknown qualifier is a CTE, a subquery alias, a set-returning
            # function or a record variable - none of which the policy governs,
            # except that a derived relation can be re-exporting a masked value.
            relation = _resolve_refname(names[-2], base)
            if relation is None:
                # Refused on either of two grounds: the derived relation
                # demonstrably exports this column masked, whatever the inner
                # query named it, or the statement reads a masking table the
                # shapes could not follow the name out of at all
                # (ctx.masked_anywhere, the last-resort backstop).
                if predicate and (self._derived_mask_origin(names[-2], column, scopes) is not None or column in ctx.masked_anywhere):
                    raise self._laundered_mask_violation(f"{names[-2]}.{column}", column)
                return
            rule = self._column_rule(relation)
            if rule is not None and not _column_is_readable(rule, column):
                raise self._column_violation(relation, column, rule)
            if predicate and column in self._masked_column_names(relation):
                raise self._masked_predicate_violation(relation, column)
            return

        self._check_unqualified_column(column, scopes, predicate, ctx)

    def _check_star_ref(self, names: list[str], scopes: tuple[_MaskScope, ...], predicate: bool) -> None:
        """Reject a ``*`` / ``t.*`` that expands over a restricted relation.

        A wildcard is refused rather than expanded: expanding it needs a live
        catalog lookup this synchronous path does not have, and a stale one
        would fail open. ``names`` holds the reference's name parts with the
        star itself already stripped, so a qualified ``t.*`` still has its
        qualifier as the last entry while a bare ``*`` has none at all.
        """
        if names:
            # `u.*` / `public.users.*` - the last name is the relation.
            relation = _resolve_refname(names[-1], _base_scopes(scopes))
            if relation is None:
                if predicate and self._derived_mask_origin(names[-1], None, scopes) is not None:
                    raise self._laundered_mask_violation(f"{names[-1]}.*", names[-1])
                return
            rule = self._column_rule(relation)
            if rule is not None:
                raise self._wildcard_violation(relation, rule, f"{names[-1]}.*")
            if predicate and self._masked_column_names(relation):
                raise self._masked_predicate_violation(relation, f"{names[-1]}.*")
            return

        # A bare `*` expands over this level's FROM list only.
        for relation in scopes[-1].scope.relations if scopes else ():
            rule = self._column_rule(relation)
            if rule is not None:
                raise self._wildcard_violation(relation, rule, "*")
            if predicate and self._masked_column_names(relation):
                raise self._masked_predicate_violation(relation, "*")
        if predicate and scopes and self._derived_mask_origin(None, None, scopes[-1:]) is not None:
            raise self._laundered_mask_violation("*", "*")

    def _check_unqualified_column(
        self,
        column: str,
        scopes: tuple[_MaskScope, ...],
        predicate: bool = False,
        ctx: _ColumnContext = _EMPTY_COLUMN_CONTEXT,
    ) -> None:
        """Reject a bare column name that could bind to a restricted table.

        Without a column catalog the engine cannot know which relation in scope
        actually owns the name, so anything that *could* be a hidden column is
        refused. The whole visible stack is considered, not just the innermost
        level: a correlated subquery resolves an unmatched bare name against the
        enclosing query, which would otherwise be a way to read a hidden column
        from inside a nested SELECT.
        """
        # A bare name that matches a relation in scope is a whole-row reference
        # (`SELECT u FROM users u`, `row_to_json(u)`, `(u).ssn`), which yields
        # every column of the row - so it is refused exactly like `u.*`.
        whole_row = _resolve_refname(column, _base_scopes(scopes))
        if whole_row is not None:
            whole_row_rule = self._column_rule(whole_row)
            if whole_row_rule is not None:
                raise self._wildcard_violation(whole_row, whole_row_rule, column)
            if predicate and self._masked_column_names(whole_row):
                raise self._masked_predicate_violation(whole_row, column)
        elif predicate and self._derived_mask_origin(column, None, scopes) is not None:
            # The same whole-row reference, but over a subquery or a CTE.
            raise self._laundered_mask_violation(column, column)

        forbidden: Optional[_Relation] = None  # noqa: UP007
        forbidden_rule: Optional[_ColumnRule] = None  # noqa: UP007
        masked: Optional[_Relation] = None  # noqa: UP007
        item_count = 0

        for scope in scopes:
            item_count += scope.scope.item_count
            for relation in scope.scope.relations:
                rule = self._column_rule(relation)
                if rule is not None and not _column_is_readable(rule, column) and forbidden is None:
                    forbidden, forbidden_rule = relation, rule
                if predicate and masked is None and column in self._masked_column_names(relation):
                    masked = relation

        if forbidden is not None and forbidden_rule is not None:
            if item_count > 1:
                raise self._ambiguous_column_violation(forbidden, column, forbidden_rule)
            raise self._column_violation(forbidden, column, forbidden_rule)

        if masked is not None:
            # A bare name that could belong to a masked column is refused even
            # when several FROM items make the binding ambiguous: without a
            # catalog the engine cannot rule the masked table out, and guessing
            # would fail open.
            raise self._masked_predicate_violation(masked, column, ambiguous=item_count > 1)

        if predicate:
            origin = self._derived_mask_origin(None, column, scopes)
            if origin is not None:
                # A derived relation in scope exports this exact name masked -
                # `(SELECT email AS e FROM users) s` reached through a bare `e`.
                raise self._laundered_mask_violation(f"{origin}.{column}", column)

        if predicate and column in ctx.masked_anywhere:
            # No relation in scope demonstrably owns the name, but the statement
            # does read a table that masks it - so it may have arrived through a
            # FROM item this layer cannot shape.
            raise self._laundered_mask_violation(column, column)

    def _masked_column_names(self, relation: _Relation) -> frozenset[str]:
        """The lower-cased names of a base table's masked columns."""
        if not self._has_mask_rules:
            return frozenset()

        key = self._normalize(relation.schemaname, relation.relname)
        cached = self._masked_names.get(key)
        if cached is not None:
            return cached

        table_policy = self.get_table_policy(relation.schemaname, relation.relname)
        names = frozenset(column.lower() for column in table_policy.mask) if table_policy is not None else frozenset()
        self._masked_names[key] = names
        return names

    def _column_rule(self, relation: _Relation) -> Optional[_ColumnRule]:  # noqa: UP007
        """Return the compiled column restriction for a relation, if it has one."""
        key = self._normalize(relation.schemaname, relation.relname)
        if key in self._column_rules:
            return self._column_rules[key]

        rule: Optional[_ColumnRule] = None  # noqa: UP007
        table_policy = self.get_table_policy(relation.schemaname, relation.relname)
        if table_policy is not None and table_policy.columns.mode != "all":
            columns = table_policy.columns
            rule = _ColumnRule(columns.mode, frozenset(c.lower() for c in columns.list), tuple(columns.list))

        self._column_rules[key] = rule
        return rule

    # --- column violation messages ------------------------------------

    def _column_violation(self, relation: _Relation, column: str, rule: _ColumnRule) -> PolicyViolation:
        qualified = self._qualified_name(relation)
        logger.debug("Policy rejected column '%s' of '%s' for database '%s'", column, qualified, self.alias)
        return PolicyViolation(
            f"Column '{column}' of table '{qualified}' is not readable under the policy for database "
            f"'{self.alias}'. {self._describe_readable_columns(qualified, rule)} A hidden column may not be "
            "selected, filtered on, joined on, grouped by or ordered by: using it in a WHERE clause still "
            "leaks its values through which rows come back."
        )

    def _ambiguous_column_violation(self, relation: _Relation, column: str, rule: _ColumnRule) -> PolicyViolation:
        qualified = self._qualified_name(relation)
        logger.debug("Policy rejected ambiguous column '%s' near '%s' for database '%s'", column, qualified, self.alias)
        return PolicyViolation(
            f"Unqualified column '{column}' cannot be attributed to a table: this query level has more than one "
            f"FROM item, and the policy for database '{self.alias}' hides '{column}' on table '{qualified}' "
            f"(referenced as '{relation.refname}'). Qualify it with the table it comes from - write "
            f"'<table>.{column}' - so the policy can tell whether it is the hidden column. "
            f"{self._describe_readable_columns(qualified, rule)}"
        )

    def _wildcard_violation(self, relation: _Relation, rule: _ColumnRule, wildcard: str) -> PolicyViolation:
        qualified = self._qualified_name(relation)
        logger.debug("Policy rejected wildcard '%s' over '%s' for database '%s'", wildcard, qualified, self.alias)
        return PolicyViolation(
            f"'{wildcard}' is not allowed on table '{qualified}' by the policy for database '{self.alias}': the "
            f"table restricts which columns are readable (columns.mode='{rule.mode}'), and '{wildcard}' would "
            f"return every column, including ones the policy hides. Name the columns you need explicitly, for "
            f"example 'SELECT {relation.refname}.<column>'. {self._describe_readable_columns(qualified, rule)}"
        )

    def _masked_predicate_violation(self, relation: _Relation, reference: str, ambiguous: bool = False) -> PolicyViolation:
        qualified = self._qualified_name(relation)
        masked = _truncate_names(tuple(sorted(self._masked_column_names(relation))))
        logger.debug("Policy rejected masked column '%s' of '%s' in a predicate for database '%s'", reference, qualified, self.alias)
        message = (
            f"Column '{reference}' of table '{qualified}' is masked by the policy for database '{self.alias}', "
            "so it may not be filtered on, joined on, grouped by, partitioned by or ordered by. Masking replaces "
            "the value in the result set, but a predicate over it still reveals the real value: "
            f"'{reference} = <guess>' answers the guess through which rows come back, and ordering by it exposes "
            "the true order. Select the column - it is returned masked - and do the comparison on an unmasked "
            f"column instead. Masked columns of '{qualified}': {masked}."
        )
        if ambiguous:
            message += (
                f" (This query level has more than one FROM item, so the unqualified '{reference}' cannot be "
                f"attributed to a single table; the policy cannot rule out '{qualified}'.)"
            )
        return PolicyViolation(message)

    def _laundered_mask_violation(self, reference: str, column: str) -> PolicyViolation:
        logger.debug("Policy rejected laundered masked column '%s' in a predicate for database '%s'", reference, self.alias)
        return PolicyViolation(
            f"Column '{reference}' cannot be used as a filter, join key, grouping or ordering key: this statement "
            f"reads a table whose column '{column}' is masked by the policy for database '{self.alias}', and the "
            "reference comes out of a CTE or a subquery, so the policy cannot prove it is not that column. "
            "Selecting a masked column - including through a CTE - is fine; comparing or ordering by it is what "
            "recovers the value the mask hides. Filter on an unmasked column instead, or rename the derived "
            f"column so it does not shadow '{column}'."
        )

    def _masked_output_key_violation(self, reference: str, clause: str) -> PolicyViolation:
        logger.debug("Policy rejected %s over masked output '%s' for database '%s'", clause, reference, self.alias)
        return PolicyViolation(
            f"'{clause} {reference}' names an output column that the policy for database '{self.alias}' masks. "
            f"{clause} is evaluated on the real value, before the mask is applied to the returned rows, so it "
            f"would order or group by data the mask is meant to hide. Drop the clause, or point '{clause}' at an "
            "unmasked column instead."
        )

    def _unresolved_output_key_violation(self, position: int, clause: str) -> PolicyViolation:
        """Refuse a positional key this level's ``*`` makes unresolvable.

        ``SELECT * FROM users ORDER BY 2`` sorts on whatever the second column
        of ``users`` turns out to be. The policy layer has no catalog, so it
        cannot say which column that is - only that the wildcard covers a masked
        one. Guessing that the position is safe fails open, and the sort order
        of a masked column is a binary search for its value, so the position is
        refused while the wildcard is in the way.
        """
        logger.debug("Policy rejected %s over an unresolvable wildcard position for database '%s'", clause, self.alias)
        return PolicyViolation(
            f"'{clause} {position}' points at a column of a '*' that expands over a table the policy for database "
            f"'{self.alias}' masks. {clause} is evaluated on the real value, before the mask is applied to the "
            "returned rows, and the policy layer has no catalog, so it cannot tell whether position "
            f"{position} is the masked column or a harmless one. It is refused rather than guessed. Name the "
            f"output columns explicitly instead of using '*', then '{clause}' an unmasked one of them."
        )

    @staticmethod
    def _describe_readable_columns(qualified: str, rule: _ColumnRule) -> str:
        names = _truncate_names(rule.listed)
        if rule.mode == "include":
            return f"Readable columns of '{qualified}': {names}."
        return f"Every column of '{qualified}' is readable except: {names}."

    def _qualified_name(self, relation: _Relation) -> str:
        schema_name, table_name = self._normalize(relation.schemaname, relation.relname)
        return f"{schema_name}.{table_name}"

    # ------------------------------------------------------------------
    # Planner statistics: pg_stats and friends
    # ------------------------------------------------------------------

    def check_statistics_columns(
        self,
        parsed_stmt: Any,
        nodes: Optional[list[Node]] = None,  # noqa: UP007
        cte_names: Optional[set[str]] = None,  # noqa: UP007
    ) -> None:
        """Reject reads of the value-bearing columns of ``pg_stats`` and friends.

        ``pg_stats`` is allowed by default because the index, vacuum and buffer
        health checks and the DTA index advisor all need planner statistics. But
        four of its columns - ``most_common_vals``, ``histogram_bounds``,
        ``most_common_elems`` and ``elem_count_histogram`` - are not summaries:
        they are arrays of *real values sampled out of the table*. Reading them
        walks straight around both column exclusion and masking, which is why
        ``pg_statistic`` itself is denied outright.

        Denying the whole view would break the health checks, so only the
        value-bearing columns are refused, and only when the policy actually
        hides something: if no table configures ``columns`` or ``mask``, there
        is nothing for the statistics to leak.

        The check fails closed on *which* table the statistics concern. The
        ``WHERE tablename = '...'`` predicate is agent-controlled and may be
        absent, non-literal, negated or OR-ed, so it can never prove that the
        returned rows describe an unrestricted table. Any selection of a
        value-bearing column is therefore refused whenever any table in the
        policy has column or mask rules - the predicate is not inspected at all.

        Args:
            parsed_stmt: A pglast ``RawStmt`` (or a bare statement node).
            nodes: Pre-computed flattened node list, to avoid walking twice.
            cte_names: Pre-computed CTE names, to avoid walking twice.

        Raises:
            PolicyViolation: If a value-bearing statistics column is selected,
                or if a wildcard would expand over one.
        """
        if not self._has_column_rules and not self._has_mask_rules:
            return

        if nodes is None:
            nodes = list(_walk(parsed_stmt))
        if cte_names is None:
            cte_names = _collect_cte_names(nodes)

        # Every name a statistics view can be addressed by in this statement:
        # its own relation name and, where one is given, its alias. Both are
        # kept - an alias hides the real name in Postgres, but matching the
        # extra name can only ever reject more.
        stats_refnames: set[str] = set()
        for node, schemaname, relname in _base_table_refs(nodes, cte_names):
            if not self._is_statistics_view(schemaname, relname):
                continue
            stats_refnames.add(relname.lower())
            if node.alias is not None and node.alias.aliasname:
                stats_refnames.add(str(node.alias.aliasname).lower())

        if not stats_refnames:
            return

        for node in nodes:
            if isinstance(node, SelectStmt):
                self._check_statistics_wildcard(node, cte_names)
            elif isinstance(node, ColumnRef):
                self._check_statistics_column_ref(node, stats_refnames)

    def _is_statistics_view(self, schema: Optional[str], table: str) -> bool:  # noqa: UP007
        """True for ``pg_stats`` / ``pg_stats_ext`` / ``pg_stats_ext_exprs``."""
        schema_name, table_name = self._normalize(schema, table)
        return schema_name == "pg_catalog" and table_name in STATS_VALUE_VIEWS

    def _check_statistics_wildcard(self, select: SelectStmt, cte_names: set[str]) -> None:
        """Refuse a bare ``*`` over a FROM clause that includes a statistics view."""
        scope = self._build_scope(select, cte_names)
        offending = next(
            (relation for relation in scope.relations if self._is_statistics_view(relation.schemaname, relation.relname)),
            None,
        )
        if offending is None:
            return

        for target in select.targetList or ():
            if not isinstance(target, ResTarget) or not isinstance(target.val, ColumnRef):
                continue
            fields = list(target.val.fields or ())
            # A bare `*`: a qualified `s.*` is handled by the ColumnRef pass,
            # which knows whether the qualifier names the statistics view.
            if len(fields) == 1 and isinstance(fields[0], A_Star):
                raise self._statistics_violation(self._qualified_name(offending), "*")

    def _check_statistics_column_ref(self, column_ref: ColumnRef, stats_refnames: set[str]) -> None:
        """Refuse one reference to a value-bearing statistics column."""
        fields = list(column_ref.fields or ())
        if not fields:
            return
        names = _field_names(column_ref)

        if isinstance(fields[-1], A_Star):
            if names and names[-1] in stats_refnames:
                raise self._statistics_violation(names[-1], f"{names[-1]}.*")
            return

        if not names:
            return

        column = names[-1]
        if column not in STATS_VALUE_COLUMNS:
            return

        # Unqualified: the statement reads a statistics view somewhere and the
        # name is one of its value columns, so it is refused without trying to
        # work out which relation owns it.
        qualifier = names[-2] if len(names) >= 2 else None
        if qualifier is None or qualifier in stats_refnames:
            raise self._statistics_violation(qualifier or "pg_stats", column)

    def _statistics_violation(self, relation: str, reference: str) -> PolicyViolation:
        restricted = self._describe_restricted_tables()
        summary = ", ".join(STATS_SUMMARY_COLUMNS)
        logger.debug("Policy rejected statistics reference '%s' on '%s' for database '%s'", reference, relation, self.alias)
        if reference == "*" or reference.endswith(".*"):
            detail = (
                f"'{reference}' expands over the planner statistics view '{relation}', which includes the "
                f"value-bearing columns ({', '.join(sorted(STATS_VALUE_COLUMNS))})"
            )
        else:
            detail = f"Column '{reference}' of the planner statistics view '{relation}' is not readable"
        return PolicyViolation(
            f"{detail}. Those columns hold sample values copied verbatim out of the tables they describe, so "
            f"reading them would return data the policy for database '{self.alias}' hides or masks "
            f"({restricted}). The 'tablename' predicate cannot be trusted to keep them out, so the columns are "
            f"refused outright. The summary columns stay readable - select them by name instead of using a "
            f"wildcard: {summary}."
        )

    def _describe_restricted_tables(self) -> str:
        """Name the tables whose column or mask rules the statistics would bypass."""
        names = sorted(name for name, table_policy in self.policy.tables.items() if table_policy.columns.mode != "all" or table_policy.mask)
        if not names:
            return "no tables"
        return "restricted tables: " + _truncate_names(tuple(names))

    # ------------------------------------------------------------------
    # PII masking
    # ------------------------------------------------------------------

    def build_mask_plan(self, parsed_stmt: Any) -> MaskPlan:
        """Map every output column of a statement to the masker it needs.

        The returned plan is keyed by the *output* column name, lower-cased -
        the alias if the query gave one, otherwise the source column name -
        because that is the key the driver will find in each returned row. Each
        masker is bound once here and called once per cell, never re-resolved.

        Provenance is resolved statically from the parse tree. Where it cannot
        be established the statement is rejected rather than executed, because
        the alternative - returning a column whose origin is unknown - fails
        open. See :meth:`_shape_of` for the exact rules.

        Args:
            parsed_stmt: A pglast ``RawStmt`` (or a bare statement node).

        Returns:
            The plan, empty when nothing in the statement needs masking.

        Raises:
            PolicyViolation: If a masked value would reach the result set in a
                form this layer cannot mask (inside an expression, inside a
                composite value, through a renamed wildcard, or through a
                cursor), or if a reference cannot be attributed to one table.
        """
        if not self._has_mask_rules:
            return {}

        body = _statement_body(parsed_stmt)

        if isinstance(body, DeclareCursorStmt):
            # A cursor's rows arrive through a later FETCH, whose output
            # columns this layer never sees. Masking cannot follow them, so a
            # cursor over masked data is refused instead of leaking it.
            if self._plan_for(body.query):
                raise PolicyViolation(
                    f"This query declares a cursor over a column that the policy for database '{self.alias}' masks. "
                    "Masking is applied to the rows a query returns, and the rows of a cursor are returned by a "
                    "later FETCH that the policy cannot attribute to a table. Run the SELECT directly instead of "
                    "declaring a cursor for it."
                )
            return {}

        # EXPLAIN / SHOW / VACUUM and friends return plans or settings, not
        # table data, so they have no output column to mask.
        if not isinstance(body, SelectStmt):
            return {}

        return self._plan_for(body)

    def _plan_for(self, select: Any) -> MaskPlan:
        """Flatten one query's shape into an output-column keyed plan.

        This is also where the module's central promise is actually asserted:
        *where provenance cannot be established the statement is rejected*. The
        shape walk has one shared failure mode - a query level it does not
        model returns an empty shape, which reads downstream as "nothing here
        is masked" and hands the caller the real values. Rather than trust
        every branch of :meth:`_shape_of` to have covered every node type, the
        result is checked against what the statement demonstrably reads: if it
        reads a table with mask rules, it has to have produced *some* resolved
        output column, and every masked column it produced has to have a name
        the plan can be keyed by.
        """
        body = _statement_body(select)
        shape = self._shape_of(body, (), {})

        if not shape.columns and not shape.wildcard and self._reads_masked_table(body):
            raise self._unresolved_shape_violation()

        plan: MaskPlan = dict(shape.wildcard)
        for column in shape.columns:
            if column.masker is None:
                continue
            if not column.name:
                raise self._unresolved_shape_violation()
            plan[column.name] = column.masker
        return plan

    def _reads_masked_table(self, node: Any) -> bool:
        """True if the statement references a base table with mask rules."""
        nodes = list(_walk(node))
        cte_names = _collect_cte_names(nodes)
        return any(
            self._masked_column_names(_Relation(schemaname, relname, relname)) for _item, schemaname, relname in _base_table_refs(nodes, cte_names)
        )

    def _unresolved_shape_violation(self) -> PolicyViolation:
        logger.debug("Policy could not resolve the output columns of a masked-table query for database '%s'", self.alias)
        return PolicyViolation(
            f"The policy for database '{self.alias}' cannot work out what this query's output columns are, and "
            "the query reads a table whose columns it masks. Masking is applied by output column name, so an "
            "unresolvable output column would be returned with its real value in it. The query is refused "
            "instead. Rewrite it as a plain SELECT that names each output column - avoid '*', VALUES lists and "
            "column alias lists over a wildcard in any part of the statement that reads the masked table."
        )

    def _shape_of(
        self,
        node: Any,
        scopes: tuple[_MaskScope, ...],
        ctes: dict[str, _QueryShape],
    ) -> _QueryShape:
        """Work out what one query level returns and which parts are masked.

        Handles the five ways a query level is built:

        * a ``WITH`` clause, whose bodies are shaped first (against an empty
          scope stack, exactly as :meth:`check_columns` checks them) and then
          made visible to the level that declared them;
        * a set operation, whose arms are shaped independently and merged
          positionally - names come from the left arm, as Postgres does it, and
          a column is masked if *either* arm masks it;
        * a ``VALUES`` list, which is a query level with no target list at all;
        * the FROM clause, which contributes base tables (through the shared
          ``_collect_from_item``) and derived relations (subqueries and CTE
          references, which the base-table scope drops but a mask can flow
          through);
        * the target list, which is where output columns are actually named.

        Anything else returns an empty shape, which reads as "nothing masked".
        That is only safe because :meth:`_plan_for` refuses an empty shape over
        a statement that reads a masked table.
        """
        if not isinstance(node, SelectStmt):
            return _QueryShape((), {})

        ctes = self._declare_ctes(node, ctes)

        if node.op is not None and node.op != SetOperation.SETOP_NONE:
            return self._merge_set_operation(
                self._shape_of(node.larg, scopes, ctes),
                self._shape_of(node.rarg, scopes, ctes),
            )

        inner = (*scopes, self._build_mask_scope(node, scopes, ctes))

        if node.valuesLists:
            # A VALUES list *is* a SelectStmt, but with an empty targetList - so
            # the target-list walk below would call it "nothing masked" while
            # `VALUES ((SELECT email FROM users))` happily returns the address.
            return self._values_shape(node, inner, ctes)

        return self._target_list_shape(node, inner, ctes)

    def _merge_set_operation(self, left: _QueryShape, right: _QueryShape) -> _QueryShape:
        """Line up the arms of a UNION / INTERSECT / EXCEPT.

        Output names come from the left arm, as Postgres defines them. A column
        is masked if *either* arm masks it: the rows of both arms land in the
        same output column, so leaving it unmasked because one arm is clean
        would return the other arm's real values.

        Two combinations cannot be merged and are refused instead.

        A ``*`` arm beside an arm that names its columns is the same problem
        :meth:`_rename_columns` refuses. ``columns`` is positional, ``wildcard``
        is name-keyed with no position at all, so the two cannot be lined up:
        with ``SELECT 1 AS x, 'a' AS y UNION ALL SELECT * FROM users`` Postgres
        labels the output ``x``, ``y`` from the left arm while the plan would be
        keyed by ``email``, and the mask would never match a returned column.

        A masked column beside a *constant* in the same output position is a
        chosen-plaintext oracle. The merged column carries the mask, so
        ``SELECT email FROM users WHERE false UNION ALL SELECT 'ceo@acme.com'``
        returns the deployment's mask of a value the caller picked - for a
        hashing strategy that is an offline rainbow table against the salt, and
        for any strategy it reveals exactly what the mask does to a known input.
        """
        if (left.wildcard and right.columns) or (right.wildcard and left.columns):
            masked = ", ".join(sorted({*left.wildcard, *right.wildcard}))
            raise PolicyViolation(
                f"One arm of this UNION / INTERSECT / EXCEPT selects '*' over a table the policy for database "
                f"'{self.alias}' masks ({masked}), and another arm names its output columns. Postgres names the "
                "result after the leftmost arm, and the policy layer has no catalog, so it cannot tell which "
                "output column the masked value lands in. Name the columns explicitly in every arm instead of "
                "using '*'."
            )

        width = max(len(left.columns), len(right.columns))
        columns: list[_MaskedColumn] = []
        for index in range(width):
            left_column = left.columns[index] if index < len(left.columns) else _MaskedColumn(None, None)
            right_column = right.columns[index] if index < len(right.columns) else _MaskedColumn(None, None)

            masked_side = left_column if left_column.masker is not None else right_column
            other_side = right_column if left_column.masker is not None else left_column
            if masked_side.masker is not None and other_side.constant:
                raise self._chosen_plaintext_violation(index + 1, masked_side.name or other_side.name)

            columns.append(
                _MaskedColumn(
                    left_column.name or right_column.name,
                    left_column.masker or right_column.masker,
                    left_column.constant and right_column.constant,
                )
            )
        return _QueryShape(tuple(columns), {**left.wildcard, **right.wildcard})

    def _chosen_plaintext_violation(self, position: int, name: Optional[str]) -> PolicyViolation:  # noqa: UP007
        reference = f"'{name}'" if name else f"position {position}"
        logger.debug("Policy rejected a set operation masking a caller-supplied constant for database '%s'", self.alias)
        return PolicyViolation(
            f"Output column {reference} (position {position}) of this UNION / INTERSECT / EXCEPT combines a column "
            f"the policy for database '{self.alias}' masks with a constant written into the query. The merged "
            "column is masked, so the constant would come back with the deployment's own masking applied to it - "
            "which turns the query into a chosen-plaintext oracle: the caller learns exactly what the mask (and, "
            "for a hashing strategy, the salt) does to any value it picks, and can then invert the masked column "
            "it was shown. Do not union a masked column with literal or VALUES rows; select the masked column on "
            "its own."
        )

    def _declare_ctes(self, select: SelectStmt, ctes: dict[str, _QueryShape]) -> dict[str, _QueryShape]:
        """Shape one level's ``WITH`` bodies and add them to the visible CTE map.

        A CTE body cannot see the enclosing query's FROM list, so it starts from
        an empty scope stack. It *can* see CTEs declared before it in the same
        WITH, and (for ``WITH RECURSIVE``) itself - a self-reference resolves to
        an empty shape, which is safe because the recursive term's columns are
        unioned with the non-recursive term's, and those are shaped normally.
        """
        if select.withClause is None:
            return ctes

        ctes = dict(ctes)
        declared = [cte for cte in select.withClause.ctes or () if isinstance(cte, CommonTableExpr) and cte.ctename]
        # Seed every name first so a self- or forward-reference resolves to a
        # derived relation with no columns rather than to a base table that
        # happens to share the name.
        for cte in declared:
            ctes.setdefault(str(cte.ctename).lower(), _QueryShape((), {}))
        for cte in declared:
            name = str(cte.ctename).lower()
            body = self._shape_of(_statement_body(cte.ctequery), (), ctes)
            ctes[name] = self._rename_columns(body, cte.aliascolnames, f"CTE '{name}'")
        return ctes

    def _values_shape(
        self,
        select: SelectStmt,
        scopes: tuple[_MaskScope, ...],
        ctes: dict[str, _QueryShape],
    ) -> _QueryShape:
        """Shape a ``VALUES (...), (...)`` level, one output column per position.

        Each row expression is treated exactly as :meth:`_target_list_shape`
        treats a target entry: a bare column reference carries its source's
        masker, and anything else is refused if it can read a masked column.
        Postgres names the output columns ``column1``, ``column2``, ... which is
        what the plan has to be keyed by; a ``t(a, b)`` alias list renames them
        through :meth:`_rename_columns` as usual.
        """
        rows = [list(row or ()) for row in select.valuesLists or ()]
        width = max((len(row) for row in rows), default=0)

        columns: list[_MaskedColumn] = []
        for index in range(width):
            masker: Optional[Callable[[Any], Any]] = None  # noqa: UP007
            constant = True
            for row in rows:
                if index >= len(row):
                    continue
                value = row[index]
                if isinstance(value, ColumnRef):
                    sources, wide = self._mask_sources(value, scopes, ctes)
                    if wide:
                        raise self._composite_violation(sources, _column_ref_text(value))
                    if len(sources) > 1:
                        raise self._ambiguous_mask_violation(sources, _column_ref_text(value))
                    masker = masker or (sources[0].masker if sources else None)
                    constant = False
                    continue
                leaks: list[_MaskedSource] = []
                self._collect_leaks(value, scopes, ctes, leaks)
                if leaks:
                    raise self._masked_expression_violation(leaks, None)
                if _reads_a_relation(value):
                    constant = False
            columns.append(_MaskedColumn(f"column{index + 1}", masker, constant))

        return _QueryShape(tuple(columns), {})

    def _build_mask_scope(
        self,
        select: SelectStmt,
        scopes: tuple[_MaskScope, ...],
        ctes: dict[str, _QueryShape],
    ) -> _MaskScope:
        """Collect the base tables and derived relations one FROM clause exposes."""
        relations: list[_Relation] = []
        join_quals: list[Node] = []
        item_count = sum(_collect_from_item(item, relations, join_quals) for item in select.fromClause or ())

        # _collect_from_item reports CTE references as if they were tables.
        # Split them back out: a CTE reference returns the CTE's output columns,
        # not the base table its body happened to read.
        base: list[_Relation] = []
        derived: dict[str, _QueryShape] = {}
        for relation in relations:
            if relation.schemaname is None and relation.relname.lower() in ctes:
                derived[relation.refname.lower()] = ctes[relation.relname.lower()]
            else:
                base.append(relation)

        # Subqueries in FROM are shaped against the base tables of *this* level
        # as well as the enclosing ones, so that a LATERAL subquery selecting
        # `u.email` from a table joined beside it is still attributed to that
        # table rather than silently resolving to nothing.
        lateral = (*scopes, _MaskScope(_Scope(tuple(base), item_count), {}))
        subselects: list[tuple[str, RangeSubselect]] = []
        for item in select.fromClause or ():
            _collect_derived_items(item, subselects)
        for refname, item in subselects:
            shape = self._shape_of(_statement_body(item.subquery), lateral, ctes)
            colnames = item.alias.colnames if item.alias is not None else None
            derived[refname] = self._rename_columns(shape, colnames, f"subquery '{refname}'")

        return _MaskScope(_Scope(tuple(base), item_count), derived)

    def _rename_columns(self, shape: _QueryShape, colnames: Any, context: str) -> _QueryShape:
        """Apply a ``WITH c(a, b)`` / ``(SELECT ...) s(a, b)`` column alias list.

        A masked column that arrives through a ``*`` has no position this layer
        knows about, so it cannot be renamed - and silently keeping the old name
        would stop the mask from ever matching an output column. That case is
        refused instead.
        """
        names = [str(name.sval).lower() for name in colnames or () if isinstance(name, String) and name.sval]
        if not names:
            return shape

        if shape.wildcard:
            masked = ", ".join(sorted(shape.wildcard))
            raise PolicyViolation(
                f"{context} renames its output columns but selects '*' over a table the policy for database "
                f"'{self.alias}' masks ({masked}). The policy layer has no catalog, so it cannot tell which "
                "renamed column carries the masked value. Name the columns explicitly in the inner SELECT "
                "instead of using '*'."
            )

        columns = tuple(
            _MaskedColumn(names[index] if index < len(names) else column.name, column.masker, column.constant)
            for index, column in enumerate(shape.columns)
        )
        return _QueryShape(columns, {})

    def _target_list_shape(
        self,
        select: SelectStmt,
        scopes: tuple[_MaskScope, ...],
        ctes: dict[str, _QueryShape],
    ) -> _QueryShape:
        """Turn one target list into output columns, masking or refusing each.

        Three outcomes per target entry:

        * a wildcard contributes the masked columns of everything it expands
          over, keyed by their own names - which is what Postgres will label
          them, since a wildcard cannot rename anything;
        * a plain column reference is masked if it resolves to a masked source;
        * anything else - an expression, a function call, a cast, a scalar
          subquery, a whole-row reference - is *refused* if it can read a
          masked column, because the mask would then be applied to a derived
          value and no longer guarantees anything. ``upper(email)`` masked with
          ``partial`` still shows whatever the mask's own rule leaves visible of
          the uppercased address, and ``reverse(ssn)`` masked "last 4 hidden"
          reveals the first four digits. Functions in
          :data:`NON_LEAKING_FUNCTIONS` are exempt: they emit a count, not a
          value.
        """
        columns: list[_MaskedColumn] = []
        wildcard: dict[str, Callable[[Any], Any]] = {}

        for target in select.targetList or ():
            if not isinstance(target, ResTarget):
                continue
            value = target.val
            alias = str(target.name).lower() if target.name else None

            if isinstance(value, ColumnRef):
                sources, wide = self._mask_sources(value, scopes, ctes)
                if _is_star_ref(value):
                    for source in sources:
                        wildcard[source.column] = source.masker
                    continue
                if wide:
                    # A whole-row reference (`SELECT u FROM users u`) returns a
                    # composite; its masked fields are inside a single value
                    # that no per-column masker can reach.
                    raise self._composite_violation(sources, _column_ref_text(value))
                if len(sources) > 1:
                    raise self._ambiguous_mask_violation(sources, _column_ref_text(value))
                masker = sources[0].masker if sources else None
                constant = self._column_ref_is_constant(value, scopes)
                columns.append(_MaskedColumn(alias or _output_name_of(value), masker, constant))
                continue

            leaks: list[_MaskedSource] = []
            self._collect_leaks(value, scopes, ctes, leaks)
            if leaks:
                raise self._masked_expression_violation(leaks, alias)
            columns.append(_MaskedColumn(alias, None, not _reads_a_relation(value)))

        return _QueryShape(tuple(columns), wildcard)

    def _column_ref_is_constant(self, column_ref: ColumnRef, scopes: tuple[_MaskScope, ...]) -> bool:
        """True if a column reference reads a derived relation's constant column.

        ``SELECT g FROM (VALUES ('ceo@acme.com')) t(g)`` returns a value the
        caller wrote, not one the database holds, and the constant-ness has to
        survive the trip through ``t`` for
        :meth:`_merge_set_operation` to recognise it.
        """
        fields = list(column_ref.fields or ())
        if not fields or isinstance(fields[-1], A_Star):
            return False
        names = _field_names(column_ref)
        if not names:
            return False

        column = names[-1]
        qualifier = names[-2] if len(names) >= 2 else None
        for scope in reversed(scopes):
            if qualifier is not None and _resolve_refname(qualifier, (scope.scope,)) is not None:
                return False
            for refname, shape in scope.derived.items():
                if qualifier is not None and refname != qualifier:
                    continue
                for candidate in shape.columns:
                    if candidate.name == column:
                        return candidate.constant
        return False

    def _collect_leaks(
        self,
        node: Any,
        scopes: tuple[_MaskScope, ...],
        ctes: dict[str, _QueryShape],
        found: list[_MaskedSource],
    ) -> None:
        """Gather every masked source an expression can read into ``found``."""
        if isinstance(node, (list, tuple)):
            for item in node:
                self._collect_leaks(item, scopes, ctes, found)
            return

        if not isinstance(node, Node):
            return

        if isinstance(node, ColumnRef):
            sources, _wide = self._mask_sources(node, scopes, ctes)
            found.extend(sources)
            return

        if isinstance(node, FuncCall) and _func_name(node) in NON_LEAKING_FUNCTIONS:
            # count(email) - and count(upper(email)), and count(*) OVER (...) -
            # emit a row count. Nothing of the *value* survives, so the argument
            # is absorbed. What is not absorbed is any predicate over the masked
            # column that decides which rows the count includes: the count then
            # answers that predicate exactly, which is a far better oracle than
            # reading the column would be. `count(*) FILTER (WHERE email = 'x')`
            # is an equality test, `FILTER (WHERE email < 'm')` a binary search,
            # and `count(CASE WHEN email LIKE 'a%' THEN 1 END)` an enumeration -
            # all of them defeat every masking strategy, hashing included.
            self._collect_leaks(node.agg_filter, scopes, ctes, found)
            self._collect_conditions(node.args, scopes, ctes, found)
            return

        if isinstance(node, SubLink):
            # A scalar subquery in the target list puts the inner query's value
            # in this query's output. EXISTS / IN sublinks return a boolean and
            # leak nothing directly, but they are shaped the same way: the
            # conservative reading costs only a rejection.
            shape = self._shape_of(_statement_body(node.subselect), scopes, ctes)
            for name, masker in shape.wildcard.items():
                found.append(_MaskedSource(f"(subquery).{name}", name, masker))
            for column in shape.columns:
                if column.masker is not None:
                    found.append(_MaskedSource(f"(subquery).{column.name or '?column?'}", column.name or "", column.masker))
            return

        for _slot, attr in _node_children(node):
            self._collect_leaks(attr, scopes, ctes, found)

    def _collect_conditions(
        self,
        node: Any,
        scopes: tuple[_MaskScope, ...],
        ctes: dict[str, _QueryShape],
        found: list[_MaskedSource],
    ) -> None:
        """Leak-check only the *predicate* parts of an absorbed subtree.

        Called on the argument of a :data:`NON_LEAKING_FUNCTIONS` call, where
        the value itself is safely swallowed by the count but anything that
        decides whether a row is counted is not. Two shapes do that:

        * a ``CASE``, whose ``WHEN`` conditions (and whose ``CASE <expr> WHEN``
          operand) select the rows that produce a non-null result;
        * ``NULLIF(col, 'guess')``, which is an equality test written as a
          value - ``count(nullif(email, 'ceo@acme.com'))`` is one less than
          ``count(email)`` exactly when the guess is right.

        Everything else is walked through, so a condition nested inside a cast
        or another call is still found.
        """
        if isinstance(node, (list, tuple)):
            for item in node:
                self._collect_conditions(item, scopes, ctes, found)
            return

        if not isinstance(node, Node):
            return

        if isinstance(node, CaseExpr):
            self._collect_leaks(node.arg, scopes, ctes, found)
            for when in node.args or ():
                if isinstance(when, CaseWhen):
                    self._collect_leaks(when.expr, scopes, ctes, found)
                    self._collect_conditions(when.result, scopes, ctes, found)
                else:
                    self._collect_conditions(when, scopes, ctes, found)
            self._collect_conditions(node.defresult, scopes, ctes, found)
            return

        if isinstance(node, A_Expr) and node.kind == A_Expr_Kind.AEXPR_NULLIF:
            self._collect_leaks(node.lexpr, scopes, ctes, found)
            self._collect_leaks(node.rexpr, scopes, ctes, found)
            return

        for _slot, attr in _node_children(node):
            self._collect_conditions(attr, scopes, ctes, found)

    def _mask_sources(
        self,
        column_ref: ColumnRef,
        scopes: tuple[_MaskScope, ...],
        ctes: dict[str, _QueryShape],
    ) -> tuple[list[_MaskedSource], bool]:
        """Resolve a column reference to the masked sources it can read.

        Returns the sources plus a flag saying whether the reference is *wide* -
        a wildcard or a whole-row variable, which stands for every column of a
        relation rather than one of them.
        """
        fields = list(column_ref.fields or ())
        if not fields:
            return [], False
        names = _field_names(column_ref)

        if isinstance(fields[-1], A_Star):
            if names:
                # `u.*` / `public.users.*` - the last name is the relation.
                return self._relation_sources(names[-1], scopes), True
            # A bare `*` expands over this level's FROM list only.
            sources: list[_MaskedSource] = []
            if scopes:
                for relation in scopes[-1].scope.relations:
                    sources.extend(self._base_sources(relation))
                for refname, shape in scopes[-1].derived.items():
                    sources.extend(_derived_sources(refname, shape))
            return sources, True

        if not names:
            return [], False

        if len(names) == 1:
            # A bare name that matches a relation in scope is a whole-row
            # reference (`SELECT u`, `row_to_json(u)`, `(u).ssn`). Postgres
            # prefers a column of that name if one exists, but the policy layer
            # has no catalog to check with, so the wider reading wins.
            wide = self._relation_sources(names[0], scopes)
            if wide:
                return wide, True
            return self._unqualified_sources(names[0], scopes), False

        return self._qualified_sources(names[-2], names[-1], scopes), False

    def _relation_sources(self, refname: str, scopes: tuple[_MaskScope, ...]) -> list[_MaskedSource]:
        """Every masked column of the relation a qualifier names, if any."""
        relation = _resolve_refname(refname, _base_scopes(scopes))
        if relation is not None:
            return self._base_sources(relation)
        for scope in reversed(scopes):
            shape = scope.derived.get(refname)
            if shape is not None:
                return _derived_sources(refname, shape)
        return []

    def _qualified_sources(self, qualifier: str, column: str, scopes: tuple[_MaskScope, ...]) -> list[_MaskedSource]:
        """Resolve ``qualifier.column`` exactly - the relation is named."""
        relation = _resolve_refname(qualifier, _base_scopes(scopes))
        if relation is not None:
            masker = self._maskers_for(relation).get(column)
            if masker is None:
                return []
            return [_MaskedSource(f"{self._qualified_name(relation)}.{column}", column, masker)]

        for scope in reversed(scopes):
            shape = scope.derived.get(qualifier)
            if shape is None:
                continue
            masker = _shape_masker(shape, column)
            if masker is None:
                return []
            return [_MaskedSource(f"{qualifier}.{column}", column, masker)]

        # An unknown qualifier is a set-returning function, a record variable or
        # a relation the policy does not govern - none of which carry a mask.
        return []

    def _unqualified_sources(self, column: str, scopes: tuple[_MaskScope, ...]) -> list[_MaskedSource]:
        """Every masked source a bare column name could bind to.

        The visible stack is searched innermost first, because a correlated
        subquery resolves an *unmatched* bare name against the enclosing query -
        and it stops at the first level that matches, because a level that owns
        the name shadows every enclosing one, exactly as Postgres binds it. Not
        stopping would make a set operation nested in a FROM-subquery ambiguous
        against the very relation that subquery defines.

        Within one level, several *distinct* masked origins is a genuine
        ambiguity the caller refuses, since guessing between two different mask
        rules could apply the weaker one.
        """
        found: dict[str, _MaskedSource] = {}
        for scope in reversed(scopes):
            for relation in scope.scope.relations:
                masker = self._maskers_for(relation).get(column)
                if masker is not None:
                    origin = f"{self._qualified_name(relation)}.{column}"
                    found.setdefault(origin, _MaskedSource(origin, column, masker))
            for refname, shape in scope.derived.items():
                masker = _shape_masker(shape, column)
                if masker is not None:
                    origin = f"{refname}.{column}"
                    found.setdefault(origin, _MaskedSource(origin, column, masker))
            if found:
                break
        return list(found.values())

    def _base_sources(self, relation: _Relation) -> list[_MaskedSource]:
        """Every masked column of one base table, as sources."""
        qualified = self._qualified_name(relation)
        return [_MaskedSource(f"{qualified}.{column}", column, masker) for column, masker in self._maskers_for(relation).items()]

    def _maskers_for(self, relation: _Relation) -> dict[str, Callable[[Any], Any]]:
        """Bound maskers for a base table's ``mask`` config, built once.

        Raises:
            MaskConfigError: If a rule is unusable. The loader validates every
                rule at startup, so reaching this means the policy was built in
                code rather than loaded from a file - failing the query is still
                the safe outcome.
        """
        key = self._normalize(relation.schemaname, relation.relname)
        cached = self._table_maskers.get(key)
        if cached is not None:
            return cached

        table_policy = self.get_table_policy(relation.schemaname, relation.relname)
        rules = table_policy.mask if table_policy is not None else {}
        # mask_salt is a SecretStr; mask_salt_value() is the only supported
        # unwrap, and this is the one place that legitimately needs plaintext.
        maskers = build_column_maskers(rules, salt=self.policy.mask_salt_value()) if rules else {}
        self._table_maskers[key] = maskers
        return maskers

    # --- masking violation messages -----------------------------------

    def _masked_expression_violation(self, leaks: list[_MaskedSource], alias: Optional[str]) -> PolicyViolation:  # noqa: UP007
        origins = _truncate_names(tuple({leak.origin for leak in leaks}))
        target = f" (selected as '{alias}')" if alias else ""
        logger.debug("Policy rejected an expression over masked column(s) %s for database '%s'", origins, self.alias)
        return PolicyViolation(
            f"This query computes an expression{target} over column(s) the policy for database '{self.alias}' "
            f"masks: {origins}. Masking replaces the value of an output column, so it can only be applied to a "
            "column selected on its own - 'SELECT email' or 'SELECT u.email AS contact'. An expression such as "
            "'upper(email)', 'email || ...', 'substring(ssn, 1, 3)' or 'max(email)' would return part of the real "
            "value, which the mask can no longer hide. Select the column directly, or aggregate it with count(), "
            "which returns only a row count - but note that count() stays allowed only while nothing inside it "
            "filters on the masked value: 'count(*) FILTER (WHERE email = ...)' and "
            "'count(CASE WHEN email ... THEN 1 END)' answer the comparison through the count itself, so they are "
            "refused for the same reason a WHERE clause over the column is."
        )

    def _composite_violation(self, sources: list[_MaskedSource], reference: str) -> PolicyViolation:
        origins = _truncate_names(tuple({source.origin for source in sources}))
        logger.debug("Policy rejected whole-row reference '%s' over masked column(s) %s", reference, origins)
        return PolicyViolation(
            f"'{reference}' returns a whole row as a single composite value, and that row contains column(s) the "
            f"policy for database '{self.alias}' masks: {origins}. Masking works on individual output columns, so "
            "it cannot reach inside a composite. Select the columns you need by name instead."
        )

    def _ambiguous_mask_violation(self, sources: list[_MaskedSource], reference: str) -> PolicyViolation:
        origins = _truncate_names(tuple({source.origin for source in sources}))
        logger.debug("Policy rejected ambiguous masked column '%s' for database '%s'", reference, self.alias)
        return PolicyViolation(
            f"Unqualified column '{reference}' could come from more than one masked source ({origins}). The policy "
            f"for database '{self.alias}' configures a masking rule for each of them, and the policy layer has no "
            "catalog that would say which relation actually owns the name, so it cannot tell which rule applies. "
            f"Qualify it with the relation it comes from - write '<relation>.{reference}'."
        )

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _normalize(self, schema: Optional[str], table: str) -> tuple[str, str]:  # noqa: UP007
        """Lower-case and de-qualify a table reference."""
        table_name = table.lower()
        schema_name = schema.lower() if schema else ""

        # `pg_catalog.pg_authid` may arrive either as schemaname='pg_catalog' or
        # embedded in the relation name; handle both.
        match = PG_CATALOG_PATTERN.match(table_name)
        if match:
            schema_name = "pg_catalog"
            table_name = match.group(1)

        if not schema_name:
            # An unqualified `pg_*` name can only resolve to pg_catalog; anything
            # else is assumed to live in the default schema.
            schema_name = "pg_catalog" if table_name.startswith("pg_") else "public"

        return schema_name, table_name

    def _is_system_schema(self, schema_name: str) -> bool:
        """True for Postgres-managed schemas.

        Keyed on the schema only: a user table that happens to be named
        `pg_something` in an application schema is still a user table.
        """
        return schema_name in SYSTEM_SCHEMAS

    def _is_system_catalog_allowed(self, schema_name: str, table_name: str) -> bool:
        if self.policy.system_catalog_access == "allow":
            return True

        # An exact allowlist entry always wins, so an operator can deliberately
        # re-enable a catalog (for example pg_stat_activity, which the
        # connection health check needs).
        if f"{schema_name}.{table_name}" in self._allowed_system_catalogs:
            return True
        if schema_name == "pg_catalog" and table_name in self._allowed_system_catalogs:
            return True

        # A schema wildcard ("information_schema.*") grants the rest of the
        # schema but never the sensitive catalogs.
        if f"{schema_name}.*" in self._allowed_system_catalogs:
            return table_name not in DENIED_SYSTEM_CATALOGS

        return False

    def _lookup_table_policy(self, schema_name: str, table_name: str) -> Optional[TablePolicy]:  # noqa: UP007
        table_policy = self._tables.get(f"{schema_name}.{table_name}")
        if table_policy is not None:
            return table_policy
        return self._tables.get(table_name)

    def _describe_allowed_tables(self) -> str:
        if self._allow_all_tables:
            return "all tables"
        names = (name for name in self._tables if name != WILDCARD)
        return _join_capped(names, _MAX_SUGGESTED_TABLES, "(none configured)")


def _statement_body(node: Any) -> Any:
    """Unwrap a ``RawStmt`` to the statement it carries."""
    return node.stmt if isinstance(node, RawStmt) else node


def _integer_literal(node: Any) -> Optional[int]:  # noqa: UP007
    """Return the value of an integer constant node, or None if it is not one.

    ``LIMIT 10.0`` (a Float constant) deliberately returns None: it is legal
    SQL but rare, and treating anything other than a plain integer as
    unverifiable keeps the clamping logic honest.
    """
    if isinstance(node, A_Const) and isinstance(node.val, Integer):
        # pglast omits `ival` entirely for zero.
        ival = node.val.ival
        return ival if isinstance(ival, int) else 0
    return None


def _collect_from_item(item: Any, relations: list[_Relation], join_quals: list[Node]) -> int:
    """Collect the base tables of one FROM entry; return how many items it is.

    Nested SELECTs (``RangeSubselect``) are opaque here - they form their own
    query level and are checked separately - but they still count as a FROM
    item, because their presence makes an unqualified column reference
    ambiguous.
    """
    if isinstance(item, RangeVar):
        if not item.relname:
            return 1
        relname = str(item.relname)
        schemaname = str(item.schemaname) if item.schemaname else None
        refname = str(item.alias.aliasname) if item.alias and item.alias.aliasname else relname
        relations.append(_Relation(schemaname, relname, refname))
        return 1

    if isinstance(item, RangeTableSample):
        # `tbl TABLESAMPLE ...` - the alias lives on the wrapped RangeVar.
        return _collect_from_item(item.relation, relations, join_quals)

    if isinstance(item, JoinExpr):
        left_start = len(relations)
        left_count = _collect_from_item(item.larg, relations, join_quals)
        right_start = len(relations)
        right_count = _collect_from_item(item.rarg, relations, join_quals)
        # Only an INNER JOIN's ON clause filters every returned row. LEFT/RIGHT/
        # FULL joins null-extend non-matching rows instead of dropping them, so
        # their quals cannot stand in for a required predicate.
        if item.jointype == JoinType.JOIN_INNER:
            if item.quals is not None:
                join_quals.append(item.quals)
            # `a JOIN b USING (tenant_id)` is exactly `ON a.tenant_id =
            # b.tenant_id`, so it propagates a constraint the same way - but
            # only when each side is a single relation the column can be
            # attributed to.
            if item.usingClause and right_start - left_start == 1 and len(relations) - right_start == 1:
                left_ref = relations[left_start].refname
                right_ref = relations[right_start].refname
                for name in item.usingClause:
                    if isinstance(name, String) and name.sval:
                        join_quals.append(_synthetic_equality(left_ref, right_ref, str(name.sval)))
        return left_count + right_count

    # RangeSubselect, RangeFunction, RangeTableFunc, ...
    return 1


def _collect_all_join_quals(item: Any, out: list[Node]) -> None:
    """Collect every predicate a FROM entry's joins impose.

    Unlike :func:`_collect_from_item`, which only keeps INNER join quals because
    only those constrain every returned row, this keeps outer joins too: a
    ``LEFT JOIN ... ON u.email = 'x'`` still answers the comparison through
    which rows get null-extended. Subqueries are not descended into - they form
    their own query level with their own FROM clause.

    ``USING (col)`` is a join predicate too, but its clause holds bare ``String``
    nodes rather than ``ColumnRef``s, so the column walk would never see a
    reference to check. One unqualified ``ColumnRef`` is synthesized per name
    instead: unqualified is the right reading, because ``USING`` names a column
    that must exist on *both* sides and the check then refuses it if either side
    hides or masks it.
    """
    if isinstance(item, RangeTableSample):
        _collect_all_join_quals(item.relation, out)
        return

    if isinstance(item, JoinExpr):
        _collect_all_join_quals(item.larg, out)
        _collect_all_join_quals(item.rarg, out)
        if item.quals is not None:
            out.append(item.quals)
        for name in item.usingClause or ():
            if isinstance(name, String) and name.sval:
                out.append(ColumnRef(fields=(String(sval=str(name.sval)),)))


def _synthetic_equality(left_ref: str, right_ref: str, column: str) -> A_Expr:
    """The ``ON`` clause a ``USING (column)`` join is shorthand for."""
    return A_Expr(
        kind=A_Expr_Kind.AEXPR_OP,
        name=(String(sval="="),),
        lexpr=ColumnRef(fields=(String(sval=left_ref), String(sval=column))),
        rexpr=ColumnRef(fields=(String(sval=right_ref), String(sval=column))),
    )


def _natural_join_sides(item: Any) -> Iterator[tuple[list[_Relation], list[_Relation]]]:
    """Yield the base relations either side of every ``NATURAL JOIN`` in a FROM entry."""
    if isinstance(item, RangeTableSample):
        yield from _natural_join_sides(item.relation)
        return

    if not isinstance(item, JoinExpr):
        return

    yield from _natural_join_sides(item.larg)
    yield from _natural_join_sides(item.rarg)

    if item.isNatural:
        left: list[_Relation] = []
        right: list[_Relation] = []
        _collect_from_item(item.larg, left, [])
        _collect_from_item(item.rarg, right, [])
        yield left, right


def _and_conjuncts(node: Any) -> Iterator[Node]:
    """Yield the predicates that must all hold, flattening nested ANDs.

    Deliberately does not descend into OR or NOT: `WHERE user_id = 5 OR true`
    constrains nothing, and a predicate under NOT means the opposite of what it
    says.
    """
    if node is None:
        return
    if isinstance(node, BoolExpr) and node.boolop == BoolExprType.AND_EXPR:
        for arg in node.args or ():
            yield from _and_conjuncts(arg)
        return
    if isinstance(node, Node):
        yield node


def _operator_name(name: Any) -> Optional[str]:  # noqa: UP007
    """Return the (unqualified) operator of an A_Expr / SubLink name list."""
    if not name:
        return None
    last = name[-1]
    return str(last.sval) if isinstance(last, String) and last.sval else None


def _field_names(column_ref: ColumnRef) -> list[str]:
    """The lower-cased name parts of a column reference, in written order.

    ``public.users.email`` yields ``["public", "users", "email"]``. An ``A_Star``
    field contributes nothing, so ``t.*`` yields just ``["t"]`` and a bare ``*``
    yields ``[]`` - callers test for the star separately, because the name list
    alone cannot tell ``t.*`` apart from a bare ``t``.
    """
    return [str(field.sval).lower() for field in column_ref.fields or () if isinstance(field, String) and field.sval]


def _column_ref_parts(column_ref: ColumnRef) -> Optional[tuple[Optional[str], str]]:  # noqa: UP007
    """Split a ColumnRef into (qualifier, column), both lower-cased."""
    names = _field_names(column_ref)
    if not names:
        # `SELECT *` style refs contain an A_Star and never name a column.
        return None
    return (names[-2] if len(names) >= 2 else None), names[-1]


def _resolve_column(column_ref: ColumnRef, sole_ref: Optional[str]) -> Optional[_ColumnKey]:  # noqa: UP007
    """Attribute a column reference to a relation, or None if it is ambiguous."""
    parts = _column_ref_parts(column_ref)
    if parts is None:
        return None
    qualifier, column = parts
    if qualifier is not None:
        return qualifier, column
    if sole_ref is not None:
        return sole_ref.lower(), column
    return None


def _is_star_ref(column_ref: ColumnRef) -> bool:
    """True for ``*``, ``t.*`` and ``schema.t.*``."""
    fields = list(column_ref.fields or ())
    return bool(fields) and isinstance(fields[-1], A_Star)


def _output_name_of(column_ref: ColumnRef) -> Optional[str]:  # noqa: UP007
    """The name Postgres labels an un-aliased column reference with."""
    parts = _column_ref_parts(column_ref)
    return None if parts is None else parts[1]


def _column_ref_text(column_ref: ColumnRef) -> str:
    """Render a column reference roughly as written, for violation messages."""
    parts: list[str] = []
    for field in column_ref.fields or ():
        if isinstance(field, A_Star):
            parts.append("*")
        elif isinstance(field, String) and field.sval:
            parts.append(str(field.sval))
    return ".".join(parts) or "?column?"


def _func_name(node: FuncCall) -> str:
    """The unqualified, lower-cased name of a function call."""
    name = ".".join(str(part.sval) for part in node.funcname or () if isinstance(part, String) and part.sval).lower()
    match = PG_CATALOG_PATTERN.match(name)
    return match.group(1) if match else name


def _collect_derived_items(item: Any, out: list[tuple[str, RangeSubselect]]) -> None:
    """Collect ``(refname, subselect)`` for every subquery in a FROM entry.

    Mirrors the join walking in :func:`_collect_from_item`, which deliberately
    treats a subquery as one opaque item. Masking cannot: a masked column can
    surface out of a subquery under any name it likes.
    """
    if isinstance(item, RangeSubselect):
        alias = item.alias
        if alias is not None and alias.aliasname:
            out.append((str(alias.aliasname).lower(), item))
        return

    if isinstance(item, RangeTableSample):
        _collect_derived_items(item.relation, out)
        return

    if isinstance(item, JoinExpr):
        _collect_derived_items(item.larg, out)
        _collect_derived_items(item.rarg, out)


def _shape_masker(shape: _QueryShape, column: str) -> Optional[Callable[[Any], Any]]:  # noqa: UP007
    """The masker a derived relation applies to one of its output columns."""
    for candidate in shape.columns:
        if candidate.name == column:
            return candidate.masker
    return shape.wildcard.get(column)


def _derived_sources(refname: str, shape: _QueryShape) -> list[_MaskedSource]:
    """Every masked output column of a derived relation, as sources."""
    sources = [_MaskedSource(f"{refname}.{name}", name, masker) for name, masker in shape.wildcard.items()]
    for column in shape.columns:
        if column.masker is not None and column.name:
            sources.append(_MaskedSource(f"{refname}.{column.name}", column.name, column.masker))
    return sources


def _reads_a_relation(node: Any) -> bool:
    """True if an expression reads anything other than the statement text.

    A literal, a cast of one, an arithmetic expression over literals and a
    ``now()`` call all return False - none of them can carry a row's value into
    the output. A column reference or a subquery returns True.
    """
    if isinstance(node, (list, tuple)):
        return any(_reads_a_relation(item) for item in node)

    if not isinstance(node, Node):
        return False

    if isinstance(node, (ColumnRef, SubLink)):
        return True

    return any(_reads_a_relation(attr) for _slot, attr in _node_children(node))


def _bare_column_name(column_ref: ColumnRef) -> Optional[str]:  # noqa: UP007
    """Return the name of an unqualified, non-star column reference."""
    fields = list(column_ref.fields or ())
    if len(fields) != 1 or not isinstance(fields[0], String) or not fields[0].sval:
        return None
    return str(fields[0].sval).lower()


def _base_scopes(scopes: tuple[_MaskScope, ...]) -> tuple[_Scope, ...]:
    """The base-table half of a mask scope stack, for :func:`_resolve_refname`."""
    return tuple(scope.scope for scope in scopes)


def _resolve_refname(refname: str, scopes: tuple[_Scope, ...]) -> Optional[_Relation]:  # noqa: UP007
    """Find the relation a qualifier names, searching innermost scope outwards.

    Returns None when nothing matches: the qualifier is then a CTE, a subquery
    alias, a set-returning function or a record variable, none of which carry a
    table policy.
    """
    for scope in reversed(scopes):
        for relation in scope.relations:
            if relation.refname.lower() == refname:
                return relation
    return None


def _column_is_readable(rule: _ColumnRule, column: str) -> bool:
    """True if ``column`` survives a table's include/exclude list."""
    listed = column in rule.names
    return listed if rule.mode == "include" else not listed


def _join_capped(names: Iterable[str], cap: int, empty: str) -> str:
    """Render a sorted name list for a violation message, capped in length.

    An uncapped list is a problem in both directions: a wide table's exclude
    list would bury the sentence that explains the rejection, and the message
    goes back to an agent whose context it has to fit in.
    """
    ordered = sorted(names)
    if not ordered:
        return empty
    if len(ordered) > cap:
        return ", ".join(ordered[:cap]) + f", ... ({len(ordered) - cap} more)"
    return ", ".join(ordered)


def _truncate_names(names: tuple[str, ...]) -> str:
    """Render a column list for a violation message, capped in length."""
    return _join_capped(names, _MAX_SUGGESTED_COLUMNS, "(none)")


def _constrained_column(predicate: Any) -> Optional[ColumnRef]:  # noqa: UP007
    """Return the column a predicate pins to caller-named values, if any.

    "Pins" is deliberately narrow. ``require_predicate_on`` exists to stop a query
    from sweeping a whole multi-tenant table, so only a predicate that names
    the values it wants counts: the other side of the comparison has to be a
    literal or a bound parameter.

    Two shapes that merely *mention* the column are therefore not accepted:

    * ``tenant_id IS NOT NULL`` restricts nothing - on a NOT NULL column it is
      every row of the table;
    * ``tenant_id = ANY (SELECT ...)`` / ``tenant_id IN (SELECT ...)`` is
      bounded by a subquery the agent also writes, so
      ``IN (SELECT tenant_id FROM tenants)`` is again the whole table.

    An equijoin (``o.tenant_id = t.id``) is not accepted here either, but it is
    not ignored: :func:`_equated_columns` records the pair, and the caller
    propagates a constraint across it, so ``o.tenant_id = t.id AND t.id = 5``
    still passes.
    """
    if not isinstance(predicate, A_Expr):
        return None
    if predicate.kind not in _CONSTRAINING_EXPR_KINDS or _operator_name(predicate.name) != "=":
        return None

    if predicate.kind == A_Expr_Kind.AEXPR_OP:
        if isinstance(predicate.lexpr, ColumnRef) and _is_literal_operand(predicate.rexpr):
            return predicate.lexpr
        if isinstance(predicate.rexpr, ColumnRef) and _is_literal_operand(predicate.lexpr):
            return predicate.rexpr
        return None

    # IN / = ANY / = ALL always test the left-hand expression; the right-hand
    # side is an expression list (IN) or an array (ANY / ALL).
    if isinstance(predicate.lexpr, ColumnRef) and _is_literal_operand(predicate.rexpr):
        return predicate.lexpr
    return None


def _is_literal_operand(node: Any) -> bool:
    """True if ``node`` is a caller-named value rather than a computed one.

    Accepts a constant, a bound parameter, either of those behind a cast, and a
    non-empty list or array literal of them. A function call, a column
    reference, an operator expression or a subquery is not a named value: it is
    resolved by the database, so it cannot bound the result set statically.
    """
    if isinstance(node, (list, tuple)):
        return bool(node) and all(_is_literal_operand(item) for item in node)
    while isinstance(node, TypeCast):
        node = node.arg
    if isinstance(node, A_ArrayExpr):
        return _is_literal_operand(list(node.elements or ()))
    return isinstance(node, (A_Const, ParamRef))


def _equated_columns(predicate: Any) -> Optional[tuple[ColumnRef, ColumnRef]]:  # noqa: UP007
    """Return the two columns an equijoin predicate ties together, if any."""
    if (
        isinstance(predicate, A_Expr)
        and predicate.kind == A_Expr_Kind.AEXPR_OP
        and _operator_name(predicate.name) == "="
        and isinstance(predicate.lexpr, ColumnRef)
        and isinstance(predicate.rexpr, ColumnRef)
    ):
        return predicate.lexpr, predicate.rexpr
    return None


def _reaches_constraint(key: _ColumnKey, constrained: set[_ColumnKey], equated: dict[_ColumnKey, set[_ColumnKey]]) -> bool:
    """True if ``key`` is constrained directly or through AND-ed equalities."""
    seen = {key}
    stack = [key]
    while stack:
        current = stack.pop()
        if current in constrained:
            return True
        for neighbor in equated.get(current, ()):
            if neighbor not in seen:
                seen.add(neighbor)
                stack.append(neighbor)
    return False


def _node_children(node: Node) -> Iterator[tuple[str, Any]]:
    """Yield ``(slot name, value)`` for every populated child slot of ``node``.

    The shared spine of every traversal in this module. Two pglast details have
    to be handled the same way each time or a walk quietly misses part of the
    tree: an unset slot raises ``AttributeError`` rather than returning None,
    and a populated slot may hold a plain scalar (an int, an enum, a bool)
    rather than a child node.
    """
    for attr_name in node.__slots__:
        if attr_name.startswith("_"):
            continue
        try:
            attr = getattr(node, attr_name)
        except AttributeError:
            # Normal in pglast: not every slot is populated.
            continue
        if isinstance(attr, (list, tuple, Node)):
            yield attr_name, attr


def _walk(node: Any) -> Iterator[Node]:
    """Yield ``node`` and every descendant AST node, depth first.

    Mirrors the traversal in ``SafeSqlDriver._validate_node`` so that tables in
    subqueries, CTEs, set operations and JOINs are all visited.
    """
    if isinstance(node, (list, tuple)):
        for item in node:
            yield from _walk(item)
        return

    if not isinstance(node, Node):
        return

    yield node

    for _slot, attr in _node_children(node):
        yield from _walk(attr)


def _collect_cte_names(nodes: list[Node]) -> set[str]:
    """The lower-cased name every ``WITH`` clause in a statement declares.

    A ``RangeVar`` naming one of these is a reference to the CTE rather than to
    a real relation, so every walk that resolves relations needs them first.
    """
    return {str(cte.ctename).lower() for cte in nodes if isinstance(cte, CommonTableExpr) and cte.ctename}


def _base_table_refs(nodes: list[Node], cte_names: set[str]) -> Iterator[tuple[RangeVar, Optional[str], str]]:  # noqa: UP007
    """Yield every ``RangeVar`` in ``nodes`` that names a real relation.

    Each item is ``(node, schemaname, relname)``, with ``schemaname`` None for
    an unqualified reference. References to the statement's own CTEs are
    skipped: they look like relations in the parse tree but resolve to the
    CTE's output columns, which its (separately checked) body produced.
    """
    for node in nodes:
        if not isinstance(node, RangeVar) or not node.relname:
            continue
        relname = str(node.relname)
        schemaname = str(node.schemaname) if node.schemaname else None
        if schemaname is None and relname.lower() in cte_names:
            continue
        yield node, schemaname, relname
