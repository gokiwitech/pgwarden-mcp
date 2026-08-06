from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from typing import Optional

import pglast
from pglast.ast import ColumnRef
from pglast.ast import IndexStmt
from pglast.ast import Node
from pglast.ast import String

from ..policy.exceptions import PolicyViolation

# An unquoted PostgreSQL identifier. Deliberately strict: `table`, `columns` and
# `using` all land verbatim inside the CREATE INDEX text that HypoPG is handed
# as a *string constant*, where the SQL parser that validates the outer query
# cannot see them (SafeSqlDriver only walks RangeVar nodes, and there is no
# RangeVar inside a string literal). Anything that is not a bare identifier is
# refused rather than quoted, because the callers only ever have identifiers -
# except index columns, which may also be a functional expression and are
# checked by parsing the finished definition instead.
IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*$")


def split_qualified_name(name: str) -> tuple[Optional[str], str]:  # noqa: UP007
    """Split ``schema.table`` into its parts, validating both as identifiers.

    Args:
        name: A bare or schema-qualified relation name.

    Returns:
        ``(schema, table)``, with ``schema`` None for a bare name.

    Raises:
        ValueError: If either part is not a plain unquoted identifier.
    """
    parts = name.split(".")
    if len(parts) > 2 or not all(IDENTIFIER_PATTERN.match(part) for part in parts):
        raise ValueError(
            f"'{name}' is not a valid table name. Write it as 'table' or 'schema.table', using unquoted "
            "identifiers (letters, digits and underscores, not starting with a digit)."
        )
    if len(parts) == 2:
        return parts[0], parts[1]
    return None, parts[0]


@dataclass(frozen=True)
class IndexDefinition:
    """Immutable index configuration for hashing."""

    table: str
    columns: tuple[str, ...]
    using: str = "btree"

    def to_dict(self) -> dict[str, Any]:
        return {
            "table": self.table,
            "columns": list(self.columns),
            "using": self.using,
            "definition": self.definition,
        }

    @property
    def definition(self) -> str:
        return f"CREATE INDEX {self.name} ON {self.table} USING {self.using} ({', '.join(self.columns)})"

    @property
    def name(self) -> str:
        # Clean column names for use in index naming
        # Replace special characters with underscores to avoid issues with
        # functional expressions
        cleaned_columns = []
        for col in self.columns:
            # Replace parentheses and other special characters with underscores
            # This ensures expressions like LOWER(column_name) work in
            # index names
            cleaned_col = col.replace("(", "_").replace(")", "_").replace(" ", "_").replace(",", "_")
            # Remove consecutive underscores
            while "__" in cleaned_col:
                cleaned_col = cleaned_col.replace("__", "_")
            # Remove trailing underscores
            cleaned_col = cleaned_col.rstrip("_")
            cleaned_columns.append(cleaned_col)

        column_part = "_".join(cleaned_columns)
        suffix = "" if self.using == "btree" else f"_{self.using}"
        # Deliberately still "crystaldba_idx_" after the rename to pgwarden-mcp.
        # Unlike the SafeSqlDriver query tag (see sql.safe_sql.QUERY_TAG), this
        # name escapes the process: it is the identifier in the CREATE INDEX
        # DDL the advisor recommends, so operators who acted on an earlier run
        # have real indexes named crystaldba_idx_* on live databases, and their
        # runbooks and cleanup scripts match on that prefix.
        #
        # Renaming it would not break the advisor's main duplicate detection -
        # DatabaseTuningAdvisor._index_exists() compares parsed structure
        # (table, columns, access method, uniqueness) and never looks at the
        # index name. It would break two narrower things: the string-comparison
        # fallback in that method (`index.definition in existing_defs`, taken
        # when pglast cannot parse a candidate), which compares whole DDL text
        # including the name; and any operator tooling keyed on the prefix.
        # It would also leave long-lived databases with a mix of
        # crystaldba_idx_* and the new prefix for the same recommendations.
        #
        # So this is a compatibility decision, not a technical impossibility.
        # Changing it wants a migration note telling operators to rename or
        # drop and recreate their existing crystaldba_idx_* indexes.
        base = f"crystaldba_idx_{self.table}_{column_part}_{len(self.columns)}"
        return f"{base}{suffix}"

    def parse(self) -> IndexStmt:
        """Parse :attr:`definition` and return the ``CREATE INDEX`` it must be.

        ``definition`` is built by interpolating ``table``, ``using`` and
        ``columns`` into a SQL string, and it is then passed to
        ``hypopg_create_index('...')`` as an opaque constant - so nothing on the
        normal validation path ever looks inside it. Parsing it here is what
        makes the interpolation safe: text that escapes the shape of a single
        CREATE INDEX cannot survive this check.

        Returns:
            The parsed :class:`~pglast.ast.IndexStmt`.

        Raises:
            ValueError: If the definition does not parse as exactly one
                CREATE INDEX statement.
        """
        try:
            parsed = pglast.parse_sql(self.definition)
        except pglast.parser.ParseError as e:
            raise ValueError(f"Invalid index definition {self.definition!r}: {e}") from e

        if len(parsed) != 1 or not isinstance(parsed[0].stmt, IndexStmt):
            raise ValueError(
                f"Invalid index definition {self.definition!r}: it must be exactly one CREATE INDEX statement. "
                "Check the 'table', 'columns' and 'using' values - one of them is not a plain identifier."
            )
        return parsed[0].stmt

    def referenced_columns(self) -> set[str]:
        """The lower-cased column names the index reads, expressions included.

        ``columns`` may hold a functional expression (``lower(email)``), so the
        names are taken from the parsed definition rather than from the strings.

        Raises:
            ValueError: If the definition does not parse - see :meth:`parse`.
        """
        stmt = self.parse()
        names: set[str] = set()
        for param in stmt.indexParams or ():
            if getattr(param, "name", None):
                names.add(str(param.name).lower())
            for node in _walk(getattr(param, "expr", None)):
                if isinstance(node, ColumnRef):
                    fields = [str(f.sval).lower() for f in node.fields or () if isinstance(f, String) and f.sval]
                    if fields:
                        names.add(fields[-1])
        return names

    def __str__(self) -> str:
        return self.definition

    def __repr__(self) -> str:
        return f"IndexConfig(table='{self.table}', columns={self.columns}, using='{self.using}')"


def validate_index_definition(index: IndexDefinition, policy_engine: Any = None) -> None:
    """Check a hypothetical index the way a real table reference is checked.

    ``hypopg_create_index('CREATE INDEX ... ON t (c)')`` hides the whole index
    definition inside a *string constant*. ``SafeSqlDriver`` and
    ``PolicyEngine.check_statement`` both find tables by walking ``RangeVar``
    nodes, and there is no ``RangeVar`` inside a string literal - so without this
    the policy never sees ``t`` or ``c`` at all. A non-allowlisted table is then
    accepted, and Postgres' reply distinguishes "relation does not exist" from
    "column does not exist", which turns the tool into a schema-enumeration
    oracle over exactly the tables the policy exists to hide.

    Structure is checked whether or not a policy is configured, because the
    definition is built by interpolating agent-supplied strings and must not be
    escapable; the allowlist and column rules are checked when there is an
    engine.

    Args:
        index: The index to simulate.
        policy_engine: The :class:`~pgwarden_mcp.policy.engine.PolicyEngine`
            guarding the database, or None when no policy is configured.

    Raises:
        ValueError: If the table, access method or columns are not a plain
            identifier / a parseable index element.
        PolicyViolation: If the policy does not allow the table, or hides one of
            the columns the index would read.
    """
    schema, table = split_qualified_name(index.table)
    if not IDENTIFIER_PATTERN.match(index.using):
        raise ValueError(
            f"'{index.using}' is not a valid index access method. Use a plain identifier such as 'btree', 'hash', 'gist', 'gin', 'spgist' or 'brin'."
        )

    # Parsing the finished definition is also what validates the column strings:
    # they may be functional expressions rather than bare identifiers.
    columns = index.referenced_columns()

    if policy_engine is None:
        return

    policy_engine.check_table(schema, table)

    table_policy = policy_engine.get_table_policy(schema, table)
    if table_policy is None:
        return

    hidden = sorted(column for column in columns if not table_policy.columns.allows_column(column))
    if hidden:
        names = ", ".join(f"'{column}'" for column in hidden)
        raise PolicyViolation(
            f"Cannot build a hypothetical index on {names} of table '{index.table}': the policy for this "
            f"database hides {'those columns' if len(hidden) > 1 else 'that column'}. A hypothetical index over "
            "a hidden column reports whether it exists and how selective it is. Index a readable column instead."
        )


def _walk(node: Any):
    """Yield ``node`` and every pglast node beneath it."""
    if isinstance(node, (list, tuple)):
        for item in node:
            yield from _walk(item)
        return
    if not isinstance(node, Node):
        return
    yield node
    for slot in node.__slots__:
        if slot.startswith("_"):
            continue
        try:
            attr = getattr(node, slot)
        except AttributeError:
            continue
        yield from _walk(attr)
