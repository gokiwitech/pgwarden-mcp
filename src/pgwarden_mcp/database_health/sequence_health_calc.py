import asyncio
import logging
import re
from dataclasses import dataclass
from typing import Any

import psycopg
from psycopg.sql import Identifier

from ..sql import SafeSqlDriver
from ..sql import SqlDriver

logger = logging.getLogger(__name__)

#: psycopg errors that mean "this one sequence cannot be read" rather than "the
#: database is unusable": a revoked SELECT grant, or a sequence dropped between
#: the catalog scan and the read of its value.
UNREADABLE_SEQUENCE_ERRORS: tuple[type[Exception], ...] = (
    psycopg.errors.InsufficientPrivilege,
    psycopg.errors.UndefinedTable,
    psycopg.errors.UndefinedObject,
)

#: Failures that must abort the whole check even when they reach this module
#: wrapped in a ``ValueError``: the drivers report a dead connection pool or an
#: expired statement timeout that way, and neither says anything about the
#: individual sequence that happened to be next in the loop.
INFRASTRUCTURE_ERRORS: tuple[type[BaseException], ...] = (
    psycopg.OperationalError,
    asyncio.TimeoutError,
)

#: How many skipped sequences the report names before summarising the rest.
MAX_SKIPPED_NAMES_REPORTED = 10


def _is_infrastructure_failure(error: BaseException) -> bool:
    """Report whether ``error`` was caused by the database being unreachable.

    The check walks the ``__cause__`` chain because the drivers re-raise a lost
    pool or a timeout as a ``ValueError`` with the original exception attached.

    Args:
        error: The exception raised while reading a single sequence.

    Returns:
        True when the failure is an infrastructure problem that must propagate.
    """
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        if isinstance(current, INFRASTRUCTURE_ERRORS):
            return True
        seen.add(id(current))
        current = current.__cause__
    return False


@dataclass
class SequenceMetrics:
    schema: str
    table: str
    column: str
    sequence: str
    column_type: str
    last_value: int
    max_value: int
    is_healthy: bool
    #: False when this sequence's current value could not be read - because a
    #: guardrail refused the read, or PostgreSQL did. ``last_value`` is then 0
    #: and carries no information, so such entries are reported separately
    #: instead of counting towards the healthy ones.
    readable: bool = True

    @property
    def percent_used(self) -> float:
        """Calculate what percentage of the sequence has been used."""
        return (self.last_value / self.max_value) * 100 if self.max_value else 0


class SequenceHealthCalc:
    def __init__(self, sql_driver: SqlDriver, threshold: float = 0.9):
        """Initialize sequence health calculator.

        Args:
            sql_driver: SQL driver for database access
            threshold: Percentage (as decimal) of sequence usage that triggers warning
        """
        self.sql_driver = sql_driver
        self.threshold = threshold

    async def sequence_danger_check(self) -> str:
        """Check if any sequences are approaching their maximum values.

        Sequences that could not be read are named rather than dropped, so the
        caller is never told that every sequence is healthy when some of them
        were never looked at.
        """
        metrics = await self._get_sequence_metrics()

        if not metrics:
            return "No sequences found in the database."

        readable = [m for m in metrics if m.readable]
        skipped_note = self._describe_skipped([m for m in metrics if not m.readable])

        if not readable:
            return f"No sequence could be read, so no usage level is known.{skipped_note}"

        # Sort by remaining values ascending to show most critical first
        readable.sort(key=lambda x: x.max_value - x.last_value)

        unhealthy = [m for m in readable if not m.is_healthy]
        if not unhealthy:
            return f"All {len(readable)} readable sequences have healthy usage levels.{skipped_note}"

        result = ["Sequences approaching maximum value:"]
        for metric in unhealthy:
            remaining = metric.max_value - metric.last_value
            result.append(
                f"Sequence '{metric.schema}.{metric.sequence}' used for {metric.table}.{metric.column} "
                f"has used {metric.percent_used:.1f}% of available values "
                f"({metric.last_value:,} of {metric.max_value:,}, {remaining:,} remaining)"
            )
        return "\n".join(result) + skipped_note

    @staticmethod
    def _describe_skipped(skipped: list[SequenceMetrics]) -> str:
        """Render the trailing sentence that accounts for unread sequences.

        Args:
            skipped: The metrics whose value could not be read.

        Returns:
            An empty string when nothing was skipped, otherwise a sentence on
            its own line naming the skipped sequences.
        """
        if not skipped:
            return ""

        names = sorted(f"{m.schema}.{m.sequence}" for m in skipped)
        listed = ", ".join(names[:MAX_SKIPPED_NAMES_REPORTED])
        if len(names) > MAX_SKIPPED_NAMES_REPORTED:
            listed += f", and {len(names) - MAX_SKIPPED_NAMES_REPORTED} more"

        noun = "sequence" if len(names) == 1 else "sequences"
        verb = "was" if len(names) == 1 else "were"
        return f"\n{len(names)} {noun} could not be read and {verb} skipped, so their usage is unknown: {listed}."

    async def _get_sequence_metrics(self) -> list[SequenceMetrics]:
        """Get metrics for sequences in the database.

        Every sequence backing a column default is returned, including the ones
        that could not be read: those carry ``readable=False`` and a
        ``last_value`` of 0, so the caller can account for them.
        """
        # First get all sequences used as default values
        sequences = await self.sql_driver.execute_query("""
            SELECT
                n.nspname AS table_schema,
                c.relname AS table,
                attname AS column,
                format_type(a.atttypid, a.atttypmod) AS column_type,
                pg_get_expr(d.adbin, d.adrelid) AS default_value
            FROM
                pg_catalog.pg_attribute a
            INNER JOIN
                pg_catalog.pg_class c ON c.oid = a.attrelid
            INNER JOIN
                pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            INNER JOIN
                pg_catalog.pg_attrdef d ON (a.attrelid, a.attnum) = (d.adrelid, d.adnum)
            WHERE
                NOT a.attisdropped
                AND a.attnum > 0
                AND pg_get_expr(d.adbin, d.adrelid) LIKE 'nextval%'
                AND n.nspname NOT LIKE 'pg\\_temp\\_%'
        """)

        if not sequences:
            return []

        # Process each sequence
        sequence_metrics: list[SequenceMetrics] = []
        for seq in [dict(x.cells) for x in sequences]:
            # Parse the sequence name from default value
            schema, sequence = self._parse_sequence_name(seq["default_value"])
            if not sequence:
                continue

            # Determine max value based on column type
            max_value = 2147483647 if seq["column_type"] == "integer" else 9223372036854775807

            # Get sequence attributes
            attr = await self._read_sequence_value(schema, sequence)
            readable = attr is not None and bool(attr.get("readable", True))
            # An unread sequence has no value to reason about; 0 keeps the
            # arithmetic below total, and `readable` is what the report splits on.
            last_value = int(attr["last_value"]) if attr is not None and attr.get("last_value") is not None else 0

            sequence_metrics.append(
                SequenceMetrics(
                    schema=schema,
                    table=seq["table"],
                    column=seq["column"],
                    sequence=sequence,
                    column_type=seq["column_type"],
                    last_value=last_value,
                    max_value=max_value,
                    readable=readable,
                    is_healthy=last_value / max_value <= self.threshold,
                )
            )

        return sequence_metrics

    async def _read_sequence_value(self, schema: str, sequence: str) -> dict[str, Any] | None:
        """Read one sequence's current value, or None when it cannot be read.

        This SQL is server-authored, but it still travels through whatever
        guardrails wrap the driver, and it names a relation that no operator
        lists by hand: a policy whose table allowlist does not cover this
        sequence refuses it with a ``ValueError``, and PostgreSQL itself refuses
        a sequence whose SELECT grant was revoked or that has just been dropped.
        Neither says anything about the remaining sequences, so both are turned
        into a skip. Infrastructure failures are re-raised: they mean the rest of
        the scan is worthless and the caller must be told.

        Args:
            schema: Schema holding the sequence.
            sequence: Name of the sequence.

        Returns:
            The row of sequence attributes, or None when the read was refused.
        """
        try:
            attrs = await SafeSqlDriver.execute_param_query(
                self.sql_driver,
                """
                SELECT
                    has_sequence_privilege('{}', 'SELECT') AS readable,
                    last_value
                FROM {}
                """,
                [Identifier(schema, sequence), Identifier(schema, sequence)],
            )
        except ValueError as e:
            if _is_infrastructure_failure(e):
                raise
            logger.info("Skipping sequence %s.%s: the read was refused (%s)", schema, sequence, e)
            return None
        except UNREADABLE_SEQUENCE_ERRORS as e:
            logger.info("Skipping sequence %s.%s: %s", schema, sequence, e)
            return None

        if not attrs:
            logger.info("Skipping sequence %s.%s: the read returned no row", schema, sequence)
            return None

        return dict(attrs[0].cells)

    def _parse_sequence_name(self, default_value: str) -> tuple[str, str]:
        """Parse schema and sequence name from default value expression.

        Handles formats like:
        - nextval('id_seq'::regclass)
        - nextval(('id_seq'::text)::regclass)
        - nextval('"UpperCaseSeq"'::regclass)
        - nextval('"Schema"."Seq"'::regclass)

        Note: Sequence names containing literal dots (e.g., "my.seq") are not
        supported and will be incorrectly parsed as schema.name.
        """
        # Extract the sequence reference from inside the single quotes
        # Handles both nextval('...') and nextval(('...'::text)::regclass)
        match = re.search(r"nextval\(\(?'([^']+)'", default_value)
        if not match:
            return "public", ""

        clean_value = match.group(1)
        # Remove quotes so sql.Identifier can add them correctly
        clean_value = clean_value.replace('"', "")

        # Split into schema and sequence
        parts = clean_value.split(".")
        if len(parts) == 1:
            return "public", parts[0]  # Default to public schema
        return parts[0], parts[1]
