from __future__ import annotations

import logging
from enum import Enum
from typing import Awaitable
from typing import Callable
from typing import List
from typing import Tuple

import mcp.types as types

from .buffer_health_calc import BufferHealthCalc
from .connection_health_calc import ConnectionHealthCalc
from .constraint_health_calc import ConstraintHealthCalc
from .index_health_calc import IndexHealthCalc
from .replication_calc import ReplicationCalc
from .sequence_health_calc import SequenceHealthCalc
from .vacuum_health_calc import VacuumHealthCalc

ResponseType = List[types.TextContent | types.ImageContent | types.EmbeddedResource]

logger = logging.getLogger(__name__)

#: A single health check: its report label and the coroutine function producing its output.
HealthCheck = Tuple[str, Callable[[], Awaitable[str]]]

#: Marker prefixed to the output of a check that raised. Kept on the check's own
#: line so the report stays one-check-per-entry and remains easy to parse.
CHECK_ERROR_PREFIX = "Check failed -"


class HealthType(str, Enum):
    INDEX = "index"
    CONNECTION = "connection"
    VACUUM = "vacuum"
    SEQUENCE = "sequence"
    REPLICATION = "replication"
    BUFFER = "buffer"
    CONSTRAINT = "constraint"
    ALL = "all"


class DatabaseHealthTool:
    """Tool for analyzing database health metrics."""

    def __init__(self, sql_driver):
        self.sql_driver = sql_driver

    def _build_checks(self, health_types: set[HealthType]) -> List[HealthCheck]:
        """Assemble the ordered list of checks to run for the requested health types.

        One calculator instance is created per health type so that any caching it does
        (for example ``IndexHealthCalc``'s index list) is still shared across its checks.

        Args:
            health_types: The resolved set of health types to include.

        Returns:
            An ordered list of (label, check) pairs. Order matches the report order.
        """
        checks: List[HealthCheck] = []

        if HealthType.INDEX in health_types:
            index_health = IndexHealthCalc(self.sql_driver)
            checks.append(("Invalid index check", index_health.invalid_index_check))
            checks.append(("Duplicate index check", index_health.duplicate_index_check))
            checks.append(("Index bloat", index_health.index_bloat))
            checks.append(("Unused index check", index_health.unused_indexes))

        if HealthType.CONNECTION in health_types:
            connection_health = ConnectionHealthCalc(self.sql_driver)
            checks.append(("Connection health", connection_health.connection_health_check))

        if HealthType.VACUUM in health_types:
            vacuum_health = VacuumHealthCalc(self.sql_driver)
            checks.append(("Vacuum health", vacuum_health.transaction_id_danger_check))

        if HealthType.SEQUENCE in health_types:
            sequence_health = SequenceHealthCalc(self.sql_driver)
            checks.append(("Sequence health", sequence_health.sequence_danger_check))

        if HealthType.REPLICATION in health_types:
            replication_health = ReplicationCalc(self.sql_driver)
            checks.append(("Replication health", replication_health.replication_health_check))

        if HealthType.BUFFER in health_types:
            buffer_health = BufferHealthCalc(self.sql_driver)
            checks.append(("Buffer health for indexes", buffer_health.index_hit_rate))
            checks.append(("Buffer health for tables", buffer_health.table_hit_rate))

        if HealthType.CONSTRAINT in health_types:
            constraint_health = ConstraintHealthCalc(self.sql_driver)
            checks.append(("Constraint health", constraint_health.invalid_constraints_check))

        return checks

    async def health(self, health_type: str) -> str:
        """Run database health checks for the specified components.

        Each check runs independently: one that raises reports its own error on its own
        line while every other check still contributes its normal output. This matters
        because a single denied relation (for example a policy that blocks
        ``pg_stat_activity``) would otherwise discard an entire report.

        Args:
            health_type: Comma-separated list of health check types to perform
                         Valid values: index, connection, vacuum, sequence, replication, buffer, constraint, all

        Returns:
            A string with the health check results
        """
        # An unparseable health_type is a caller mistake, not a partial failure: nothing
        # was run, so there is no successful output to preserve. Fail loudly and early.
        try:
            health_types = {HealthType(x.strip()) for x in health_type.split(",")}
        except ValueError:
            return (
                f"Invalid health types provided: '{health_type}'. "
                + f"Valid values are: {', '.join(sorted([t.value for t in HealthType]))}. "
                + "Please try again with a comma-separated list of valid health types."
            )

        if HealthType.ALL in health_types:
            health_types = {t for t in HealthType if t != HealthType.ALL}

        try:
            checks = self._build_checks(health_types)
        except Exception as e:
            logger.error(f"Error preparing database health checks: {e}", exc_info=True)
            return f"Error calculating database health: {e}"

        if not checks:
            return "No health checks were performed."

        lines: List[str] = []
        failed: List[str] = []
        for label, check in checks:
            try:
                lines.append(f"{label}: {await check()}")
            except Exception as e:
                logger.error(f"Error running database health check '{label}': {e}", exc_info=True)
                failed.append(label)
                lines.append(f"{label}: {CHECK_ERROR_PREFIX} {type(e).__name__}: {e}")

        result = "\n".join(lines) + "\n"

        if failed:
            failed_labels = ", ".join(failed)
            if len(failed) == len(checks):
                result += f"Health check summary: all {len(checks)} checks failed ({failed_labels}). No health data could be collected.\n"
            else:
                result += (
                    f"Health check summary: {len(failed)} of {len(checks)} checks failed ({failed_labels}). All other results above are valid.\n"
                )

        return result
