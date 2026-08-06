# ruff: noqa: B008
import argparse
import asyncio
import logging
import signal
import sys
from typing import Any
from typing import List
from typing import Literal
from typing import Union

import mcp.types as types
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field
from pydantic import validate_call

from pgwarden_mcp.index.dta_calc import DatabaseTuningAdvisor

from .artifacts import ErrorResult
from .artifacts import ExplainPlanArtifact
from .database_health import DatabaseHealthTool
from .database_health import HealthType
from .env_compat import get_env_with_legacy_fallback
from .explain import ExplainPlanTool
from .index.index_opt_base import MAX_NUM_INDEX_TUNING_QUERIES
from .index.llm_opt import LLMOptimizerTool
from .index.presentation import TextPresentation
from .policy import WILDCARD
from .policy import PolicyConfig
from .policy import build_default_policy_config
from .policy import load_policy_config
from .policy.models import AccessMode
from .policy.registry import ConnectionRegistry
from .sql import SafeSqlDriver
from .sql import SqlDriver
from .sql import check_hypopg_installation_status
from .top_queries import TopQueriesCalc

# Initialize FastMCP with default settings
mcp = FastMCP("pgwarden-mcp")

# Constants
PG_STAT_STATEMENTS = "pg_stat_statements"
HYPOPG_EXTENSION = "hypopg"

ResponseType = List[types.TextContent | types.ImageContent | types.EmbeddedResource]

# Shown to the LLM on every tool that touches a database.
DATABASE_PARAM_DESCRIPTION = (
    "Optional. Alias of the configured database to query. Omit it when the server has only one database configured. "
    "When several are configured this parameter is required - call list_databases first to learn the valid aliases."
)

logger = logging.getLogger(__name__)


# Global variables
current_access_mode = AccessMode.UNRESTRICTED
shutdown_in_progress = False

# Every database this server can talk to, with its connection pool and policy.
# It starts out empty and is replaced in main() once the connection details are
# known; until then every tool reports that nothing is configured.
registry = ConnectionRegistry()

# Path to the policy config file, if one was supplied. None disables hot
# reload entirely - SIGHUP is not even registered in that case.
config_path: str | None = None

# Snapshot of the policy config the server started with. Deliberately never
# updated after startup - see reload_policy's stale-annotation warning, which
# compares every reload against what the server originally advertised, not
# against the most recent reload.
_startup_policy_config: PolicyConfig | None = None

_reload_lock = asyncio.Lock()


def effective_access_mode(per_database: AccessMode | None, server_default: AccessMode) -> AccessMode:
    """The CLI flag is a floor, never a ceiling."""
    if server_default == AccessMode.RESTRICTED:
        return AccessMode.RESTRICTED
    return per_database or server_default


def _effective_unrestricted_aliases(config: PolicyConfig | None) -> set[str]:
    """Aliases whose effective access mode is UNRESTRICTED under the current CLI flag."""
    if config is None:
        return set()
    return {
        alias
        for alias, policy in config.databases.items()
        if effective_access_mode(policy.access_mode, current_access_mode) == AccessMode.UNRESTRICTED
    }


async def reload_policy() -> None:
    """Reload the policy config file in place, in response to SIGHUP.

    Validation completes entirely before anything is swapped: load_policy_config
    already raises PolicyConfigError on a missing file, malformed YAML, an
    unset ${VAR}, or any model violation, so a broken edit leaves the running
    policy untouched - reload fails closed.
    """
    if config_path is None:
        return
    async with _reload_lock:
        try:
            new_config = await asyncio.to_thread(load_policy_config, config_path)
        except Exception as e:
            logger.error("Policy config reload FAILED, previous policy still in effect: %s", e)
            return

        newly_unrestricted = _effective_unrestricted_aliases(new_config) - _effective_unrestricted_aliases(_startup_policy_config)
        if newly_unrestricted:
            logger.warning(
                "Policy reload gave database(s) %s an effective access_mode of unrestricted. The execute_sql "
                "tool's readOnlyHint annotation was fixed when the server started and will not reflect this until "
                "the server is restarted - clients that gate on that annotation are misled in the meantime.",
                ", ".join(sorted(newly_unrestricted)),
            )

        result = await registry.reload(new_config)
        await registry.connect_all()
        logger.info(
            "Reloaded %s - added: %s, updated: %s, reconnected: %s, removed: %s",
            config_path,
            result.added or "-",
            result.updated or "-",
            result.reconnected or "-",
            result.removed or "-",
        )


async def get_sql_driver(database: str | None = None) -> Union[SqlDriver, SafeSqlDriver]:
    """Get the SQL driver for one database, honoring the access mode and its policy.

    The CLI ``--access-mode`` flag is a floor: a database's own ``access_mode``
    can only tighten it, never loosen it. An explicitly ``unrestricted``
    database is unpoliced by construction - the model validator on
    ``DatabasePolicy`` guarantees it carries no rules that a bypassed engine
    could silently fail to apply.

    Args:
        database: Alias of the configured database. May be omitted when the
            server has exactly one database configured.

    Raises:
        DatabaseSelectionError: If the alias is unknown or is required but
            missing.
        ValueError: If the database cannot be reached.
    """
    alias = registry.resolve_alias(database)
    pool, database_policy_engine = await registry.get(alias)
    database_policy = registry.policy(alias)
    base_driver = SqlDriver(conn=pool)

    # Without a policy file the configuration is the permissive fallback, and
    # the pre-policy behavior must be preserved byte-for-byte: no engine. An
    # explicitly unrestricted database opts out of its own policy the same way.
    policed = registry.enforce_policy and database_policy.access_mode != AccessMode.UNRESTRICTED
    policy_engine = database_policy_engine if policed else None

    effective = effective_access_mode(database_policy.access_mode, current_access_mode)

    if effective == AccessMode.RESTRICTED:
        return SafeSqlDriver(sql_driver=base_driver, timeout=30, policy_engine=policy_engine)  # 30 second timeout

    if policy_engine is not None:
        # A policy can only be enforced by parsing the SQL, which is what
        # SafeSqlDriver does. An operator who supplied a policy file opted into
        # that, so honor it even in UNRESTRICTED mode.
        return SafeSqlDriver(sql_driver=base_driver, timeout=30, policy_engine=policy_engine)

    return base_driver


def format_text_response(text: Any) -> ResponseType:
    """Format a text response."""
    return [types.TextContent(type="text", text=str(text))]


def format_error_response(error: str) -> ResponseType:
    """Format an error response."""
    return format_text_response(f"Error: {error}")


@mcp.tool(
    description="List the databases this server is configured to query, along with the tables each policy allows "
    "and the effective access mode and policy enforcement state for each. "
    "Every alias returned here can be passed as the 'database' parameter of the other tools. "
    "Reads the server's policy configuration only - it does not connect to any database and never returns credentials.",
    annotations=ToolAnnotations(
        title="List Databases",
        readOnlyHint=True,
    ),
)
async def list_databases() -> ResponseType:
    """List configured database aliases and their allowed tables."""
    try:
        aliases = registry.aliases()
        if not aliases:
            return format_text_response(
                "No database configuration has been loaded yet. Start the server with a PGWARDEN_DATABASE_URI or a --config policy file.",
            )

        databases = []
        for alias in aliases:
            database_policy = registry.policy(alias)
            table_names = sorted(database_policy.tables)
            allowed_tables: Union[str, list[str]]
            if WILDCARD in table_names:
                allowed_tables = "all tables (no table allowlist configured)"
            else:
                allowed_tables = table_names
            databases.append(
                {
                    "alias": alias,
                    "allowed_schemas": list(database_policy.allowed_schemas),
                    "allowed_tables": allowed_tables,
                    "system_catalog_access": database_policy.system_catalog_access,
                    "default_row_limit": database_policy.default_row_limit,
                    "max_row_limit": database_policy.max_row_limit,
                    "access_mode": effective_access_mode(database_policy.access_mode, current_access_mode).value,
                    "policy_enforced": registry.enforce_policy and database_policy.access_mode != AccessMode.UNRESTRICTED,
                }
            )

        # NOTE: connection URLs are deliberately omitted - they carry credentials.
        return format_text_response(databases)
    except Exception as e:
        logger.error(f"Error listing databases: {e}")
        return format_error_response(str(e))


@mcp.tool(
    description="List all schemas in the database",
    annotations=ToolAnnotations(
        title="List Schemas",
        readOnlyHint=True,
    ),
)
async def list_schemas(
    database: str | None = Field(description=DATABASE_PARAM_DESCRIPTION, default=None),
) -> ResponseType:
    """List all schemas in the database."""
    try:
        sql_driver = await get_sql_driver(database)
        rows = await sql_driver.execute_query(
            """
            SELECT
                schema_name,
                schema_owner,
                CASE
                    WHEN schema_name LIKE 'pg_%' THEN 'System Schema'
                    WHEN schema_name = 'information_schema' THEN 'System Information Schema'
                    ELSE 'User Schema'
                END as schema_type
            FROM information_schema.schemata
            ORDER BY schema_type, schema_name
            """
        )
        schemas = [row.cells for row in rows] if rows else []
        return format_text_response(schemas)
    except Exception as e:
        logger.error(f"Error listing schemas: {e}")
        return format_error_response(str(e))


@mcp.tool(
    description="List objects in a schema",
    annotations=ToolAnnotations(
        title="List Objects",
        readOnlyHint=True,
    ),
)
async def list_objects(
    schema_name: str = Field(description="Schema name"),
    object_type: str = Field(description="Object type: 'table', 'view', 'sequence', or 'extension'", default="table"),
    database: str | None = Field(description=DATABASE_PARAM_DESCRIPTION, default=None),
) -> ResponseType:
    """List objects of a given type in a schema."""
    try:
        sql_driver = await get_sql_driver(database)

        if object_type in ("table", "view"):
            table_type = "BASE TABLE" if object_type == "table" else "VIEW"
            rows = await SafeSqlDriver.execute_param_query(
                sql_driver,
                """
                SELECT table_schema, table_name, table_type
                FROM information_schema.tables
                WHERE table_schema = {} AND table_type = {}
                ORDER BY table_name
                """,
                [schema_name, table_type],
            )
            objects = (
                [{"schema": row.cells["table_schema"], "name": row.cells["table_name"], "type": row.cells["table_type"]} for row in rows]
                if rows
                else []
            )

        elif object_type == "sequence":
            rows = await SafeSqlDriver.execute_param_query(
                sql_driver,
                """
                SELECT sequence_schema, sequence_name, data_type
                FROM information_schema.sequences
                WHERE sequence_schema = {}
                ORDER BY sequence_name
                """,
                [schema_name],
            )
            objects = (
                [{"schema": row.cells["sequence_schema"], "name": row.cells["sequence_name"], "data_type": row.cells["data_type"]} for row in rows]
                if rows
                else []
            )

        elif object_type == "extension":
            # Extensions are not schema-specific
            rows = await sql_driver.execute_query(
                """
                SELECT extname, extversion, extrelocatable
                FROM pg_extension
                ORDER BY extname
                """
            )
            objects = (
                [{"name": row.cells["extname"], "version": row.cells["extversion"], "relocatable": row.cells["extrelocatable"]} for row in rows]
                if rows
                else []
            )

        else:
            return format_error_response(f"Unsupported object type: {object_type}")

        return format_text_response(objects)
    except Exception as e:
        logger.error(f"Error listing objects: {e}")
        return format_error_response(str(e))


@mcp.tool(
    description="Show detailed information about a database object",
    annotations=ToolAnnotations(
        title="Get Object Details",
        readOnlyHint=True,
    ),
)
async def get_object_details(
    schema_name: str = Field(description="Schema name"),
    object_name: str = Field(description="Object name"),
    object_type: str = Field(description="Object type: 'table', 'view', 'sequence', or 'extension'", default="table"),
    database: str | None = Field(description=DATABASE_PARAM_DESCRIPTION, default=None),
) -> ResponseType:
    """Get detailed information about a database object."""
    try:
        sql_driver = await get_sql_driver(database)

        if object_type in ("table", "view"):
            # Get columns
            col_rows = await SafeSqlDriver.execute_param_query(
                sql_driver,
                """
                SELECT column_name, data_type, is_nullable, column_default
                FROM information_schema.columns
                WHERE table_schema = {} AND table_name = {}
                ORDER BY ordinal_position
                """,
                [schema_name, object_name],
            )
            columns = (
                [
                    {
                        "column": r.cells["column_name"],
                        "data_type": r.cells["data_type"],
                        "is_nullable": r.cells["is_nullable"],
                        "default": r.cells["column_default"],
                    }
                    for r in col_rows
                ]
                if col_rows
                else []
            )

            # Get constraints
            con_rows = await SafeSqlDriver.execute_param_query(
                sql_driver,
                """
                SELECT tc.constraint_name, tc.constraint_type, kcu.column_name
                FROM information_schema.table_constraints AS tc
                LEFT JOIN information_schema.key_column_usage AS kcu
                  ON tc.constraint_name = kcu.constraint_name
                 AND tc.table_schema = kcu.table_schema
                WHERE tc.table_schema = {} AND tc.table_name = {}
                """,
                [schema_name, object_name],
            )

            constraints = {}
            if con_rows:
                for row in con_rows:
                    cname = row.cells["constraint_name"]
                    ctype = row.cells["constraint_type"]
                    col = row.cells["column_name"]

                    if cname not in constraints:
                        constraints[cname] = {"type": ctype, "columns": []}
                    if col:
                        constraints[cname]["columns"].append(col)

            constraints_list = [{"name": name, **data} for name, data in constraints.items()]

            # Get indexes
            idx_rows = await SafeSqlDriver.execute_param_query(
                sql_driver,
                """
                SELECT indexname, indexdef
                FROM pg_indexes
                WHERE schemaname = {} AND tablename = {}
                """,
                [schema_name, object_name],
            )

            indexes = [{"name": r.cells["indexname"], "definition": r.cells["indexdef"]} for r in idx_rows] if idx_rows else []

            result = {
                "basic": {"schema": schema_name, "name": object_name, "type": object_type},
                "columns": columns,
                "constraints": constraints_list,
                "indexes": indexes,
            }

        elif object_type == "sequence":
            rows = await SafeSqlDriver.execute_param_query(
                sql_driver,
                """
                SELECT sequence_schema, sequence_name, data_type, start_value, increment
                FROM information_schema.sequences
                WHERE sequence_schema = {} AND sequence_name = {}
                """,
                [schema_name, object_name],
            )

            if rows and rows[0]:
                row = rows[0]
                result = {
                    "schema": row.cells["sequence_schema"],
                    "name": row.cells["sequence_name"],
                    "data_type": row.cells["data_type"],
                    "start_value": row.cells["start_value"],
                    "increment": row.cells["increment"],
                }
            else:
                result = {}

        elif object_type == "extension":
            rows = await SafeSqlDriver.execute_param_query(
                sql_driver,
                """
                SELECT extname, extversion, extrelocatable
                FROM pg_extension
                WHERE extname = {}
                """,
                [object_name],
            )

            if rows and rows[0]:
                row = rows[0]
                result = {"name": row.cells["extname"], "version": row.cells["extversion"], "relocatable": row.cells["extrelocatable"]}
            else:
                result = {}

        else:
            return format_error_response(f"Unsupported object type: {object_type}")

        return format_text_response(result)
    except Exception as e:
        logger.error(f"Error getting object details: {e}")
        return format_error_response(str(e))


@mcp.tool(
    description="Explains the execution plan for a SQL query, showing how the database will execute it and provides detailed cost estimates.",
    annotations=ToolAnnotations(
        title="Explain Query",
        readOnlyHint=True,
    ),
)
async def explain_query(
    sql: str = Field(description="SQL query to explain"),
    analyze: bool = Field(
        description="When True, actually runs the query to show real execution statistics instead of estimates. "
        "Takes longer but provides more accurate information.",
        default=False,
    ),
    hypothetical_indexes: list[dict[str, Any]] = Field(
        description="""A list of hypothetical indexes to simulate. Each index must be a dictionary with these keys:
    - 'table': The table name to add the index to (e.g., 'users')
    - 'columns': List of column names to include in the index (e.g., ['email'] or ['last_name', 'first_name'])
    - 'using': Optional index method (default: 'btree', other options include 'hash', 'gist', etc.)

Examples: [
    {"table": "users", "columns": ["email"], "using": "btree"},
    {"table": "orders", "columns": ["user_id", "created_at"]}
]
If there is no hypothetical index, you can pass an empty list.""",
        default=[],
    ),
    database: str | None = Field(description=DATABASE_PARAM_DESCRIPTION, default=None),
) -> ResponseType:
    """
    Explains the execution plan for a SQL query.

    Args:
        sql: The SQL query to explain
        analyze: When True, actually runs the query for real statistics
        hypothetical_indexes: Optional list of indexes to simulate
        database: Alias of the database to explain the query against
    """
    try:
        sql_driver = await get_sql_driver(database)
        explain_tool = ExplainPlanTool(sql_driver=sql_driver)
        result: ExplainPlanArtifact | ErrorResult | None = None

        # If hypothetical indexes are specified, check for HypoPG extension
        if hypothetical_indexes and len(hypothetical_indexes) > 0:
            if analyze:
                return format_error_response("Cannot use analyze and hypothetical indexes together")
            try:
                # Use the common utility function to check if hypopg is installed
                (
                    is_hypopg_installed,
                    hypopg_message,
                ) = await check_hypopg_installation_status(sql_driver)

                # If hypopg is not installed, return the message
                if not is_hypopg_installed:
                    return format_text_response(hypopg_message)

                # HypoPG is installed, proceed with explaining with hypothetical indexes
                result = await explain_tool.explain_with_hypothetical_indexes(sql, hypothetical_indexes)
            except Exception:
                raise  # Re-raise the original exception
        elif analyze:
            try:
                # Use EXPLAIN ANALYZE
                result = await explain_tool.explain_analyze(sql)
            except Exception:
                raise  # Re-raise the original exception
        else:
            try:
                # Use basic EXPLAIN
                result = await explain_tool.explain(sql)
            except Exception:
                raise  # Re-raise the original exception

        if result and isinstance(result, ExplainPlanArtifact):
            return format_text_response(result.to_text())
        else:
            error_message = "Error processing explain plan"
            if isinstance(result, ErrorResult):
                error_message = result.to_text()
            return format_error_response(error_message)
    except Exception as e:
        logger.error(f"Error explaining query: {e}")
        return format_error_response(str(e))


# Query function declaration without the decorator - we'll add it dynamically based on access mode
async def execute_sql(
    sql: str = Field(description="SQL to run", default="all"),
    database: str | None = Field(description=DATABASE_PARAM_DESCRIPTION, default=None),
) -> ResponseType:
    """Executes a SQL query against the database."""
    try:
        sql_driver = await get_sql_driver(database)
        # The only place agent-authored SQL reaches a driver. agent_sql=True is
        # what turns on the policy's row limits and PII masking; every other
        # tool runs server-authored SQL and must keep its results untouched.
        rows = await sql_driver.execute_query(sql, agent_sql=True)  # type: ignore
        if rows is None:
            return format_text_response("No results")
        return format_text_response(list([r.cells for r in rows]))
    except Exception as e:
        logger.error(f"Error executing query: {e}")
        return format_error_response(str(e))


@mcp.tool(
    description="Analyze frequently executed queries in the database and recommend optimal indexes",
    annotations=ToolAnnotations(
        title="Analyze Workload Indexes",
        readOnlyHint=True,
    ),
)
@validate_call
async def analyze_workload_indexes(
    max_index_size_mb: int = Field(description="Max index size in MB", default=10000),
    method: Literal["dta", "llm"] = Field(description="Method to use for analysis", default="dta"),
    database: str | None = Field(description=DATABASE_PARAM_DESCRIPTION, default=None),
) -> ResponseType:
    """Analyze frequently executed queries in the database and recommend optimal indexes."""
    try:
        sql_driver = await get_sql_driver(database)
        if method == "dta":
            index_tuning = DatabaseTuningAdvisor(sql_driver)
        else:
            index_tuning = LLMOptimizerTool(sql_driver)
        dta_tool = TextPresentation(sql_driver, index_tuning)
        result = await dta_tool.analyze_workload(max_index_size_mb=max_index_size_mb)
        return format_text_response(result)
    except Exception as e:
        logger.error(f"Error analyzing workload: {e}")
        return format_error_response(str(e))


@mcp.tool(
    description="Analyze a list of (up to 10) SQL queries and recommend optimal indexes",
    annotations=ToolAnnotations(
        title="Analyze Query Indexes",
        readOnlyHint=True,
    ),
)
@validate_call
async def analyze_query_indexes(
    queries: list[str] = Field(description="List of Query strings to analyze"),
    max_index_size_mb: int = Field(description="Max index size in MB", default=10000),
    method: Literal["dta", "llm"] = Field(description="Method to use for analysis", default="dta"),
    database: str | None = Field(description=DATABASE_PARAM_DESCRIPTION, default=None),
) -> ResponseType:
    """Analyze a list of SQL queries and recommend optimal indexes."""
    if len(queries) == 0:
        return format_error_response("Please provide a non-empty list of queries to analyze.")
    if len(queries) > MAX_NUM_INDEX_TUNING_QUERIES:
        return format_error_response(f"Please provide a list of up to {MAX_NUM_INDEX_TUNING_QUERIES} queries to analyze.")

    try:
        sql_driver = await get_sql_driver(database)
        if method == "dta":
            index_tuning = DatabaseTuningAdvisor(sql_driver)
        else:
            index_tuning = LLMOptimizerTool(sql_driver)
        dta_tool = TextPresentation(sql_driver, index_tuning)
        result = await dta_tool.analyze_queries(queries=queries, max_index_size_mb=max_index_size_mb)
        return format_text_response(result)
    except Exception as e:
        logger.error(f"Error analyzing queries: {e}")
        return format_error_response(str(e))


@mcp.tool(
    description="Analyzes database health. Here are the available health checks:\n"
    "- index - checks for invalid, duplicate, and bloated indexes\n"
    "- connection - checks the number of connection and their utilization\n"
    "- vacuum - checks vacuum health for transaction id wraparound\n"
    "- sequence - checks sequences at risk of exceeding their maximum value\n"
    "- replication - checks replication health including lag and slots\n"
    "- buffer - checks for buffer cache hit rates for indexes and tables\n"
    "- constraint - checks for invalid constraints\n"
    "- all - runs all checks\n"
    "You can optionally specify a single health check or a comma-separated list of health checks. The default is 'all' checks.",
    annotations=ToolAnnotations(
        title="Analyze Database Health",
        readOnlyHint=True,
    ),
)
async def analyze_db_health(
    health_type: str = Field(
        description=f"Optional. Valid values are: {', '.join(sorted([t.value for t in HealthType]))}.",
        default="all",
    ),
    database: str | None = Field(description=DATABASE_PARAM_DESCRIPTION, default=None),
) -> ResponseType:
    """Analyze database health for specified components.

    Args:
        health_type: Comma-separated list of health check types to perform.
                    Valid values: index, connection, vacuum, sequence, replication, buffer, constraint, all
        database: Alias of the database to check
    """
    try:
        health_tool = DatabaseHealthTool(await get_sql_driver(database))
    except Exception as e:
        # Selecting a database can fail now (unknown alias, alias required),
        # and that has to come back as a message the agent can act on.
        logger.error(f"Error selecting database for health check: {e}")
        return format_error_response(str(e))
    result = await health_tool.health(health_type=health_type)
    return format_text_response(result)


@mcp.tool(
    name="get_top_queries",
    description=f"Reports the slowest or most resource-intensive queries using data from the '{PG_STAT_STATEMENTS}' extension.",
    annotations=ToolAnnotations(
        title="Get Top Queries",
        readOnlyHint=True,
    ),
)
async def get_top_queries(
    sort_by: str = Field(
        description="Ranking criteria: 'total_time' for total execution time or 'mean_time' for mean execution time per call, or 'resources' "
        "for resource-intensive queries",
        default="resources",
    ),
    limit: int = Field(description="Number of queries to return when ranking based on mean_time or total_time", default=10),
    database: str | None = Field(description=DATABASE_PARAM_DESCRIPTION, default=None),
) -> ResponseType:
    try:
        sql_driver = await get_sql_driver(database)
        top_queries_tool = TopQueriesCalc(sql_driver=sql_driver)

        if sort_by == "resources":
            result = await top_queries_tool.get_top_resource_queries()
            return format_text_response(result)
        elif sort_by == "mean_time" or sort_by == "total_time":
            # Map the sort_by values to what get_top_queries_by_time expects
            result = await top_queries_tool.get_top_queries_by_time(limit=limit, sort_by="mean" if sort_by == "mean_time" else "total")
        else:
            return format_error_response("Invalid sort criteria. Please use 'resources' or 'mean_time' or 'total_time'.")
        return format_text_response(result)
    except Exception as e:
        logger.error(f"Error getting slow queries: {e}")
        return format_error_response(str(e))


async def main():
    # Parse command line arguments
    parser = argparse.ArgumentParser(description="pgwarden-mcp: policy-guarded PostgreSQL MCP server")
    parser.add_argument("database_url", help="Database connection URL", nargs="?")
    parser.add_argument(
        "--access-mode",
        type=str,
        choices=[mode.value for mode in AccessMode],
        default=AccessMode.UNRESTRICTED.value,
        help="Set SQL access mode: unrestricted (unrestricted) or restricted (read-only with protections)",
    )
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="Path to a YAML policy config file restricting which schemas and tables may be queried "
        "(can also be set with the PGWARDEN_CONFIG environment variable)",
    )
    parser.add_argument(
        "--transport",
        type=str,
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help="Select MCP transport: stdio (default), sse, or streamable-http",
    )
    parser.add_argument(
        "--sse-host",
        type=str,
        default="localhost",
        help="Host to bind SSE server to (default: localhost)",
    )
    parser.add_argument(
        "--sse-port",
        type=int,
        default=8000,
        help="Port for SSE server (default: 8000)",
    )
    parser.add_argument(
        "--streamable-http-host",
        type=str,
        default="localhost",
        help="Host to bind streamable HTTP server to (default: localhost)",
    )
    parser.add_argument(
        "--streamable-http-port",
        type=int,
        default=8000,
        help="Port for streamable HTTP server (default: 8000)",
    )

    args = parser.parse_args()

    # Store the access mode in the global variable
    global current_access_mode
    current_access_mode = AccessMode(args.access_mode)

    # Add the query tool with a description and annotations appropriate to the access mode
    if current_access_mode == AccessMode.UNRESTRICTED:
        mcp.add_tool(
            execute_sql,
            description="Execute any SQL query",
            annotations=ToolAnnotations(
                title="Execute SQL",
                destructiveHint=True,
            ),
        )
    else:
        mcp.add_tool(
            execute_sql,
            description="Execute a read-only SQL query",
            annotations=ToolAnnotations(
                title="Execute SQL (Read-Only)",
                readOnlyHint=True,
            ),
        )

    logger.info(f"Starting pgwarden-mcp server in {current_access_mode.upper()} mode")

    # Load the policy configuration, if one was supplied.
    global registry
    global config_path
    global _startup_policy_config

    config_path = args.config or get_env_with_legacy_fallback("PGWARDEN_CONFIG")

    if config_path:
        # Any failure here is fatal on purpose: starting without the policy the
        # operator asked for would silently expose more than they intended.
        policy_config = load_policy_config(config_path)
        _startup_policy_config = policy_config
        registry = ConnectionRegistry(policy_config, enforce_policy=True)
        logger.info(
            "Policy enforcement enabled from %s for database(s): %s",
            config_path,
            ", ".join(registry.aliases()),
        )
    else:
        # Get database URL from environment variable or command line
        database_url = get_env_with_legacy_fallback("PGWARDEN_DATABASE_URI")
        if database_url is None:
            database_url = args.database_url

        if not database_url:
            raise ValueError(
                "Error: No database URL provided. Please specify via 'PGWARDEN_DATABASE_URI' environment variable or command-line argument.",
            )

        # No policy file: keep the historical permissive behavior, but still
        # describe the database so list_databases has something to report.
        registry = ConnectionRegistry(build_default_policy_config(database_url), enforce_policy=False)

    # Warm every connection pool. Failures are logged, not raised: a database
    # that is down must not stop the server (or its other databases) from
    # starting, and the pool is retried on first use.
    await registry.connect_all()

    # Set up proper shutdown handling
    try:
        loop = asyncio.get_running_loop()
        signals = (signal.SIGTERM, signal.SIGINT)
        for s in signals:
            loop.add_signal_handler(s, lambda s=s: asyncio.create_task(shutdown(s)))
        if config_path is not None:
            loop.add_signal_handler(signal.SIGHUP, lambda: asyncio.create_task(reload_policy()))
    except NotImplementedError:
        # Windows doesn't support signals properly
        logger.warning("Signal handling not supported on Windows")
        pass

    # Run the server with the selected transport (always async)
    if args.transport == "stdio":
        await mcp.run_stdio_async()
    elif args.transport == "sse":
        mcp.settings.host = args.sse_host
        mcp.settings.port = args.sse_port
        await mcp.run_sse_async()
    elif args.transport == "streamable-http":
        mcp.settings.host = args.streamable_http_host
        mcp.settings.port = args.streamable_http_port
        await mcp.run_streamable_http_async()


async def shutdown(sig=None):
    """Clean shutdown of the server."""
    global shutdown_in_progress

    if shutdown_in_progress:
        logger.warning("Forcing immediate exit")
        # Use sys.exit instead of os._exit to allow for proper cleanup
        sys.exit(1)

    shutdown_in_progress = True

    if sig:
        logger.info(f"Received exit signal {sig.name}")

    # Close database connections
    try:
        await registry.close()
        logger.info("Closed database connections")
    except Exception as e:
        logger.error(f"Error closing database connections: {e}")

    # Exit with appropriate status code
    sys.exit(128 + sig if sig is not None else 0)
