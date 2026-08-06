from unittest.mock import AsyncMock
from unittest.mock import MagicMock
from unittest.mock import Mock
from unittest.mock import patch

import pglast
import pytest
from pydantic import SecretStr

from pgwarden_mcp.policy import DatabasePolicy
from pgwarden_mcp.policy import PolicyEngine
from pgwarden_mcp.policy import PolicyViolation
from pgwarden_mcp.policy import TablePolicy
from pgwarden_mcp.policy import build_default_policy_config
from pgwarden_mcp.policy.registry import ConnectionRegistry
from pgwarden_mcp.server import AccessMode
from pgwarden_mcp.server import get_sql_driver
from pgwarden_mcp.server import list_databases
from pgwarden_mcp.sql import DbConnPool
from pgwarden_mcp.sql import SafeSqlDriver
from pgwarden_mcp.sql import SqlDriver


def make_engine(**overrides) -> PolicyEngine:
    """Build an engine allowing public.users and public.orders by default."""
    kwargs = {
        "connection_url": "postgresql://user@localhost/db",
        "allowed_schemas": ["public"],
        "tables": {"users": TablePolicy(), "orders": TablePolicy()},
    }
    kwargs.update(overrides)
    return PolicyEngine(DatabasePolicy(**kwargs), alias="main")


def check(engine: PolicyEngine, sql: str) -> None:
    """Run every parsed statement of `sql` through the engine."""
    for stmt in pglast.parse_sql(sql):
        engine.check_statement(stmt)


@pytest.fixture
def mock_sql_driver():
    driver = Mock(spec=SqlDriver)
    driver.execute_query = AsyncMock(return_value=[])
    return driver


# --- is_table_allowed -----------------------------------------------------


@pytest.mark.parametrize(
    "schema,table,expected",
    [
        (None, "users", True),
        ("public", "users", True),
        ("PUBLIC", "USERS", True),  # identifiers are case-insensitive
        (None, "orders", True),
        (None, "secrets", False),
        ("private", "users", False),  # right table, wrong schema
    ],
)
def test_is_table_allowed(schema, table, expected):
    assert make_engine().is_table_allowed(schema, table) is expected


def test_schema_qualified_table_key():
    engine = make_engine(allowed_schemas=["public", "reporting"], tables={"reporting.revenue": TablePolicy()})
    assert engine.is_table_allowed("reporting", "revenue") is True
    assert engine.is_table_allowed("public", "revenue") is False


def test_wildcard_tables_allow_everything_in_allowed_schemas():
    engine = make_engine(tables={"*": TablePolicy()})
    assert engine.is_table_allowed(None, "anything") is True
    assert engine.is_table_allowed("private", "anything") is False


def test_get_table_policy_returns_configured_rules():
    policy = TablePolicy(require_predicate_on=["tenant_id"])
    engine = make_engine(tables={"users": policy})
    assert engine.get_table_policy(None, "users") is policy
    assert engine.get_table_policy(None, "secrets") is None


# --- check_statement: allowed shapes --------------------------------------


def test_allowed_table_passes():
    check(make_engine(), "SELECT id FROM users WHERE id = 1")


def test_denied_table_raises_with_actionable_message():
    with pytest.raises(PolicyViolation) as exc_info:
        check(make_engine(), "SELECT * FROM secrets")

    message = str(exc_info.value)
    assert "public.secrets" in message
    assert "main" in message
    assert "orders" in message and "users" in message  # names what IS allowed


def test_denied_schema_message_names_the_schema():
    with pytest.raises(PolicyViolation) as exc_info:
        check(make_engine(), "SELECT * FROM private.users")

    assert "private" in str(exc_info.value)


def test_policy_violation_is_a_value_error():
    """Existing call sites catch ValueError; PolicyViolation must not escape them."""
    with pytest.raises(ValueError):
        check(make_engine(), "SELECT * FROM secrets")


# --- check_statement: the tree must be walked fully -----------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM users JOIN secrets ON users.id = secrets.user_id",
        "SELECT * FROM secrets JOIN users ON users.id = secrets.user_id",
        "SELECT * FROM users LEFT JOIN (SELECT * FROM secrets) s ON s.id = users.id",
        "SELECT (SELECT count(*) FROM secrets) FROM users",
        "SELECT * FROM users WHERE id IN (SELECT user_id FROM secrets)",
        "WITH c AS (SELECT * FROM secrets) SELECT * FROM c",
        "SELECT * FROM users UNION ALL SELECT * FROM secrets",
        "EXPLAIN SELECT * FROM secrets",
    ],
)
def test_denied_table_found_anywhere_in_the_tree(sql):
    with pytest.raises(PolicyViolation, match="secrets"):
        check(make_engine(), sql)


def test_cte_names_are_not_treated_as_tables():
    check(make_engine(), "WITH foo AS (SELECT * FROM users) SELECT * FROM foo")


def test_nested_and_multiple_ctes_are_exempt():
    sql = """
        WITH foo AS (SELECT * FROM users),
             bar AS (SELECT * FROM foo JOIN orders ON true)
        SELECT * FROM bar JOIN foo ON true
    """
    check(make_engine(), sql)


def test_cte_exemption_does_not_cover_a_qualified_name():
    """`public.foo` is a real table reference even if a CTE is called `foo`."""
    with pytest.raises(PolicyViolation, match=r"public\.foo"):
        check(make_engine(), "WITH foo AS (SELECT 1) SELECT * FROM public.foo")


def test_table_alias_does_not_bypass_the_check():
    with pytest.raises(PolicyViolation, match="secrets"):
        check(make_engine(), "SELECT s.* FROM secrets AS s")


# --- system catalogs ------------------------------------------------------


@pytest.mark.parametrize(
    "catalog",
    [
        "pg_stat_activity",
        "pg_authid",
        "pg_shadow",
        "pg_user",
        "pg_roles",
        "pg_user_mapping",
        "pg_statistic",
    ],
)
def test_sensitive_catalogs_are_denied(catalog):
    engine = make_engine()
    for sql in (f"SELECT * FROM {catalog}", f"SELECT * FROM pg_catalog.{catalog}"):
        with pytest.raises(PolicyViolation, match=catalog):
            check(engine, sql)


@pytest.mark.parametrize(
    "catalog",
    [
        "pg_stat_statements",
        "pg_stat_user_tables",
        "pg_stat_user_indexes",
        "pg_statio_user_tables",
        "pg_statio_user_indexes",
        "pg_stats",
        "pg_indexes",
        "pg_extension",
        "pg_available_extensions",
        "pg_class",
        "pg_namespace",
        "pg_index",
        "pg_attribute",
        "pg_attrdef",
        "pg_constraint",
        "pg_am",
        "pg_stat_replication",
        "pg_replication_slots",
        "information_schema.tables",
        "information_schema.columns",
        "information_schema.table_constraints",
        "information_schema.key_column_usage",
        "information_schema.sequences",
        "information_schema.schemata",
    ],
)
def test_catalogs_used_by_the_servers_own_tools_are_allowed(catalog):
    check(make_engine(), f"SELECT * FROM {catalog}")


def test_pg_catalog_qualified_allowed_catalog_still_works():
    check(make_engine(), "SELECT * FROM pg_catalog.pg_class")


def test_system_catalog_access_allow_permits_everything():
    engine = make_engine(system_catalog_access="allow")
    check(engine, "SELECT * FROM pg_authid")
    check(engine, "SELECT * FROM pg_stat_activity")


def test_explicit_allowlist_entry_re_enables_a_denied_catalog():
    engine = make_engine(allowed_system_catalogs=["pg_stat_activity"])
    check(engine, "SELECT count(*) FROM pg_stat_activity")
    # ...and only that one.
    with pytest.raises(PolicyViolation, match="pg_authid"):
        check(engine, "SELECT * FROM pg_authid")


def test_schema_wildcard_does_not_expose_sensitive_catalogs():
    engine = make_engine(allowed_system_catalogs=["pg_catalog.*"])
    check(engine, "SELECT * FROM pg_class")
    with pytest.raises(PolicyViolation, match="pg_authid"):
        check(engine, "SELECT * FROM pg_authid")


def test_user_table_named_like_a_catalog_is_not_a_catalog():
    engine = make_engine(tables={"pg_like_table": TablePolicy()})
    check(engine, "SELECT * FROM public.pg_like_table")


# --- row limit helper (Phase 2 extension point) ---------------------------


@pytest.mark.parametrize(
    "requested,expected",
    [
        (None, 500),
        (0, 500),
        (-1, 500),
        (100, 100),
        (99999, 5000),
    ],
)
def test_effective_row_limit_clamps(requested, expected):
    assert make_engine().effective_row_limit(requested) == expected


# --- SafeSqlDriver integration --------------------------------------------


@pytest.mark.asyncio
async def test_safe_sql_driver_without_policy_is_unchanged(mock_sql_driver):
    driver = SafeSqlDriver(mock_sql_driver)
    assert driver.policy_engine is None

    query = "SELECT * FROM anything_at_all"
    await driver.execute_query(query)
    mock_sql_driver.execute_query.assert_awaited_once_with("/* pgwarden */ " + query, params=None, force_readonly=True)


@pytest.mark.asyncio
async def test_safe_sql_driver_allows_policy_approved_query(mock_sql_driver):
    """A server-authored query on an allowed table is passed through byte for byte.

    The default path is the internal one, so the policy's row limit - which is
    on by default - does not touch it: the server's own analysis tools share
    this driver and a silently injected LIMIT would truncate their scans. The
    agent-facing path is covered by the row guardrail and masking suites.
    """
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=make_engine())
    query = "SELECT * FROM users"
    await driver.execute_query(query)
    mock_sql_driver.execute_query.assert_awaited_once_with("/* pgwarden */ " + query, params=None, force_readonly=True)


@pytest.mark.asyncio
async def test_safe_sql_driver_limits_the_same_query_from_an_agent(mock_sql_driver):
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=make_engine())
    await driver.execute_query("SELECT * FROM users", agent_sql=True)
    mock_sql_driver.execute_query.assert_awaited_once_with("/* pgwarden */ SELECT * FROM users LIMIT 500", params=None, force_readonly=True)


@pytest.mark.asyncio
async def test_safe_sql_driver_blocks_policy_denied_query(mock_sql_driver):
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=make_engine())

    with pytest.raises(PolicyViolation, match="secrets"):
        await driver.execute_query("SELECT * FROM secrets")

    mock_sql_driver.execute_query.assert_not_awaited()


@pytest.mark.asyncio
async def test_policy_message_is_not_swallowed_by_the_generic_wrapper(mock_sql_driver):
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=make_engine())

    with pytest.raises(PolicyViolation) as exc_info:
        await driver.execute_query("SELECT * FROM secrets")

    assert "Error validating query" not in str(exc_info.value)


@pytest.mark.asyncio
async def test_structural_validation_still_runs_with_a_policy(mock_sql_driver):
    """Non-read-only statements are rejected before the policy is consulted."""
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=make_engine())

    with pytest.raises(ValueError, match="Error validating query"):
        await driver.execute_query("UPDATE users SET name = 'x'")

    mock_sql_driver.execute_query.assert_not_awaited()


@pytest.mark.asyncio
async def test_fallback_config_engine_allows_everything(mock_sql_driver):
    """The no-config fallback policy must not restrict anything."""
    config = build_default_policy_config("postgresql://user@localhost/db")
    engine = PolicyEngine(config.databases["default"], alias="default")
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=engine)

    await driver.execute_query("SELECT * FROM whatever.random_table JOIN pg_authid ON true")
    mock_sql_driver.execute_query.assert_awaited_once()


# --- server wiring --------------------------------------------------------


@pytest.fixture
def mock_db_connection():
    conn = MagicMock(spec=DbConnPool)
    conn.is_valid = True
    return conn


def registry_for(pool, engine=None):
    """A ConnectionRegistry stand-in that always hands out `pool` and `engine`.

    `enforce_policy` mirrors whether a real engine was supplied by the caller: the
    tests below use that to distinguish "policy file loaded" from "no policy file".
    If none was supplied, a real (unused) `PolicyEngine` stands in for it - the real
    `ConnectionRegistry` always builds one, and `get_sql_driver` reads the policy
    straight off it (`engine.policy`), so `None` here would not match what the real
    registry ever returns.
    """
    enforce_policy = engine is not None
    if engine is None:
        engine = PolicyEngine(DatabasePolicy(connection_url=SecretStr("postgresql://user@localhost/db")))
    registry = MagicMock(spec=ConnectionRegistry)
    registry.get = AsyncMock(return_value=(pool, engine))
    registry.enforce_policy = enforce_policy
    return registry


@pytest.mark.asyncio
async def test_get_sql_driver_passes_the_policy_engine_through(mock_db_connection):
    engine = make_engine()
    with (
        patch("pgwarden_mcp.server.current_access_mode", AccessMode.RESTRICTED),
        patch("pgwarden_mcp.server.registry", registry_for(mock_db_connection, engine)),
    ):
        driver = await get_sql_driver()

    assert isinstance(driver, SafeSqlDriver)
    assert driver.policy_engine is engine


@pytest.mark.asyncio
async def test_get_sql_driver_enforces_a_policy_even_in_unrestricted_mode(mock_db_connection):
    engine = make_engine()
    with (
        patch("pgwarden_mcp.server.current_access_mode", AccessMode.UNRESTRICTED),
        patch("pgwarden_mcp.server.registry", registry_for(mock_db_connection, engine)),
    ):
        driver = await get_sql_driver()

    assert isinstance(driver, SafeSqlDriver)
    assert driver.policy_engine is engine


@pytest.mark.asyncio
async def test_get_sql_driver_without_a_policy_is_unchanged(mock_db_connection):
    with (
        patch("pgwarden_mcp.server.current_access_mode", AccessMode.UNRESTRICTED),
        patch("pgwarden_mcp.server.registry", registry_for(mock_db_connection)),
    ):
        driver = await get_sql_driver()

    assert isinstance(driver, SqlDriver)
    assert not isinstance(driver, SafeSqlDriver)


@pytest.mark.asyncio
async def test_list_databases_reports_aliases_and_tables():
    from pgwarden_mcp.policy import parse_policy_config

    config = parse_policy_config(
        {
            "databases": {
                "main": {
                    "connection_url": "postgresql://alice:hunter2@db.internal/main",
                    "tables": {"users": {}, "orders": {}},
                }
            }
        }
    )

    with patch("pgwarden_mcp.server.registry", ConnectionRegistry(config, enforce_policy=True)):
        response = await list_databases()

    text = response[0].text
    assert "main" in text
    assert "users" in text and "orders" in text
    # Credentials must never be echoed back to the agent.
    assert "hunter2" not in text
    assert "db.internal" not in text
    assert "connection_url" not in text


@pytest.mark.asyncio
async def test_list_databases_without_a_config():
    with patch("pgwarden_mcp.server.registry", ConnectionRegistry()):
        response = await list_databases()

    assert "No database configuration" in response[0].text
