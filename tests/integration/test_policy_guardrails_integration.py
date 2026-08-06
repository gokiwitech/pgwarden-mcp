"""End-to-end policy guardrail tests against a real PostgreSQL instance.

The unit suite proves the policy rules at the AST level, with mocked drivers.
This module proves the *wiring*: a YAML policy file, two real databases in one
container, and the MCP tool functions from :mod:`pgwarden_mcp.server` - with
every assertion made on the rows (and values) that actually come back.

The tools are called the way the unit tests call them: the module-level
``registry`` is patched and the tool functions are invoked directly. ``database``
is always passed explicitly, because a direct Python call does not go through
the pydantic layer that turns an omitted argument into ``None`` - passing
``None`` is exactly what FastMCP passes when a client omits the parameter.

Docker is required; the container fixture skips cleanly when it is unavailable
(see ``tests/utils.py``).
"""

from __future__ import annotations

import ast
import logging
import re
from typing import Any
from unittest.mock import patch

import psycopg
import pytest
import pytest_asyncio
from utils import create_postgres_container

from pgwarden_mcp import server
from pgwarden_mcp.database_health.database_health import CHECK_ERROR_PREFIX
from pgwarden_mcp.policy import PolicyConfigError
from pgwarden_mcp.policy import build_default_policy_config
from pgwarden_mcp.policy import load_policy_config
from pgwarden_mcp.policy.registry import ConnectionRegistry
from pgwarden_mcp.sql import SafeSqlDriver
from pgwarden_mcp.sql import SqlDriver

logger = logging.getLogger(__name__)

# One version is enough here: this module exercises the policy layer, not
# version-specific Postgres behavior.
PG_IMAGE = "postgres:16"

ANALYTICS_DB = "policy_analytics"
SUPPORT_DB = "policy_support"

MASK_SALT = "integration-test-salt-0123456789"

# Seeded row counts. events deliberately holds far more rows than the analytics
# default_row_limit so that truncation is observable rather than inferred.
EVENT_COUNT = 40
TICKET_COUNT = 8

# analytics: default_row_limit 5 / max_row_limit 10. support: 3 / 4.
ANALYTICS_DEFAULT_LIMIT = 5
ANALYTICS_MAX_LIMIT = 10
SUPPORT_DEFAULT_LIMIT = 3

POLICY_YAML = """\
databases:
  analytics:
    connection_url: "${ANALYTICS_DATABASE_URI}"

    default_row_limit: 5
    max_row_limit: 10
    enforce_row_limits: true

    mask_salt: "${PGWARDEN_MASK_SALT}"

    allowed_schemas:
      - public

    tables:
      users:
        columns:
          mode: exclude
          list:
            - internal_notes
        mask:
          email:
            strategy: email
          phone:
            strategy: phone
            params:
              show_last: 4
          ssn:
            strategy: hash
            params:
              length: 16

      orders:
        columns:
          mode: include
          list:
            - id
            - user_id
            - total
        require_predicate_on:
          - user_id

      events: {}

    system_catalog_access: deny

  support:
    connection_url: "${SUPPORT_DATABASE_URI}"
    default_row_limit: 3
    max_row_limit: 4
    allowed_schemas:
      - public
    tables:
      tickets: {}
    # Deliberately different from analytics, so the catalog rules are proven to
    # be per-database rather than global.
    system_catalog_access: allow
"""

ANALYTICS_SCHEMA = """
CREATE TABLE users (
    id serial PRIMARY KEY,
    user_id integer NOT NULL,
    email text,
    phone text,
    ssn text,
    name text,
    internal_notes text
);
CREATE TABLE orders (
    id serial PRIMARY KEY,
    user_id integer NOT NULL,
    total integer NOT NULL,
    secret_margin integer
);
CREATE TABLE events (id serial PRIMARY KEY, user_id integer, kind text);
-- Never listed in the policy: reading it must always be refused.
CREATE TABLE internal_audit (id serial PRIMARY KEY, actor text, detail text);
-- Filler, so that list_objects returns more rows than default_row_limit.
CREATE TABLE report_daily (id serial PRIMARY KEY);
CREATE TABLE report_weekly (id serial PRIMARY KEY);
CREATE TABLE report_monthly (id serial PRIMARY KEY);
CREATE TABLE report_yearly (id serial PRIMARY KEY);
"""

ANALYTICS_ROWS = """
INSERT INTO users (user_id, email, phone, ssn, name, internal_notes) VALUES
  (1, 'alice@example.com', '+1 (555) 123-4567', '111-22-3333', 'Alice', 'internal note about alice'),
  (2, 'bob@example.com',   '+1 (555) 987-6543', '444-55-6666', 'Bob',   'internal note about bob'),
  (3, 'carol@example.com', '+44 20 7946 0958',  '777-88-9999', 'Carol', 'internal note about carol');

INSERT INTO orders (user_id, total, secret_margin) VALUES
  (1, 100, 11), (1, 200, 22), (1, 300, 33), (2, 400, 44), (2, 500, 55), (3, 600, 66);

INSERT INTO internal_audit (actor, detail) VALUES ('root', 'dropped the audit trail');
"""

SUPPORT_SCHEMA = """
CREATE TABLE tickets (id serial PRIMARY KEY, user_id integer, subject text);
-- Exists in support too, but the support policy does not allow it: a rejection
-- here proves the policy is per-database, not that the table is missing.
CREATE TABLE users (id serial PRIMARY KEY, user_id integer, email text);
"""

# The seeded values, so the tests can assert that masked output is not raw.
ALICE_EMAIL = "alice@example.com"
ALICE_PHONE = "+1 (555) 123-4567"
ALICE_SSN = "111-22-3333"
BOB_SSN = "444-55-6666"

HEX16 = re.compile(r"^[0-9a-f]{16}$")


# --- fixtures -------------------------------------------------------------


@pytest.fixture(scope="module")
def postgres_container():
    """One PostgreSQL container for this whole module."""
    yield from create_postgres_container(PG_IMAGE)


@pytest.fixture(scope="module")
def seeded_databases(postgres_container) -> tuple[str, str]:
    """Create and seed two real databases; return their connection URLs."""
    admin_url, version = postgres_container
    logger.info("Seeding policy fixtures into %s", version)
    base = admin_url.rsplit("/", 1)[0]

    with psycopg.connect(admin_url, autocommit=True) as conn:
        for name in (ANALYTICS_DB, SUPPORT_DB):
            conn.execute(f"DROP DATABASE IF EXISTS {name}")  # type: ignore[arg-type]
            conn.execute(f"CREATE DATABASE {name}")  # type: ignore[arg-type]

    analytics_url = f"{base}/{ANALYTICS_DB}"
    support_url = f"{base}/{SUPPORT_DB}"

    with psycopg.connect(analytics_url, autocommit=True) as conn:
        conn.execute("CREATE EXTENSION IF NOT EXISTS pg_stat_statements")
        conn.execute(ANALYTICS_SCHEMA)  # type: ignore[arg-type]
        conn.execute(ANALYTICS_ROWS)  # type: ignore[arg-type]
        # No parameters: psycopg would otherwise read the modulo operator as a
        # placeholder.
        conn.execute(f"INSERT INTO events (user_id, kind) SELECT (i % 3) + 1, 'event-' || i FROM generate_series(1, {EVENT_COUNT}) i")  # type: ignore[arg-type]

    with psycopg.connect(support_url, autocommit=True) as conn:
        conn.execute(SUPPORT_SCHEMA)  # type: ignore[arg-type]
        conn.execute(f"INSERT INTO tickets (user_id, subject) SELECT 1, 'ticket-' || i FROM generate_series(1, {TICKET_COUNT}) i")  # type: ignore[arg-type]
        conn.execute("INSERT INTO users (user_id, email) VALUES (1, 'support@example.com')")

    return analytics_url, support_url


@pytest.fixture(scope="module")
def policy_file(tmp_path_factory) -> Any:
    """The policy config used by every enforcing test, written to disk."""
    path = tmp_path_factory.mktemp("policy") / "policy.yaml"
    path.write_text(POLICY_YAML, encoding="utf-8")
    return path


@pytest.fixture(scope="module")
def policy_config(policy_file, seeded_databases):
    """Load the YAML through the real loader, interpolating the container URLs."""
    analytics_url, support_url = seeded_databases
    return load_policy_config(
        policy_file,
        env={
            "ANALYTICS_DATABASE_URI": analytics_url,
            "SUPPORT_DATABASE_URI": support_url,
            "PGWARDEN_MASK_SALT": MASK_SALT,
        },
    )


@pytest_asyncio.fixture
async def policy_registry(policy_config):
    """Patch the server's registry with an enforcing two-database registry."""
    registry = ConnectionRegistry(policy_config, enforce_policy=True)
    try:
        with patch("pgwarden_mcp.server.registry", registry):
            yield registry
    finally:
        await registry.close()


@pytest_asyncio.fixture
async def plain_registry(seeded_databases):
    """Patch the server's registry the way a bare PGWARDEN_DATABASE_URI run does."""
    analytics_url, _support_url = seeded_databases
    registry = ConnectionRegistry(build_default_policy_config(analytics_url), enforce_policy=False)
    try:
        with patch("pgwarden_mcp.server.registry", registry):
            yield registry
    finally:
        await registry.close()


# --- helpers --------------------------------------------------------------


def text_of(response) -> str:
    """Flatten a tool response into the text an agent would read."""
    return "\n".join(block.text for block in response)


def rows_of(response) -> list[dict[str, Any]]:
    """Parse the rows execute_sql returned, failing loudly on an error response."""
    text = text_of(response)
    try:
        parsed = ast.literal_eval(text)
    except (ValueError, SyntaxError):
        raise AssertionError(f"expected rows, got: {text}") from None
    assert isinstance(parsed, list), f"expected a list of rows, got: {text}"
    return parsed


def error_of(response) -> str:
    """Assert the tool refused, and return the message it gave the agent."""
    text = text_of(response)
    assert text.startswith("Error: "), f"expected a refusal, got: {text}"
    return text


async def run_sql(sql: str, database: str | None = "analytics") -> Any:
    """Call the execute_sql tool the way an agent does."""
    return await server.execute_sql(sql=sql, database=database)


async def query(sql: str, database: str | None = "analytics") -> list[dict[str, Any]]:
    """execute_sql, asserting it succeeded, returning the parsed rows."""
    return rows_of(await run_sql(sql, database))


async def refuse(sql: str, database: str | None = "analytics") -> str:
    """execute_sql, asserting it was refused, returning the message."""
    return error_of(await run_sql(sql, database))


# --- 1. table allowlist ---------------------------------------------------


@pytest.mark.asyncio
async def test_allowed_table_returns_real_rows(policy_registry):
    rows = await query("SELECT id, kind FROM events ORDER BY id LIMIT 2")

    assert rows == [{"id": 1, "kind": "event-1"}, {"id": 2, "kind": "event-2"}]


@pytest.mark.asyncio
async def test_non_allowlisted_table_is_rejected(policy_registry):
    message = await refuse("SELECT * FROM internal_audit")

    assert "public.internal_audit" in message
    assert "not allowed by the policy for database 'analytics'" in message
    # The refusal must not carry the data it refused to return.
    assert "dropped the audit trail" not in message


@pytest.mark.asyncio
async def test_non_allowlisted_table_in_a_join_is_rejected(policy_registry):
    message = await refuse("SELECT e.id FROM events e JOIN internal_audit a ON a.id = e.id")

    assert "public.internal_audit" in message


@pytest.mark.asyncio
async def test_non_allowlisted_table_in_a_subquery_is_rejected(policy_registry):
    message = await refuse("SELECT id FROM events WHERE id IN (SELECT id FROM internal_audit)")

    assert "public.internal_audit" in message


@pytest.mark.asyncio
async def test_non_allowlisted_table_in_a_cte_is_rejected(policy_registry):
    message = await refuse("WITH leaked AS (SELECT id FROM internal_audit) SELECT id FROM leaked")

    assert "public.internal_audit" in message


@pytest.mark.asyncio
async def test_a_cte_over_allowed_tables_still_works(policy_registry):
    rows = await query("WITH first_events AS (SELECT id FROM events ORDER BY id LIMIT 2) SELECT id FROM first_events ORDER BY id")

    assert rows == [{"id": 1}, {"id": 2}]


@pytest.mark.asyncio
async def test_explain_query_is_policed_too(policy_registry):
    """execute_sql is not the only door: EXPLAIN would leak the plan of a denied table."""
    denied = text_of(await server.explain_query(sql="SELECT * FROM internal_audit", analyze=False, hypothetical_indexes=[], database="analytics"))
    allowed = text_of(await server.explain_query(sql="SELECT id FROM events", analyze=False, hypothetical_indexes=[], database="analytics"))

    assert "public.internal_audit" in denied
    assert "not allowed by the policy" in denied
    assert "Seq Scan" in allowed


@pytest.mark.asyncio
async def test_a_join_between_allowed_tables_still_works(policy_registry):
    rows = await query("SELECT o.id, u.name FROM orders o JOIN users u ON u.user_id = o.user_id WHERE o.user_id = 3")

    assert rows == [{"id": 6, "name": "Carol"}]


# --- 2. system catalogs ---------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("catalog", ["pg_authid", "pg_catalog.pg_authid", "pg_stat_activity", "pg_shadow"])
async def test_denied_system_catalogs_are_rejected(policy_registry, catalog):
    message = await refuse(f"SELECT * FROM {catalog}")

    assert "system catalog" in message
    assert "system_catalog_access='deny'" in message


@pytest.mark.asyncio
async def test_information_schema_stays_readable(policy_registry):
    rows = await query("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'users'")

    assert rows == [{"table_name": "users"}]


@pytest.mark.asyncio
async def test_pg_stat_statements_stays_readable(policy_registry):
    rows = await query("SELECT count(*) AS n FROM pg_stat_statements")

    assert rows[0]["n"] > 0


@pytest.mark.asyncio
async def test_catalog_access_is_per_database(policy_registry):
    """support sets system_catalog_access: allow, analytics denies."""
    assert "system catalog" in await refuse("SELECT rolname FROM pg_authid", "analytics")

    rows = await query("SELECT rolname FROM pg_authid WHERE rolname = 'postgres'", "support")

    assert rows == [{"rolname": "postgres"}]


# --- 3. column enforcement ------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "sql",
    [
        "SELECT internal_notes FROM users",
        "SELECT u.internal_notes FROM users u",
        "SELECT id FROM users WHERE internal_notes LIKE 'internal%'",
        "SELECT id FROM users ORDER BY internal_notes",
        "SELECT id FROM users GROUP BY id, internal_notes",
    ],
)
async def test_excluded_column_is_rejected_everywhere(policy_registry, sql):
    message = await refuse(sql)

    assert "internal_notes" in message
    assert "not readable" in message
    assert "internal note about alice" not in message


@pytest.mark.asyncio
async def test_readable_columns_of_an_exclude_table_work(policy_registry):
    rows = await query("SELECT id, name FROM users ORDER BY id")

    assert rows == [{"id": 1, "name": "Alice"}, {"id": 2, "name": "Bob"}, {"id": 3, "name": "Carol"}]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "sql",
    [
        "SELECT secret_margin FROM orders WHERE user_id = 1",
        "SELECT id FROM orders WHERE user_id = 1 AND secret_margin > 10",
        "SELECT id FROM orders WHERE user_id = 1 ORDER BY secret_margin",
    ],
)
async def test_include_mode_hides_an_unlisted_column(policy_registry, sql):
    message = await refuse(sql)

    assert "secret_margin" in message
    assert "Readable columns of 'public.orders': id, total, user_id" in message


@pytest.mark.asyncio
async def test_include_mode_allows_the_listed_columns(policy_registry):
    rows = await query("SELECT id, user_id, total FROM orders WHERE user_id = 2 ORDER BY id")

    assert rows == [{"id": 4, "user_id": 2, "total": 400}, {"id": 5, "user_id": 2, "total": 500}]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM users",
        "SELECT u.* FROM users u",
        "SELECT public.users.* FROM public.users",
    ],
)
async def test_wildcard_is_rejected_on_a_restricted_table(policy_registry, sql):
    message = await refuse(sql)

    assert "is not allowed on table 'public.users'" in message
    assert "internal note about alice" not in message


@pytest.mark.asyncio
@pytest.mark.parametrize("sql", ["SELECT u FROM users u", "SELECT row_to_json(u) FROM users u"])
async def test_whole_row_reference_is_rejected(policy_registry, sql):
    message = await refuse(sql)

    assert "'u' is not allowed on table 'public.users'" in message
    assert ALICE_SSN not in message


@pytest.mark.asyncio
async def test_wildcard_still_works_on_an_unrestricted_table(policy_registry):
    rows = await query("SELECT * FROM events ORDER BY id LIMIT 1")

    assert rows == [{"id": 1, "user_id": 2, "kind": "event-1"}]


# --- 4. row limits --------------------------------------------------------


@pytest.mark.asyncio
async def test_unlimited_agent_query_is_capped_at_the_default_row_limit(policy_registry):
    """40 rows exist; the agent must only ever see default_row_limit of them."""
    rows = await query("SELECT id FROM events ORDER BY id")

    assert len(rows) == ANALYTICS_DEFAULT_LIMIT
    assert rows == [{"id": i} for i in range(1, ANALYTICS_DEFAULT_LIMIT + 1)]


@pytest.mark.asyncio
async def test_an_over_max_limit_is_clamped(policy_registry):
    rows = await query("SELECT id FROM events ORDER BY id LIMIT 999")

    assert len(rows) == ANALYTICS_MAX_LIMIT


@pytest.mark.asyncio
async def test_an_under_max_limit_is_respected_exactly(policy_registry):
    rows = await query("SELECT id FROM events ORDER BY id LIMIT 3")

    assert rows == [{"id": 1}, {"id": 2}, {"id": 3}]


@pytest.mark.asyncio
async def test_with_ties_is_rejected(policy_registry):
    message = await refuse("SELECT id FROM events ORDER BY user_id FETCH FIRST 1 ROW WITH TIES")

    assert "'WITH TIES' is not allowed" in message


@pytest.mark.asyncio
async def test_row_limits_are_per_database(policy_registry):
    rows = await query("SELECT id FROM tickets ORDER BY id", "support")

    assert len(rows) == SUPPORT_DEFAULT_LIMIT


@pytest.mark.asyncio
async def test_list_objects_is_not_truncated(policy_registry):
    """A server-authored query runs with agent_sql=False, so no LIMIT is injected."""
    objects = ast.literal_eval(text_of(await server.list_objects(schema_name="public", object_type="table", database="analytics")))
    names = sorted(o["name"] for o in objects)

    assert len(names) > ANALYTICS_DEFAULT_LIMIT
    assert names == [
        "events",
        "internal_audit",
        "orders",
        "report_daily",
        "report_monthly",
        "report_weekly",
        "report_yearly",
        "users",
    ]


@pytest.mark.asyncio
async def test_get_object_details_is_not_truncated(policy_registry):
    details = ast.literal_eval(
        text_of(await server.get_object_details(schema_name="public", object_name="users", object_type="table", database="analytics"))
    )
    columns = [c["column"] for c in details["columns"]]

    assert len(columns) > ANALYTICS_DEFAULT_LIMIT
    # Even the column the policy hides from queries is still described here:
    # get_object_details reports the schema, it does not return the data.
    assert columns == ["id", "user_id", "email", "phone", "ssn", "name", "internal_notes"]


@pytest.mark.asyncio
async def test_list_schemas_is_not_truncated(policy_registry):
    schemas = ast.literal_eval(text_of(await server.list_schemas(database="analytics")))

    assert sorted(s["schema_name"] for s in schemas) == ["information_schema", "pg_catalog", "pg_toast", "public"]


@pytest.mark.asyncio
async def test_get_top_queries_is_not_clamped_to_max_row_limit(policy_registry, seeded_databases):
    analytics_url, _support_url = seeded_databases
    wanted = ANALYTICS_MAX_LIMIT + 2
    with psycopg.connect(analytics_url, autocommit=True) as conn:
        for i in range(wanted + 3):
            conn.execute(f"SELECT {i}, count(*) FROM events")  # type: ignore[arg-type]

    result = text_of(await server.get_top_queries(sort_by="mean_time", limit=wanted, database="analytics"))

    assert f"Top {wanted} slowest queries" in result


@pytest.mark.asyncio
async def test_analyze_db_health_returns_complete_results(policy_registry):
    result = text_of(await server.analyze_db_health(health_type="index,vacuum,replication,buffer,constraint", database="analytics"))

    assert "Invalid index check:" in result
    assert "Vacuum health:" in result
    assert "Replication health:" in result
    assert "Buffer health for indexes:" in result
    assert "Constraint health:" in result
    # Both error paths: the old whole-report wrapper and the per-check marker
    # that replaced it. Only asserting the former would pass vacuously.
    assert "Error calculating database health" not in result
    assert CHECK_ERROR_PREFIX not in result


@pytest.mark.asyncio
async def test_sequence_health_is_not_blocked_by_the_table_allowlist(policy_registry):
    """The check reads every sequence in the database, most of which no policy lists.

    A sequence owned by an allowlisted table is readable; one owned by a table the
    policy withholds (internal_audit, report_*) is not. The check must report on
    the former instead of aborting on the latter.
    """
    result = text_of(await server.analyze_db_health(health_type="sequence", database="analytics"))

    # The check ran to completion: no error marker, from either error path.
    assert CHECK_ERROR_PREFIX not in result
    assert "Error calculating database health" not in result
    assert "Health check summary:" not in result

    # It reports on the three sequences it is allowed to read - users_id_seq,
    # orders_id_seq and events_id_seq - and says so with a count, not a vague
    # "all sequences are healthy".
    assert "Sequence health: All 3 readable sequences have healthy usage levels." in result

    # ... and it is honest about the five it could not read, naming every one,
    # so the agent is never told a silently partial answer is complete.
    assert "5 sequences could not be read and were skipped, so their usage is unknown:" in result
    for skipped in ("public.internal_audit_id_seq", "public.report_daily_id_seq", "public.report_yearly_id_seq"):
        assert skipped in result


@pytest.mark.asyncio
async def test_analyze_db_health_all_still_reports_the_checks_that_work(policy_registry):
    """health_type='all' must survive the one check the analytics policy really breaks."""
    result = text_of(await server.analyze_db_health(health_type="all", database="analytics"))

    # The connection check genuinely fails here: pg_stat_activity is denied.
    assert f"Connection health: {CHECK_ERROR_PREFIX}" in result
    assert "pg_catalog.pg_stat_activity" in result

    # Every other check still contributed its own result, including the sequence
    # check that used to be collateral damage of the same policy.
    assert "Invalid index check:" in result
    assert "Duplicate index check:" in result
    assert "Index bloat:" in result
    assert "Unused index check:" in result
    assert "Vacuum health:" in result
    assert "Sequence health: All 3 readable sequences have healthy usage levels." in result
    assert "Replication health:" in result
    assert "Buffer health for indexes:" in result
    assert "Buffer health for tables:" in result
    assert "Constraint health:" in result

    # Exactly one check failed, and the report says which - a partial report that
    # does not admit to being partial would be worse than no report at all.
    assert result.count(CHECK_ERROR_PREFIX) == 1
    assert "Health check summary: 1 of 11 checks failed (Connection health). All other results above are valid." in result


@pytest.mark.asyncio
async def test_connection_health_check_explains_how_to_re_enable_it(policy_registry):
    """pg_stat_activity is denied by design; the message must say what to change."""
    result = text_of(await server.analyze_db_health(health_type="connection", database="analytics"))

    assert "pg_catalog.pg_stat_activity" in result
    assert "allowed_system_catalogs" in result

    # ... and it works on the database whose policy allows system catalogs.
    allowed = text_of(await server.analyze_db_health(health_type="connection", database="support"))

    assert "Connection health:" in allowed
    assert "Error calculating database health" not in allowed
    assert CHECK_ERROR_PREFIX not in allowed


# --- 5. required predicates --------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id, total FROM orders",
        "SELECT id, total FROM orders WHERE user_id IS NULL",
        "SELECT id, total FROM orders WHERE user_id = 1 OR total > 0",
        "SELECT id, total FROM orders WHERE NOT (user_id = 1)",
        "SELECT id, total FROM orders WHERE total > 0",
    ],
)
async def test_query_without_a_satisfying_required_predicate_is_rejected(policy_registry, sql):
    message = await refuse(sql)

    assert "must constrain column 'user_id'" in message
    assert "require_predicate_on" in message


@pytest.mark.asyncio
async def test_required_predicate_returns_only_that_users_rows(policy_registry):
    rows = await query("SELECT id, user_id, total FROM orders WHERE user_id = 1 ORDER BY id")

    assert rows == [
        {"id": 1, "user_id": 1, "total": 100},
        {"id": 2, "user_id": 1, "total": 200},
        {"id": 3, "user_id": 1, "total": 300},
    ]
    assert {row["user_id"] for row in rows} == {1}


@pytest.mark.asyncio
async def test_required_predicate_accepts_an_in_list(policy_registry):
    rows = await query("SELECT id, user_id FROM orders WHERE user_id IN (3) ORDER BY id")

    assert rows == [{"id": 6, "user_id": 3}]


@pytest.mark.asyncio
async def test_required_predicate_reached_through_an_inner_join_equality(policy_registry):
    rows = await query("SELECT o.id FROM orders o JOIN users u ON u.user_id = o.user_id WHERE u.user_id = 2 ORDER BY o.id")

    assert rows == [{"id": 4}, {"id": 5}]


# --- 6. PII masking -------------------------------------------------------


@pytest.mark.asyncio
async def test_email_is_partially_masked(policy_registry):
    rows = await query("SELECT email FROM users WHERE user_id = 1")

    assert rows == [{"email": "al***@example.com"}]
    assert ALICE_EMAIL not in text_of(await run_sql("SELECT email FROM users WHERE user_id = 1"))


@pytest.mark.asyncio
async def test_phone_keeps_only_the_last_four_digits(policy_registry):
    rows = await query("SELECT phone FROM users WHERE user_id = 1")

    masked = rows[0]["phone"]
    assert masked == "*******4567"
    assert masked.endswith(ALICE_PHONE[-4:])
    assert "555" not in masked


@pytest.mark.asyncio
async def test_ssn_is_hashed(policy_registry):
    rows = await query("SELECT ssn FROM users WHERE user_id = 1")

    masked = rows[0]["ssn"]
    assert masked != ALICE_SSN
    assert HEX16.match(masked), masked


@pytest.mark.asyncio
async def test_every_row_is_masked_not_just_the_first(policy_registry):
    """Multiple users are seeded, so cross-user leakage would be visible here."""
    rows = await query("SELECT user_id, email, phone, ssn FROM users ORDER BY user_id")

    assert [row["email"] for row in rows] == ["al***@example.com", "bo*@example.com", "ca***@example.com"]
    # Punctuation is dropped, so the run of stars is one per hidden digit.
    assert [row["phone"] for row in rows] == ["*******4567", "*******6543", "********0958"]
    assert all(HEX16.match(row["ssn"]) for row in rows)
    assert len({row["ssn"] for row in rows}) == 3


@pytest.mark.asyncio
async def test_mask_survives_an_output_alias(policy_registry):
    rows = await query("SELECT email AS contact FROM users WHERE user_id = 1")

    assert rows == [{"contact": "al***@example.com"}]


@pytest.mark.asyncio
async def test_mask_survives_a_subquery(policy_registry):
    rows = await query("SELECT contact FROM (SELECT email AS contact FROM users WHERE user_id = 1) s")

    assert rows == [{"contact": "al***@example.com"}]


@pytest.mark.asyncio
async def test_mask_survives_both_arms_of_a_union(policy_registry):
    rows = await query("SELECT email FROM users WHERE user_id = 1 UNION ALL SELECT email FROM users WHERE user_id = 2")

    assert sorted(row["email"] for row in rows) == ["al***@example.com", "bo*@example.com"]


@pytest.mark.asyncio
async def test_hash_is_stable_across_queries(policy_registry):
    first = (await query("SELECT ssn FROM users WHERE user_id = 1"))[0]["ssn"]
    second = (await query("SELECT ssn AS hashed FROM users WHERE user_id = 1"))[0]["hashed"]
    other = (await query("SELECT ssn FROM users WHERE user_id = 2"))[0]["ssn"]

    assert first == second
    # Stable, but not a constant: different inputs must still differ.
    assert first != other
    assert other != BOB_SSN


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "sql",
    [
        "SELECT upper(email) FROM users",
        "SELECT lower(email) FROM users",
        "SELECT substring(ssn, 1, 3) FROM users",
        "SELECT email || '!' FROM users",
        "SELECT max(email) FROM users",
        "SELECT left(phone, 6) FROM users",
        "SELECT md5(ssn) FROM users",
        "SELECT CASE WHEN id = 1 THEN email ELSE 'x' END FROM users",
        "SELECT (SELECT email FROM users WHERE user_id = 1) AS leaked FROM events",
    ],
)
async def test_an_expression_over_a_masked_column_is_rejected(policy_registry, sql):
    """The headline leak: a derived value must never come back unmasked."""
    message = await refuse(sql)

    assert "computes an expression" in message
    for secret in (ALICE_EMAIL, ALICE_SSN, ALICE_PHONE, "111", "alice"):
        assert secret not in message


@pytest.mark.asyncio
async def test_counting_a_masked_column_is_allowed(policy_registry):
    rows = await query("SELECT count(email) AS n FROM users")

    assert rows == [{"n": 3}]


@pytest.mark.asyncio
async def test_columns_without_a_mask_rule_come_back_raw(policy_registry):
    rows = await query("SELECT id, name FROM users WHERE user_id = 1")

    assert rows == [{"id": 1, "name": "Alice"}]


@pytest.mark.asyncio
async def test_a_hash_rule_without_a_salt_fails_at_config_load(tmp_path, seeded_databases):
    analytics_url, _support_url = seeded_databases
    path = tmp_path / "unsalted.yaml"
    path.write_text(
        "databases:\n"
        "  analytics:\n"
        f"    connection_url: {analytics_url}\n"
        "    tables:\n"
        "      users:\n"
        "        mask:\n"
        "          ssn:\n"
        "            strategy: hash\n",
        encoding="utf-8",
    )

    # env={} so that a PGWARDEN_MASK_SALT in the real environment cannot
    # make this pass by accident.
    with pytest.raises(PolicyConfigError) as excinfo:
        load_policy_config(path, env={})

    message = str(excinfo.value)
    assert "hash" in message
    assert "salt" in message
    assert "ssn" in message


# --- 7. multi-database ----------------------------------------------------


@pytest.mark.asyncio
async def test_list_databases_reports_both_aliases_and_no_credentials(policy_registry, seeded_databases):
    analytics_url, _support_url = seeded_databases
    password = analytics_url.split("://", 1)[1].split("@", 1)[0].split(":")[1]

    result = text_of(await server.list_databases())

    assert "'alias': 'analytics'" in result
    assert "'alias': 'support'" in result
    assert "['events', 'orders', 'users']" in result
    assert "['tickets']" in result
    assert password not in result
    assert "postgresql://" not in result


@pytest.mark.asyncio
async def test_the_database_parameter_routes_to_the_named_database(policy_registry):
    support_rows = await query("SELECT id, subject FROM tickets ORDER BY id LIMIT 2", "support")
    analytics_rows = await query("SELECT id, kind FROM events ORDER BY id LIMIT 2", "analytics")

    assert support_rows == [{"id": 1, "subject": "ticket-1"}, {"id": 2, "subject": "ticket-2"}]
    assert analytics_rows == [{"id": 1, "kind": "event-1"}, {"id": 2, "kind": "event-2"}]


@pytest.mark.asyncio
async def test_a_table_allowed_in_one_database_is_rejected_in_the_other(policy_registry):
    """public.users exists in both databases; only the analytics policy allows it."""
    assert await query("SELECT id FROM users ORDER BY id LIMIT 1", "analytics") == [{"id": 1}]

    message = await refuse("SELECT id FROM users", "support")

    assert "'public.users' is not allowed by the policy for database 'support'" in message
    assert "Allowed tables: tickets" in message


@pytest.mark.asyncio
async def test_a_table_allowed_in_support_is_rejected_in_analytics(policy_registry):
    message = await refuse("SELECT id FROM tickets", "analytics")

    assert "'public.tickets' is not allowed by the policy for database 'analytics'" in message


@pytest.mark.asyncio
async def test_omitting_the_database_names_the_valid_aliases(policy_registry):
    message = await refuse("SELECT 1", None)

    assert "configured with 2 databases" in message
    assert "Valid values: analytics, support" in message


@pytest.mark.asyncio
async def test_an_unknown_alias_errors_cleanly(policy_registry, seeded_databases):
    analytics_url, _support_url = seeded_databases
    password = analytics_url.split("://", 1)[1].split("@", 1)[0].split(":")[1]

    message = await refuse("SELECT 1", "warehouse")

    assert "Unknown database 'warehouse'" in message
    assert "Configured databases: analytics, support" in message
    assert password not in message


@pytest.mark.asyncio
async def test_alias_errors_reach_the_other_tools_too(policy_registry):
    unknown = text_of(await server.list_objects(schema_name="public", object_type="table", database="warehouse"))
    missing = text_of(await server.list_schemas(database=None))

    assert "Unknown database 'warehouse'" in unknown
    assert "Valid values: analytics, support" in missing


# --- 8. backward compatibility (no policy file) ---------------------------


@pytest.mark.asyncio
async def test_without_a_policy_no_row_limit_is_injected(plain_registry):
    rows = await query("SELECT id FROM events ORDER BY id", None)

    assert len(rows) == EVENT_COUNT


@pytest.mark.asyncio
async def test_without_a_policy_nothing_is_masked(plain_registry):
    rows = await query("SELECT email, phone, ssn FROM users WHERE user_id = 1", None)

    assert rows == [{"email": ALICE_EMAIL, "phone": ALICE_PHONE, "ssn": ALICE_SSN}]


@pytest.mark.asyncio
async def test_without_a_policy_every_table_and_column_is_readable(plain_registry):
    audit = await query("SELECT actor, detail FROM internal_audit", None)
    users = await query("SELECT internal_notes FROM users WHERE user_id = 1", None)

    assert audit == [{"actor": "root", "detail": "dropped the audit trail"}]
    assert users == [{"internal_notes": "internal note about alice"}]


@pytest.mark.asyncio
async def test_without_a_policy_system_catalogs_are_reachable(plain_registry):
    rows = await query("SELECT count(*) AS n FROM pg_stat_activity", None)

    assert rows[0]["n"] > 0


@pytest.mark.asyncio
async def test_without_a_policy_the_driver_is_not_wrapped(plain_registry):
    """The pre-policy path: an unrestricted run gets the plain driver back."""
    driver = await server.get_sql_driver(None)

    assert isinstance(driver, SqlDriver)
    assert not isinstance(driver, SafeSqlDriver)


@pytest.mark.asyncio
async def test_without_a_policy_the_other_tools_omit_the_database_too(plain_registry):
    schemas = ast.literal_eval(text_of(await server.list_schemas(database=None)))
    objects = ast.literal_eval(text_of(await server.list_objects(schema_name="public", object_type="table", database=None)))

    assert "public" in [s["schema_name"] for s in schemas]
    assert "internal_audit" in [o["name"] for o in objects]


@pytest.mark.asyncio
async def test_list_databases_describes_the_implicit_default_database(plain_registry):
    result = text_of(await server.list_databases())

    assert "'alias': 'default'" in result
    assert "all tables (no table allowlist configured)" in result
    assert "postgresql://" not in result
