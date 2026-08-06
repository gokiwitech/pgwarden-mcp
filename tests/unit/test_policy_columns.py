"""Phase 2 column guardrails: include/exclude enforcement over a whole statement."""

from unittest.mock import AsyncMock
from unittest.mock import Mock

import pglast
import pytest

from pgwarden_mcp.policy import ColumnPolicy
from pgwarden_mcp.policy import DatabasePolicy
from pgwarden_mcp.policy import PolicyEngine
from pgwarden_mcp.policy import PolicyViolation
from pgwarden_mcp.policy import TablePolicy
from pgwarden_mcp.sql import SafeSqlDriver
from pgwarden_mcp.sql import SqlDriver


def make_engine(**overrides) -> PolicyEngine:
    """Build an engine with `users` column-restricted and `orders` unrestricted."""
    kwargs = {
        "connection_url": "postgresql://user@localhost/db",
        "allowed_schemas": ["public"],
        "tables": {"users": TablePolicy(), "orders": TablePolicy()},
    }
    kwargs.update(overrides)
    return PolicyEngine(DatabasePolicy(**kwargs), alias="main")


def restricted(mode: str, *columns: str, **overrides) -> PolicyEngine:
    """An engine whose `users` table has the given ColumnPolicy."""
    tables = {
        "users": TablePolicy(columns=ColumnPolicy(mode=mode, list=list(columns))),
        "orders": TablePolicy(),
    }
    return make_engine(tables=tables, **overrides)


def excluding(*columns: str, **overrides) -> PolicyEngine:
    """users hides `ssn` (and anything else named) but exposes everything else."""
    return restricted("exclude", *(columns or ("ssn",)), **overrides)


def including(*columns: str, **overrides) -> PolicyEngine:
    """users exposes only `id` and `name` (or whatever is named)."""
    return restricted("include", *(columns or ("id", "name")), **overrides)


def check(engine: PolicyEngine, sql: str) -> None:
    """Run every parsed statement of `sql` through the engine's checks."""
    for stmt in pglast.parse_sql(sql):
        engine.check_statement(stmt)


def rejects(engine: PolicyEngine, sql: str) -> str:
    """Assert `sql` is refused and return the violation message."""
    with pytest.raises(PolicyViolation) as exc_info:
        check(engine, sql)
    return str(exc_info.value)


@pytest.fixture
def mock_sql_driver():
    driver = Mock(spec=SqlDriver)
    driver.execute_query = AsyncMock(return_value=[])
    return driver


# --- mode="all" is a no-op ------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM users",
        "SELECT ssn FROM users",
        "SELECT u.ssn FROM users u",
        "SELECT u.* FROM users u",
        "SELECT id FROM users WHERE ssn = 'x' GROUP BY id, ssn ORDER BY ssn",
    ],
)
def test_mode_all_lets_every_column_through(sql):
    """The default ColumnPolicy restricts nothing, so nothing changes."""
    check(make_engine(), sql)


def test_column_policy_defaults_to_mode_all():
    assert TablePolicy().columns.mode == "all"


def test_a_table_with_no_policy_at_all_is_unrestricted():
    """Wildcard-allowed tables carry no per-table rules to enforce."""
    engine = make_engine(tables={"*": TablePolicy()})
    check(engine, "SELECT * FROM anything")
    check(engine, "SELECT ssn FROM anything")


# --- mode="exclude" -------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id FROM users",
        "SELECT id, name FROM users",
        "SELECT users.id FROM users",
        "SELECT u.id FROM users u",
        "SELECT count(id) FROM users",
        "SELECT id FROM users WHERE name = 'bob' GROUP BY id ORDER BY id",
    ],
)
def test_exclude_mode_allows_unlisted_columns(sql):
    check(excluding(), sql)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT ssn FROM users",
        "SELECT users.ssn FROM users",
        "SELECT u.ssn FROM users u",
        "SELECT public.users.ssn FROM public.users",
        "SELECT id, ssn FROM users",
    ],
)
def test_exclude_mode_rejects_listed_columns(sql):
    assert "ssn" in rejects(excluding(), sql)


def test_exclude_mode_hides_every_listed_column():
    engine = excluding("ssn", "dob")
    check(engine, "SELECT id FROM users")
    assert "dob" in rejects(engine, "SELECT dob FROM users")
    assert "ssn" in rejects(engine, "SELECT ssn FROM users")


# --- mode="include" -------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id FROM users",
        "SELECT id, name FROM users",
        "SELECT u.name FROM users u",
        "SELECT count(name) FROM users",
        "SELECT name FROM users WHERE id = 1 ORDER BY name",
    ],
)
def test_include_mode_allows_listed_columns(sql):
    check(including(), sql)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT ssn FROM users",
        "SELECT u.ssn FROM users u",
        "SELECT id, ssn FROM users",
        "SELECT anything_else FROM users",
    ],
)
def test_include_mode_rejects_unlisted_columns(sql):
    """Include mode is a closed list: a column not named is not readable."""
    rejects(including(), sql)


def test_include_and_exclude_are_case_insensitive():
    """SQL identifiers fold to lower case, and so must the configured list."""
    engine = restricted("include", "ID", "Name")
    check(engine, "SELECT id, name FROM users")
    check(engine, "SELECT ID, NAME FROM Users")
    rejects(engine, "SELECT SSN FROM USERS")


# --- SELECT * is rejected, not expanded -----------------------------------


@pytest.mark.parametrize("engine_factory", [excluding, including])
@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM users",
        "SELECT u.* FROM users u",
        "SELECT users.* FROM users",
        "SELECT public.users.* FROM public.users",
        "SELECT *, id FROM users",
    ],
)
def test_wildcards_over_a_restricted_table_are_rejected(engine_factory, sql):
    """Expanding `*` would need a live catalog lookup that could fail open."""
    message = rejects(engine_factory(), sql)
    assert "public.users" in message
    assert "explicitly" in message  # tells the agent to name its columns


def test_wildcard_message_names_the_readable_columns():
    message = rejects(including("id", "name"), "SELECT * FROM users")
    assert "Readable columns of 'public.users': id, name." in message


def test_exclude_mode_wildcard_message_names_the_hidden_columns():
    message = rejects(excluding("ssn", "dob"), "SELECT * FROM users")
    assert "Every column of 'public.users' is readable except: dob, ssn." in message


def test_wildcard_over_an_unrestricted_table_is_fine():
    check(excluding(), "SELECT * FROM orders")
    check(excluding(), "SELECT o.* FROM orders o")


def test_wildcard_in_a_join_is_rejected_for_the_restricted_side_only():
    engine = excluding()
    check(engine, "SELECT o.* FROM orders o JOIN users u ON u.id = o.user_id")
    rejects(engine, "SELECT u.* FROM orders o JOIN users u ON u.id = o.user_id")
    # A bare `*` covers every table in the FROM list, restricted ones included.
    rejects(engine, "SELECT * FROM orders o JOIN users u ON u.id = o.user_id")


def test_count_star_is_not_a_wildcard():
    """`count(*)` returns a row count, never a column value."""
    check(excluding(), "SELECT count(*) FROM users")
    check(including(), "SELECT count(*) FROM users")


# --- whole-row references are wildcards too -------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT u FROM users u",
        "SELECT row_to_json(u) FROM users u",
        "SELECT to_jsonb(u) FROM users u",
        "SELECT (u).ssn FROM users u",
        "SELECT users FROM users",
    ],
)
def test_whole_row_references_are_rejected(sql):
    """`SELECT u` yields every column of the row, exactly like `u.*`."""
    assert "public.users" in rejects(excluding(), sql)


def test_whole_row_reference_to_an_unrestricted_table_is_fine():
    check(excluding(), "SELECT o FROM orders o")
    check(excluding(), "SELECT row_to_json(o) FROM orders o, users u")


# --- qualified vs unqualified ---------------------------------------------


def test_unqualified_reference_is_caught_with_a_single_from_item():
    assert "ssn" in rejects(excluding(), "SELECT ssn FROM users")


def test_qualified_reference_is_caught():
    assert "ssn" in rejects(excluding(), "SELECT u.ssn FROM users u")


def test_alias_is_used_in_preference_to_the_relation_name():
    """Postgres hides the real name once an alias is declared, and so does this."""
    assert "ssn" in rejects(excluding(), "SELECT u.ssn FROM users AS u")
    # `users.ssn` is not a valid reference here - Postgres itself rejects it -
    # so the policy has no relation to attribute it to and leaves it alone.
    check(excluding(), "SELECT users.ssn FROM users AS u")


def test_schema_qualified_table_policy_is_honored():
    engine = make_engine(
        allowed_schemas=["public", "reporting"],
        tables={"reporting.revenue": TablePolicy(columns=ColumnPolicy(mode="exclude", list=["margin"]))},
    )
    check(engine, "SELECT amount FROM reporting.revenue")
    assert "reporting.revenue" in rejects(engine, "SELECT margin FROM reporting.revenue")


# --- ambiguous unqualified columns ----------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT ssn FROM users, orders",
        "SELECT ssn FROM users u JOIN orders o ON o.user_id = u.id",
        "SELECT id FROM users u JOIN orders o ON o.user_id = u.id WHERE ssn = 'x'",
    ],
)
def test_ambiguous_unqualified_column_is_rejected(sql):
    """Without a column catalog the engine cannot tell which table owns the name."""
    message = rejects(excluding(), sql)
    assert "Unqualified column 'ssn'" in message
    assert "public.users" in message
    assert "<table>.ssn" in message  # tells the caller how to disambiguate


def test_qualifying_an_ambiguous_column_onto_the_other_table_is_accepted():
    """`o.ssn` is unambiguously orders' column, and orders is unrestricted."""
    check(excluding(), "SELECT o.ssn FROM users u JOIN orders o ON o.user_id = u.id")


def test_an_unqualified_column_that_no_table_hides_is_accepted():
    """Multiple FROM items only matter when the name could be a hidden column."""
    check(excluding(), "SELECT total FROM users u JOIN orders o ON o.user_id = u.id")


def test_a_correlated_subquery_cannot_reach_a_hidden_column_unqualified():
    """A bare name in a subquery falls through to the enclosing query in Postgres."""
    sql = "SELECT id FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE ssn = 'x')"
    assert "ssn" in rejects(excluding(), sql)


def test_a_correlated_subquery_cannot_reach_a_hidden_column_qualified():
    sql = "SELECT id FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.tag = u.ssn)"
    assert "public.users" in rejects(excluding(), sql)


# --- references outside the target list -----------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id FROM users WHERE ssn = '123'",
        "SELECT id FROM users WHERE ssn LIKE 'A%'",
        "SELECT id FROM users WHERE ssn IS NOT NULL",
        "SELECT id FROM users WHERE NOT (ssn = '1')",
        "SELECT id FROM users WHERE id = 1 OR ssn = '1'",
        "SELECT id FROM users ORDER BY ssn",
        "SELECT id FROM users ORDER BY ssn DESC NULLS LAST",
        "SELECT ssn, count(*) FROM users GROUP BY ssn",
        "SELECT id FROM users GROUP BY ssn",
        "SELECT id FROM users GROUP BY id HAVING count(ssn) > 1",
        "SELECT count(ssn) FROM users",
        "SELECT upper(ssn) FROM users",
        "SELECT length(substr(ssn, 1, 2)) FROM users",
        "SELECT CASE WHEN ssn IS NULL THEN 1 ELSE 0 END FROM users",
        "SELECT DISTINCT ON (ssn) id FROM users",
        "SELECT id FROM users u JOIN orders o ON o.tag = u.ssn",
        "SELECT row_number() OVER (PARTITION BY ssn) FROM users",
        "SELECT id FROM users LIMIT 1 OFFSET (SELECT count(ssn) FROM users)",
    ],
)
def test_a_hidden_column_is_unusable_anywhere_in_the_statement(sql):
    """Filtering on a hidden column leaks it through which rows come back."""
    assert "ssn" in rejects(excluding(), sql)


def test_the_message_says_a_hidden_column_cannot_be_filtered_on():
    message = rejects(excluding(), "SELECT id FROM users WHERE ssn LIKE 'A%'")
    assert "filtered on" in message
    assert "WHERE clause" in message


# --- output column aliases ------------------------------------------------


def test_order_by_may_reference_an_output_alias():
    """Postgres resolves a bare ORDER BY name to the output column first."""
    check(including("id", "name"), "SELECT id AS ident FROM users ORDER BY ident")
    check(including("id", "name"), "SELECT id AS ident FROM users ORDER BY ident DESC")


def test_order_by_an_alias_that_shadows_a_hidden_column_is_still_the_alias():
    """`ORDER BY ssn` here binds to the output column, so nothing is exposed."""
    check(excluding(), "SELECT id AS ssn FROM users ORDER BY ssn")


def test_order_by_an_expression_over_an_alias_is_not_treated_as_an_alias():
    """Only a *bare* ORDER BY name gets output-column precedence in Postgres."""
    assert "ssn" in rejects(excluding(), "SELECT id AS x FROM users ORDER BY lower(ssn)")


def test_group_by_does_not_get_alias_precedence():
    """Postgres resolves a GROUP BY name to the input column first, so stay strict."""
    assert "ssn" in rejects(excluding(), "SELECT id AS ssn FROM users GROUP BY ssn")


# --- subqueries -----------------------------------------------------------


def test_subquery_in_from_is_checked_at_its_own_level():
    engine = excluding()
    check(engine, "SELECT * FROM (SELECT id FROM users) s")
    assert "ssn" in rejects(engine, "SELECT * FROM (SELECT ssn FROM users) s")


def test_wildcard_inside_a_subquery_is_rejected():
    assert "public.users" in rejects(excluding(), "SELECT * FROM (SELECT * FROM users) s")


def test_a_subquery_output_column_may_shadow_a_hidden_name():
    """`s.ssn` here is the subquery's output column, not users.ssn."""
    check(excluding(), "SELECT s.ssn FROM (SELECT id AS ssn FROM users) s")


def test_subquery_in_where_is_checked():
    engine = excluding()
    check(engine, "SELECT total FROM orders WHERE user_id IN (SELECT id FROM users)")
    assert "ssn" in rejects(engine, "SELECT total FROM orders WHERE user_id IN (SELECT ssn FROM users)")


def test_scalar_subquery_in_the_target_list_is_checked():
    assert "ssn" in rejects(excluding(), "SELECT (SELECT max(ssn) FROM users) FROM orders")


# --- CTEs -----------------------------------------------------------------


def test_cte_body_is_checked_where_it_is_written():
    engine = excluding()
    check(engine, "WITH c AS (SELECT id FROM users) SELECT * FROM c")
    assert "ssn" in rejects(engine, "WITH c AS (SELECT ssn FROM users) SELECT id FROM c")


def test_wildcard_in_a_cte_body_is_rejected():
    assert "public.users" in rejects(excluding(), "WITH c AS (SELECT * FROM users) SELECT id FROM c")


def test_selecting_from_a_cte_reads_the_cte_output_not_the_base_table():
    """A CTE output column that shares a hidden column's name is still legal."""
    engine = excluding()
    check(engine, "WITH c AS (SELECT id AS ssn FROM users) SELECT ssn FROM c")
    check(engine, "WITH c AS (SELECT id AS ssn FROM users) SELECT c.ssn FROM c")
    # ...and `SELECT *` over a CTE is fine: the CTE body was already checked.
    check(engine, "WITH c AS (SELECT id FROM users) SELECT * FROM c")


def test_a_violation_in_a_cte_body_is_reported_once():
    """The base table is named, not the CTE, and only the body is blamed."""
    message = rejects(excluding(), "WITH c AS (SELECT ssn FROM users) SELECT * FROM c")
    assert message.count("public.users") >= 1
    assert "'c'" not in message


def test_a_cte_body_does_not_see_the_enclosing_query_from_list():
    """A bare name in a CTE body cannot bind to the outer query's tables."""
    check(excluding(), "WITH c AS (SELECT tag FROM orders) SELECT id FROM users")


def test_a_cte_named_like_a_restricted_table_is_not_the_table():
    engine = excluding()
    check(engine, "WITH users AS (SELECT 1 AS ssn) SELECT ssn FROM users")


# --- joins ----------------------------------------------------------------


def test_join_catches_the_hidden_column_on_either_side():
    engine = excluding()
    check(engine, "SELECT o.total, u.name FROM orders o JOIN users u ON o.user_id = u.id")
    assert "ssn" in rejects(engine, "SELECT o.total, u.ssn FROM orders o JOIN users u ON o.user_id = u.id")


def test_join_condition_itself_is_checked():
    assert "ssn" in rejects(excluding(), "SELECT o.total FROM orders o JOIN users u ON o.tag = u.ssn")


def test_outer_join_condition_is_checked_too():
    assert "ssn" in rejects(excluding(), "SELECT o.total FROM orders o LEFT JOIN users u ON o.tag = u.ssn")


def test_self_join_aliases_resolve_independently():
    engine = excluding()
    check(engine, "SELECT a.id, b.id FROM users a JOIN users b ON a.id = b.id")
    assert "ssn" in rejects(engine, "SELECT a.id, b.ssn FROM users a JOIN users b ON a.id = b.id")


# --- set operations -------------------------------------------------------


@pytest.mark.parametrize("op", ["UNION", "UNION ALL", "INTERSECT", "EXCEPT"])
def test_every_arm_of_a_set_operation_is_checked(op):
    engine = excluding()
    check(engine, f"SELECT id FROM users {op} SELECT id FROM users")
    assert "ssn" in rejects(engine, f"SELECT id FROM users {op} SELECT ssn FROM users")
    assert "ssn" in rejects(engine, f"SELECT ssn FROM users {op} SELECT id FROM users")


def test_a_wildcard_in_a_set_operation_arm_is_rejected():
    assert "public.users" in rejects(excluding(), "SELECT id FROM orders UNION SELECT * FROM users")


def test_ordering_a_set_operation_by_an_output_column_is_fine():
    check(excluding(), "SELECT id FROM users UNION SELECT id FROM orders ORDER BY id")


# --- multiple statements and other statement shapes -----------------------


def test_every_statement_of_a_multi_statement_query_is_checked():
    assert "ssn" in rejects(excluding(), "SELECT id FROM users; SELECT ssn FROM users")


def test_explain_bodies_are_checked():
    """An EXPLAIN plan still exposes filters and row estimates for the column."""
    engine = excluding()
    check(engine, "EXPLAIN SELECT id FROM users")
    assert "ssn" in rejects(engine, "EXPLAIN SELECT ssn FROM users")


def test_declared_cursor_bodies_are_checked():
    assert "ssn" in rejects(excluding(), "DECLARE c CURSOR FOR SELECT ssn FROM users")


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE users SET id = 1 RETURNING ssn",
        "INSERT INTO users (id) VALUES (1) RETURNING ssn",
        "DELETE FROM users RETURNING ssn",
    ],
)
def test_dml_returning_never_reaches_column_enforcement(sql):
    """RETURNING is unreachable: SafeSqlDriver rejects DML on statement type first."""
    driver = SafeSqlDriver(Mock(spec=SqlDriver), policy_engine=excluding())

    with pytest.raises(ValueError) as exc_info:
        driver._prepare_query(sql)

    # Rejected for being a write, before any policy check runs.
    assert not isinstance(exc_info.value, PolicyViolation)
    assert "read-only statements are allowed" in str(exc_info.value.__cause__)


# --- actionable messages --------------------------------------------------


def test_violation_message_names_the_table_the_column_and_the_database():
    message = rejects(excluding(), "SELECT ssn FROM users")
    assert "public.users" in message  # names the table
    assert "'ssn'" in message  # names the column
    assert "main" in message  # names the database


def test_include_mode_message_lists_the_readable_columns():
    message = rejects(including("id", "name"), "SELECT ssn FROM users")
    assert "Readable columns of 'public.users': id, name." in message


def test_exclude_mode_message_lists_the_hidden_columns():
    message = rejects(excluding("ssn", "dob"), "SELECT ssn FROM users")
    assert "Every column of 'public.users' is readable except: dob, ssn." in message


def test_a_long_column_list_is_truncated():
    columns = [f"c{i:02d}" for i in range(30)]
    message = rejects(restricted("include", *columns), "SELECT ssn FROM users")
    assert "(10 more)" in message
    assert len(message) < 1000


def test_column_violation_is_a_value_error():
    """Call sites that already catch ValueError keep working."""
    with pytest.raises(ValueError):
        check(excluding(), "SELECT ssn FROM users")


# --- composition with the other guardrails --------------------------------


def test_column_rules_and_require_predicate_on_compose():
    engine = make_engine(
        tables={
            "users": TablePolicy(
                columns=ColumnPolicy(mode="include", list=["id", "name", "tenant_id"]),
                require_predicate_on=["tenant_id"],
            )
        }
    )
    check(engine, "SELECT id, name FROM users WHERE tenant_id = 1")
    assert "tenant_id" in rejects(engine, "SELECT id FROM users")
    assert "ssn" in rejects(engine, "SELECT ssn FROM users WHERE tenant_id = 1")


# --- SafeSqlDriver integration --------------------------------------------


def sent_query(mock_driver) -> str:
    return mock_driver.execute_query.await_args.args[0]


@pytest.mark.asyncio
async def test_driver_rejects_a_hidden_column_without_executing(mock_sql_driver):
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=excluding())

    with pytest.raises(PolicyViolation, match="ssn"):
        await driver.execute_query("SELECT ssn FROM users")

    mock_sql_driver.execute_query.assert_not_awaited()


@pytest.mark.asyncio
async def test_driver_rejects_a_wildcard_without_executing(mock_sql_driver):
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=including())

    with pytest.raises(PolicyViolation, match="not allowed on table"):
        await driver.execute_query("SELECT * FROM users")

    mock_sql_driver.execute_query.assert_not_awaited()


@pytest.mark.asyncio
async def test_driver_passes_an_allowed_query_through_unchanged(mock_sql_driver):
    """Column enforcement only rejects, so it never rewrites the SQL."""
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=including())
    query = "SELECT  id,  name  FROM users -- keep me"

    await driver.execute_query(query)

    assert sent_query(mock_sql_driver) == "/* pgwarden */ " + query


@pytest.mark.asyncio
async def test_driver_without_a_policy_engine_enforces_nothing(mock_sql_driver):
    driver = SafeSqlDriver(mock_sql_driver)

    await driver.execute_query("SELECT ssn FROM users")

    assert sent_query(mock_sql_driver) == "/* pgwarden */ SELECT ssn FROM users"


@pytest.mark.asyncio
async def test_column_rules_and_row_limits_apply_together(mock_sql_driver):
    engine = restricted("include", "id", "name", enforce_row_limits=True)
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=engine)

    with pytest.raises(PolicyViolation, match="ssn"):
        await driver.execute_query("SELECT ssn FROM users", agent_sql=True)
    mock_sql_driver.execute_query.assert_not_awaited()

    await driver.execute_query("SELECT id FROM users", agent_sql=True)
    assert sent_query(mock_sql_driver) == "/* pgwarden */ SELECT id FROM users LIMIT 500"


@pytest.mark.asyncio
async def test_column_rules_apply_to_internal_queries_too(mock_sql_driver):
    """Only rewriting is scoped to agent SQL; a rejection is a rejection either way."""
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=restricted("include", "id", "name"))

    with pytest.raises(PolicyViolation, match="ssn"):
        await driver.execute_query("SELECT ssn FROM users")
    mock_sql_driver.execute_query.assert_not_awaited()
