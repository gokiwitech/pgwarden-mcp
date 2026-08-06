"""Phase 2 row guardrails: LIMIT injection/clamping and require_predicate_on."""

from unittest.mock import AsyncMock
from unittest.mock import Mock

import pglast
import pytest
from pglast.ast import A_Const
from pglast.ast import Integer
from pglast.stream import RawStream

from pgwarden_mcp.policy import DatabasePolicy
from pgwarden_mcp.policy import PolicyEngine
from pgwarden_mcp.policy import PolicyViolation
from pgwarden_mcp.policy import TablePolicy
from pgwarden_mcp.sql import SafeSqlDriver
from pgwarden_mcp.sql import SqlDriver


def make_engine(**overrides) -> PolicyEngine:
    """Build an engine with row limits switched on and public.users/orders allowed."""
    kwargs = {
        "connection_url": "postgresql://user@localhost/db",
        "allowed_schemas": ["public"],
        "tables": {"users": TablePolicy(), "orders": TablePolicy()},
        "enforce_row_limits": True,
    }
    kwargs.update(overrides)
    return PolicyEngine(DatabasePolicy(**kwargs), alias="main")


def rewrite(engine: PolicyEngine, sql: str) -> str:
    """Run the row-limit rewrite over `sql` and deparse the result."""
    parsed = pglast.parse_sql(sql)
    for stmt in parsed:
        engine.apply_row_limit(stmt)
    return RawStream()(parsed)


def mutated(engine: PolicyEngine, sql: str) -> bool:
    """True if the rewrite reported a change for any statement in `sql`."""
    return any(engine.apply_row_limit(stmt) for stmt in pglast.parse_sql(sql))


def top_level_limit(sql: str) -> int | None:
    """Parse `sql` back and return the outermost statement's integer LIMIT."""
    stmt = pglast.parse_sql(sql)[0].stmt
    limit_count = getattr(stmt, "limitCount", None)
    if not isinstance(limit_count, A_Const) or not isinstance(limit_count.val, Integer):
        return None
    ival = limit_count.val.ival
    return ival if isinstance(ival, int) else 0


def check(engine: PolicyEngine, sql: str) -> None:
    """Run every parsed statement of `sql` through the engine's checks."""
    for stmt in pglast.parse_sql(sql):
        engine.check_statement(stmt)


@pytest.fixture
def mock_sql_driver():
    driver = Mock(spec=SqlDriver)
    driver.execute_query = AsyncMock(return_value=[])
    return driver


# --- LIMIT injection ------------------------------------------------------


def test_missing_limit_is_injected():
    assert rewrite(make_engine(), "SELECT * FROM users") == "SELECT * FROM users LIMIT 500"


def test_injected_limit_uses_the_configured_default():
    engine = make_engine(default_row_limit=25, max_row_limit=100)
    assert top_level_limit(rewrite(engine, "SELECT * FROM users")) == 25


def test_injection_preserves_the_rest_of_the_query():
    sql = "SELECT id, name FROM users WHERE id > 3 GROUP BY id, name HAVING count(*) > 1 ORDER BY id DESC"
    rewritten = rewrite(make_engine(), sql)
    assert top_level_limit(rewritten) == 500
    # Everything before the LIMIT must survive the deparse round trip.
    assert rewritten == RawStream()(pglast.parse_sql(sql + " LIMIT 500"))


def test_limit_all_is_replaced_because_it_means_unbounded():
    assert rewrite(make_engine(), "SELECT * FROM users LIMIT ALL") == "SELECT * FROM users LIMIT 500"


def test_offset_is_preserved_when_a_limit_is_injected():
    rewritten = rewrite(make_engine(), "SELECT * FROM users OFFSET 20")
    assert rewritten == "SELECT * FROM users LIMIT 500 OFFSET 20"


# --- LIMIT clamping -------------------------------------------------------


def test_limit_over_the_maximum_is_clamped():
    assert rewrite(make_engine(), "SELECT * FROM users LIMIT 99999") == "SELECT * FROM users LIMIT 5000"


@pytest.mark.parametrize("limit", [0, 1, 10, 4999, 5000])
def test_limit_within_the_maximum_is_left_exactly_as_is(limit):
    engine = make_engine()
    sql = f"SELECT * FROM users LIMIT {limit}"
    assert mutated(engine, sql) is False
    assert rewrite(engine, sql) == sql


def test_fetch_first_n_rows_only_is_treated_as_a_limit():
    engine = make_engine()
    assert mutated(engine, "SELECT * FROM users FETCH FIRST 5 ROWS ONLY") is False
    assert top_level_limit(rewrite(engine, "SELECT * FROM users FETCH FIRST 99999 ROWS ONLY")) == 5000


# --- LIMIT shapes that cannot be statically bounded -----------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM users LIMIT $1",
        "SELECT * FROM users LIMIT (SELECT max(id) FROM orders)",
        "SELECT * FROM users LIMIT 10.0",
        "SELECT * FROM users LIMIT current_setting('x')::int",
    ],
)
def test_non_literal_limit_is_rejected(sql):
    """A limit we cannot read statically could be unbounded, so refuse it."""
    with pytest.raises(PolicyViolation) as exc_info:
        rewrite(make_engine(), sql)

    message = str(exc_info.value)
    assert "not a plain integer literal" in message
    assert "5000" in message  # names the cap
    assert "LIMIT 500" in message  # ...and shows a limit that would work


def test_with_ties_is_rejected_because_it_is_unbounded():
    """`FETCH FIRST 1 ROW WITH TIES` can return the whole table."""
    with pytest.raises(PolicyViolation) as exc_info:
        rewrite(make_engine(), "SELECT * FROM users ORDER BY 1 FETCH FIRST 1 ROW WITH TIES")

    message = str(exc_info.value)
    assert "WITH TIES" in message
    assert "ROWS ONLY" in message  # points at the fix


# --- only the outermost SELECT is touched ---------------------------------


def test_set_operation_gets_a_single_top_level_limit():
    rewritten = rewrite(make_engine(), "SELECT id FROM users UNION SELECT id FROM orders")
    assert rewritten == "SELECT id FROM users UNION SELECT id FROM orders LIMIT 500"
    assert rewritten.count("LIMIT") == 1


def test_set_operation_with_an_existing_top_level_limit_is_clamped_once():
    rewritten = rewrite(make_engine(), "SELECT id FROM users UNION ALL SELECT id FROM orders LIMIT 99999")
    assert rewritten == "SELECT id FROM users UNION ALL SELECT id FROM orders LIMIT 5000"


def test_set_operation_arms_are_not_given_their_own_limits():
    """A LIMIT inside an arm would change which rows the union computes."""
    sql = "(SELECT id FROM users LIMIT 3) UNION SELECT id FROM orders"
    rewritten = rewrite(make_engine(), sql)
    # The arm keeps its own LIMIT 3 and the union as a whole gains LIMIT 500.
    assert rewritten == "(SELECT id FROM users LIMIT 3) UNION SELECT id FROM orders LIMIT 500"


def test_subquery_in_from_is_not_given_a_limit():
    rewritten = rewrite(make_engine(), "SELECT * FROM (SELECT * FROM users) s")
    assert rewritten.count("LIMIT") == 1
    assert rewritten.endswith("LIMIT 500")


def test_subquery_in_where_is_not_given_a_limit():
    rewritten = rewrite(make_engine(), "SELECT * FROM users WHERE id IN (SELECT user_id FROM orders)")
    assert rewritten.count("LIMIT") == 1
    assert rewritten.endswith("LIMIT 500")


def test_cte_body_is_not_given_a_limit():
    rewritten = rewrite(make_engine(), "WITH c AS (SELECT * FROM users) SELECT * FROM c")
    assert rewritten == "WITH c AS (SELECT * FROM users) SELECT * FROM c LIMIT 500"


def test_scalar_subquery_in_the_target_list_is_not_given_a_limit():
    rewritten = rewrite(make_engine(), "SELECT (SELECT count(*) FROM orders) FROM users")
    assert rewritten.count("LIMIT") == 1


# --- statements that are not SELECTs --------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "EXPLAIN SELECT * FROM users",
        "SHOW work_mem",
        "ANALYZE users",
    ],
)
def test_non_select_statements_are_left_alone(sql):
    engine = make_engine()
    assert mutated(engine, sql) is False


def test_declare_cursor_is_refused_while_row_limits_are_enforced():
    """A cursor's rows arrive through FETCH, which no injected LIMIT can bound."""
    with pytest.raises(PolicyViolation) as exc_info:
        mutated(make_engine(), "DECLARE c CURSOR FOR SELECT * FROM users")

    message = str(exc_info.value)
    assert "Declaring a cursor is not allowed" in message
    assert "FETCH" in message


def test_declare_cursor_is_allowed_when_row_limits_are_off():
    assert mutated(make_engine(enforce_row_limits=False), "DECLARE c CURSOR FOR SELECT * FROM users") is False


def test_explain_body_does_not_get_a_limit():
    """EXPLAIN returns a plan, not rows; injecting a LIMIT would change the plan."""
    assert rewrite(make_engine(), "EXPLAIN SELECT * FROM users") == "EXPLAIN SELECT * FROM users"


# --- enablement -----------------------------------------------------------


def test_row_limits_are_off_unless_the_policy_opts_in():
    """The same driver serves the server's own analysis tools; do not truncate them."""
    engine = make_engine(enforce_row_limits=False)
    assert mutated(engine, "SELECT * FROM users") is False
    assert rewrite(engine, "SELECT * FROM users LIMIT 99999") == "SELECT * FROM users LIMIT 99999"
    # Not even the unbounded shapes are rejected when enforcement is off.
    assert rewrite(engine, "SELECT * FROM users LIMIT $1") == "SELECT * FROM users LIMIT $1"


def test_enforce_row_limits_defaults_to_on():
    """Only agent SQL is rewritten, so enforcing by default truncates nothing internal."""
    policy = DatabasePolicy(connection_url="postgresql://user@localhost/db")
    assert policy.enforce_row_limits is True


def test_every_statement_of_a_multi_statement_query_is_limited():
    rewritten = rewrite(make_engine(), "SELECT * FROM users; SELECT * FROM orders LIMIT 99999")
    assert rewritten == "SELECT * FROM users LIMIT 500; SELECT * FROM orders LIMIT 5000"


# --- SafeSqlDriver integration --------------------------------------------


def sent_query(mock_driver) -> str:
    return mock_driver.execute_query.await_args.args[0]


@pytest.mark.asyncio
async def test_driver_executes_the_rewritten_sql(mock_sql_driver):
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=make_engine())

    await driver.execute_query("SELECT * FROM users", agent_sql=True)

    assert sent_query(mock_sql_driver) == "/* pgwarden */ SELECT * FROM users LIMIT 500"


@pytest.mark.asyncio
async def test_server_authored_queries_are_never_limited(mock_sql_driver):
    """The default path is the internal one: an analysis tool's scan is not truncated."""
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=make_engine())

    await driver.execute_query("SELECT * FROM users")

    assert sent_query(mock_sql_driver) == "/* pgwarden */ SELECT * FROM users"


@pytest.mark.asyncio
async def test_internal_queries_keep_an_unverifiable_limit(mock_sql_driver):
    """A shape the policy would refuse from an agent is fine from the server itself."""
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=make_engine())

    await driver.execute_query("SELECT * FROM users LIMIT (SELECT 9)")

    assert sent_query(mock_sql_driver) == "/* pgwarden */ SELECT * FROM users LIMIT (SELECT 9)"


@pytest.mark.asyncio
async def test_execute_param_query_takes_the_internal_path(mock_sql_driver):
    """The helper the server's own tools use must not opt into agent rewriting."""
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=make_engine())

    await SafeSqlDriver.execute_param_query(driver, "SELECT * FROM users WHERE id = {}", [7])

    assert sent_query(mock_sql_driver) == "/* pgwarden */ SELECT * FROM users WHERE id = 7"


@pytest.mark.asyncio
async def test_driver_clamps_an_oversized_limit_before_executing(mock_sql_driver):
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=make_engine())

    await driver.execute_query("SELECT * FROM users LIMIT 100000", agent_sql=True)

    assert top_level_limit(sent_query(mock_sql_driver).removeprefix("/* pgwarden */ ")) == 5000


@pytest.mark.asyncio
async def test_driver_sends_the_original_text_when_nothing_is_rewritten(mock_sql_driver):
    """An untouched query keeps its original formatting and comments."""
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=make_engine())
    query = "SELECT  *  FROM users -- keep me\n LIMIT 10"

    await driver.execute_query(query, agent_sql=True)

    assert sent_query(mock_sql_driver) == "/* pgwarden */ " + query


@pytest.mark.asyncio
async def test_driver_without_a_policy_never_rewrites(mock_sql_driver):
    driver = SafeSqlDriver(mock_sql_driver)

    await driver.execute_query("SELECT * FROM users")

    assert sent_query(mock_sql_driver) == "/* pgwarden */ SELECT * FROM users"


@pytest.mark.asyncio
async def test_driver_rejects_an_unverifiable_limit_without_executing(mock_sql_driver):
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=make_engine())

    with pytest.raises(PolicyViolation, match="not a plain integer literal"):
        await driver.execute_query("SELECT * FROM users LIMIT (SELECT 9)", agent_sql=True)

    mock_sql_driver.execute_query.assert_not_awaited()


@pytest.mark.asyncio
async def test_driver_still_rejects_denied_tables_before_rewriting(mock_sql_driver):
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=make_engine())

    with pytest.raises(PolicyViolation, match="secrets"):
        await driver.execute_query("SELECT * FROM secrets")

    mock_sql_driver.execute_query.assert_not_awaited()


# --- required predicates: accepted predicate shapes --------------------------


def filtered_engine(**overrides) -> PolicyEngine:
    """users requires a user_id predicate; orders has no requirements."""
    tables = {"users": TablePolicy(require_predicate_on=["user_id"]), "orders": TablePolicy()}
    return make_engine(tables=tables, **overrides)


@pytest.mark.parametrize(
    "where",
    [
        "user_id = 5",
        "5 = user_id",
        "user_id = 'abc'",
        "user_id = 'abc'::text",
        "user_id = $1",
        "user_id IN (1, 2, 3)",
        "user_id = ANY(ARRAY[1, 2])",
        "user_id = ANY($1)",
        "user_id = ALL(ARRAY[1])",
        "user_id = 5 AND created_at > now()",
        "created_at > now() AND user_id = 5",
        "a = 1 AND (b = 2 AND user_id = 5)",
    ],
)
def test_accepted_required_predicate_predicates(where):
    check(filtered_engine(), f"SELECT * FROM users WHERE {where}")


def test_table_qualified_predicate_is_accepted():
    check(filtered_engine(), "SELECT * FROM users WHERE users.user_id = 5")


def test_alias_qualified_predicate_is_accepted():
    check(filtered_engine(), "SELECT * FROM users u WHERE u.user_id = 5")


def test_schema_qualified_predicate_is_accepted():
    check(filtered_engine(), "SELECT * FROM public.users WHERE public.users.user_id = 5")


def test_identifier_case_does_not_matter():
    check(filtered_engine(), "SELECT * FROM Users U WHERE U.USER_ID = 5")


def test_table_without_require_predicate_on_needs_no_predicate():
    check(filtered_engine(), "SELECT * FROM orders")


def test_multiple_required_columns_must_all_be_present():
    engine = make_engine(tables={"users": TablePolicy(require_predicate_on=["tenant_id", "user_id"])})
    check(engine, "SELECT * FROM users WHERE tenant_id = 1 AND user_id = 2")
    with pytest.raises(PolicyViolation, match="user_id"):
        check(engine, "SELECT * FROM users WHERE tenant_id = 1")


def test_schema_qualified_table_policy_is_honored():
    engine = make_engine(
        allowed_schemas=["public", "reporting"],
        tables={"reporting.revenue": TablePolicy(require_predicate_on=["tenant_id"])},
    )
    check(engine, "SELECT * FROM reporting.revenue WHERE tenant_id = 1")
    with pytest.raises(PolicyViolation, match=r"reporting\.revenue"):
        check(engine, "SELECT * FROM reporting.revenue")


# --- required predicates: rejected shapes ------------------------------------


def test_missing_filter_is_rejected_with_an_actionable_message():
    with pytest.raises(PolicyViolation) as exc_info:
        check(filtered_engine(), "SELECT * FROM users")

    message = str(exc_info.value)
    assert "public.users" in message  # names the table
    assert "user_id" in message  # names the column
    assert "main" in message  # names the database
    assert "require_predicate_on" in message  # names the setting
    assert "users.user_id = <value>" in message  # shows a predicate that works


def test_violation_message_uses_the_alias_the_query_chose():
    with pytest.raises(PolicyViolation, match=r"'u\.user_id = <value>'"):
        check(filtered_engine(), "SELECT * FROM users u WHERE created_at > now()")


def test_required_predicate_violation_is_a_value_error():
    with pytest.raises(ValueError):
        check(filtered_engine(), "SELECT * FROM users")


@pytest.mark.parametrize(
    "where",
    [
        "user_id IS NULL",  # selects exactly the unconstrained rows
        "user_id > 5",  # a range is not a required-predicate predicate
        "user_id <> 5",
        "user_id NOT IN (1, 2)",
        "user_id <> ANY(ARRAY[1])",
        "user_id::text LIKE '5%'",
        "other_column = 5",
        # A presence test bounds nothing: on a NOT NULL column it is every row.
        "user_id IS NOT NULL",
        # Neither does a subquery the same caller writes.
        "user_id IN (SELECT id FROM orders)",
        "user_id = ANY(SELECT id FROM orders)",
        # Nor a value only the database can compute.
        "user_id = (SELECT max(id) FROM orders)",
        "user_id = current_setting('app.tenant')",
        "user_id = other_column",
    ],
)
def test_non_constraining_predicates_are_rejected(where):
    with pytest.raises(PolicyViolation, match="user_id"):
        check(filtered_engine(), f"SELECT * FROM users WHERE {where}")


def test_the_violation_message_no_longer_suggests_is_not_null():
    """The old message told the agent to write the predicate that does not work."""
    with pytest.raises(PolicyViolation) as exc_info:
        check(filtered_engine(), "SELECT * FROM users")

    message = str(exc_info.value)
    assert "users.user_id = <value>" in message
    assert "IS NOT NULL' and 'users.user_id IS NULL' both leave the rows unbounded" in message


@pytest.mark.parametrize(
    "where",
    [
        "user_id = 5 OR true",
        "user_id = 5 OR name = 'bob'",
        "a = 1 AND (user_id = 5 OR b = 2)",
        "NOT (user_id = 5)",
        "NOT (user_id IS NOT NULL)",
    ],
)
def test_predicates_that_are_not_and_reachable_are_rejected(where):
    """Only conjuncts that must hold for every row can vouch for a filter."""
    with pytest.raises(PolicyViolation, match="user_id"):
        check(filtered_engine(), f"SELECT * FROM users WHERE {where}")


def test_is_null_message_calls_out_that_it_does_not_count():
    with pytest.raises(PolicyViolation, match="IS NULL"):
        check(filtered_engine(), "SELECT * FROM users WHERE user_id IS NULL")


# --- required predicates: scoping --------------------------------------------


def test_subquery_predicate_does_not_satisfy_the_outer_query():
    with pytest.raises(PolicyViolation, match="user_id"):
        check(filtered_engine(), "SELECT * FROM users WHERE id IN (SELECT user_id FROM orders WHERE user_id = 5)")


def test_outer_predicate_does_not_satisfy_a_subquery():
    engine = filtered_engine()
    # `orders` has no requirement, `users` in the subquery does.
    with pytest.raises(PolicyViolation, match="user_id"):
        check(engine, "SELECT * FROM orders WHERE user_id = 5 AND id IN (SELECT id FROM users)")
    # ...and the subquery can satisfy it itself.
    check(engine, "SELECT * FROM orders WHERE id IN (SELECT id FROM users WHERE user_id = 5)")


def test_subquery_in_from_is_its_own_scope():
    engine = filtered_engine()
    check(engine, "SELECT * FROM (SELECT * FROM users WHERE user_id = 5) s")
    with pytest.raises(PolicyViolation, match="user_id"):
        check(engine, "SELECT * FROM (SELECT * FROM users) s WHERE s.user_id = 5")


def test_cte_body_is_its_own_scope():
    engine = filtered_engine()
    check(engine, "WITH c AS (SELECT * FROM users WHERE user_id = 5) SELECT * FROM c")
    with pytest.raises(PolicyViolation, match="user_id"):
        check(engine, "WITH c AS (SELECT * FROM users) SELECT * FROM c WHERE user_id = 5")


def test_a_cte_named_like_a_governed_table_needs_no_filter():
    engine = filtered_engine()
    check(engine, "WITH users AS (SELECT 1 AS user_id) SELECT * FROM users")


def test_every_arm_of_a_set_operation_is_checked():
    engine = filtered_engine()
    check(engine, "SELECT * FROM users WHERE user_id = 1 UNION SELECT * FROM users WHERE user_id = 2")
    with pytest.raises(PolicyViolation, match="user_id"):
        check(engine, "SELECT * FROM users WHERE user_id = 1 UNION SELECT * FROM users")


def test_each_occurrence_of_a_self_join_needs_its_own_filter():
    engine = filtered_engine()
    check(engine, "SELECT * FROM users u1, users u2 WHERE u1.user_id = 1 AND u2.user_id = 2")
    with pytest.raises(PolicyViolation, match="user_id"):
        check(engine, "SELECT * FROM users u1, users u2 WHERE u1.user_id = 1")


# --- required predicates: joins ----------------------------------------------


def test_inner_join_where_predicate_satisfies_the_requirement():
    check(filtered_engine(), "SELECT * FROM orders o JOIN users u ON o.user_id = u.id WHERE u.user_id = 5")


def test_inner_join_on_clause_can_carry_the_predicate():
    check(filtered_engine(), "SELECT * FROM orders o JOIN users u ON o.id = u.id AND u.user_id = 5")


def test_join_without_a_predicate_on_the_governed_table_is_rejected():
    with pytest.raises(PolicyViolation, match="user_id"):
        check(filtered_engine(), "SELECT * FROM orders o JOIN users u ON o.user_id = u.id")


def test_outer_join_on_clause_does_not_satisfy_the_requirement():
    """A LEFT JOIN null-extends non-matching rows instead of dropping them."""
    with pytest.raises(PolicyViolation, match="user_id"):
        check(filtered_engine(), "SELECT * FROM orders o LEFT JOIN users u ON u.user_id = 5")


def test_both_joined_tables_are_checked():
    engine = make_engine(
        tables={
            "users": TablePolicy(require_predicate_on=["user_id"]),
            "orders": TablePolicy(require_predicate_on=["user_id"]),
        }
    )
    check(engine, "SELECT * FROM orders o JOIN users u ON o.id = u.id WHERE o.user_id = 1 AND u.user_id = 1")
    with pytest.raises(PolicyViolation, match=r"public\.orders"):
        check(engine, "SELECT * FROM orders o JOIN users u ON o.id = u.id WHERE u.user_id = 1")


def test_equated_columns_propagate_a_constraint():
    """`o.user_id = u.user_id AND o.user_id = 7` also pins u.user_id."""
    engine = filtered_engine()
    check(engine, "SELECT * FROM orders o JOIN users u ON o.user_id = u.user_id WHERE o.user_id = 7")


def test_an_equijoin_alone_constrains_nothing():
    with pytest.raises(PolicyViolation, match="user_id"):
        check(filtered_engine(), "SELECT * FROM orders o JOIN users u ON o.user_id = u.user_id")


# --- required predicates: unqualified references -----------------------------


def test_unqualified_predicate_is_accepted_when_there_is_one_from_item():
    check(filtered_engine(), "SELECT * FROM users WHERE user_id = 5")


def test_unqualified_predicate_is_rejected_when_it_could_belong_to_another_table():
    """Without a column catalog the policy cannot tell which table it binds to."""
    with pytest.raises(PolicyViolation) as exc_info:
        check(filtered_engine(), "SELECT * FROM users, orders WHERE user_id = 5")

    message = str(exc_info.value)
    assert "unqualified" in message.lower()
    assert "users.user_id" in message  # tells the caller how to fix it


def test_alias_must_be_used_once_one_is_declared():
    """Postgres itself rejects `users.user_id` when the table is aliased `u`."""
    with pytest.raises(PolicyViolation, match="user_id"):
        check(filtered_engine(), "SELECT * FROM users AS u WHERE users.user_id = 5")


# --- the two guardrails compose -------------------------------------------


@pytest.mark.asyncio
async def test_require_predicate_on_and_row_limits_apply_together(mock_sql_driver):
    driver = SafeSqlDriver(mock_sql_driver, policy_engine=filtered_engine())

    with pytest.raises(PolicyViolation, match="user_id"):
        await driver.execute_query("SELECT * FROM users")
    mock_sql_driver.execute_query.assert_not_awaited()

    await driver.execute_query("SELECT * FROM users WHERE user_id = 5", agent_sql=True)
    assert sent_query(mock_sql_driver) == "/* pgwarden */ SELECT * FROM users WHERE user_id = 5 LIMIT 500"
