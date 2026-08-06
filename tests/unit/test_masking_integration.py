"""Phase 5b: masking wired into the execution path.

Covers the two things Phase 5a could not: resolving each *output* column of a
result set back to the ``schema.table.column`` it came from, and applying the
bound maskers to the rows that come back - for agent-supplied SQL only.
"""

from __future__ import annotations

import textwrap
from typing import Any
from unittest.mock import AsyncMock
from unittest.mock import Mock

import pglast
import pytest

from pgwarden_mcp.policy import DatabasePolicy
from pgwarden_mcp.policy import MaskRule
from pgwarden_mcp.policy import PolicyConfigError
from pgwarden_mcp.policy import PolicyEngine
from pgwarden_mcp.policy import PolicyViolation
from pgwarden_mcp.policy import TablePolicy
from pgwarden_mcp.policy import load_policy_config
from pgwarden_mcp.policy.masking import MASK_SALT_ENV_VAR
from pgwarden_mcp.sql import SafeSqlDriver
from pgwarden_mcp.sql import SqlDriver

SALT = "unit-test-salt-0123456789"


def make_engine(**overrides) -> PolicyEngine:
    """users masks email + ssn, accounts masks email, orders masks nothing."""
    kwargs: dict[str, Any] = {
        "connection_url": "postgresql://user@localhost/db",
        "allowed_schemas": ["public"],
        "tables": {
            "users": TablePolicy(mask={"email": MaskRule(strategy="email"), "ssn": MaskRule(strategy="redact")}),
            "accounts": TablePolicy(mask={"email": MaskRule(strategy="redact")}),
            "orders": TablePolicy(),
        },
        "mask_salt": SALT,
    }
    kwargs.update(overrides)
    return PolicyEngine(DatabasePolicy(**kwargs), alias="main")


def plan(sql: str, engine: PolicyEngine | None = None) -> dict[str, Any]:
    """Merge the mask plans of every statement in `sql`."""
    engine = engine or make_engine()
    merged: dict[str, Any] = {}
    for stmt in pglast.parse_sql(sql):
        merged.update(engine.build_mask_plan(stmt))
    return merged


def masked_columns(sql: str, engine: PolicyEngine | None = None) -> list[str]:
    """The output column names `sql` would have masked, sorted."""
    return sorted(plan(sql, engine))


def rejects(sql: str, engine: PolicyEngine | None = None) -> str:
    """Assert `sql` is refused and return the violation message."""
    with pytest.raises(PolicyViolation) as exc_info:
        plan(sql, engine)
    return str(exc_info.value)


def driver_for(rows: list[dict[str, Any]], engine: PolicyEngine | None = None) -> tuple[SafeSqlDriver, Mock]:
    """A SafeSqlDriver whose underlying driver returns `rows`."""
    inner = Mock(spec=SqlDriver)
    inner.execute_query = AsyncMock(return_value=[SqlDriver.RowResult(cells=dict(row)) for row in rows])
    return SafeSqlDriver(inner, policy_engine=engine or make_engine()), inner


async def run(sql: str, rows: list[dict[str, Any]], engine: PolicyEngine | None = None, **kwargs) -> list[dict[str, Any]]:
    """Execute `sql` against canned `rows` and return the cells that come back."""
    driver, _inner = driver_for(rows, engine)
    result = await driver.execute_query(sql, **kwargs)
    return [row.cells for row in result or ()]


# --- provenance: direct, qualified, aliased -------------------------------


def test_direct_column_reference_is_masked():
    assert masked_columns("SELECT email FROM users") == ["email"]


def test_qualified_column_reference_is_masked():
    assert masked_columns("SELECT users.email FROM users") == ["email"]


def test_alias_qualified_column_reference_is_masked():
    assert masked_columns("SELECT u.email FROM users u") == ["email"]


def test_schema_qualified_column_reference_is_masked():
    assert masked_columns("SELECT public.users.email FROM public.users") == ["email"]


def test_output_alias_is_what_the_plan_is_keyed_by():
    """The mask follows the value, but the plan must name the column the row has."""
    assert masked_columns("SELECT u.email AS contact FROM users u") == ["contact"]


def test_quoted_output_alias_is_matched_case_insensitively():
    assert masked_columns('SELECT u.email AS "Contact" FROM users u') == ["contact"]


def test_identifier_case_does_not_matter():
    assert masked_columns("SELECT U.EMAIL FROM USERS U") == ["email"]


def test_unmasked_columns_are_left_alone():
    assert masked_columns("SELECT id, name FROM users") == []


def test_a_table_without_mask_rules_produces_no_plan():
    assert masked_columns("SELECT id, note FROM orders") == []


def test_every_masked_column_of_a_target_list_is_planned():
    assert masked_columns("SELECT id, email, ssn FROM users") == ["email", "ssn"]


def test_a_join_only_masks_the_masked_side():
    assert masked_columns("SELECT o.id, u.email FROM orders o JOIN users u ON u.id = o.user_id") == ["email"]


# --- expressions over masked columns: the important leak ------------------


@pytest.mark.parametrize(
    "expression",
    [
        "upper(email)",
        "lower(email)",
        "email || '!'",
        "substring(ssn, 1, 3)",
        "left(email, 4)",
        "reverse(ssn)",
        "email::text",
        "coalesce(email, 'n/a')",
        "CASE WHEN id > 1 THEN email ELSE 'x' END",
        "concat(email, '-', ssn)",
        "md5(email)",
        "length(email) + 0",
        "regexp_replace(email, 'a', 'b')",
        "row_to_json(u)",
        "to_json(u.*)",
    ],
)
def test_expressions_over_a_masked_column_are_refused(expression):
    """A mask guarantees nothing about a value the query already transformed.

    `reverse(ssn)` masked "hide all but the last 4" would reveal the first four
    digits; `substring(ssn, 1, 3)` hands over three digits before any mask sees
    the value. Returning these unmasked is the single worst failure mode, so
    they are refused rather than masked defensively.
    """
    message = rejects(f"SELECT {expression} FROM users u")
    assert "masks" in message
    assert "public.users." in message


def test_expression_rejection_names_the_output_alias():
    assert "selected as 'x'" in rejects("SELECT upper(email) AS x FROM users")


def test_expression_rejection_suggests_selecting_the_column_directly():
    assert "count()" in rejects("SELECT upper(email) FROM users")


def test_an_expression_over_an_unmasked_column_is_fine():
    assert masked_columns("SELECT upper(name), id * 2 FROM users") == []


def test_an_expression_inside_a_subquery_is_refused_too():
    """The value is materialized in the subquery; it must not get that far."""
    assert "public.users.email" in rejects("SELECT count(*) FROM (SELECT upper(email) AS x FROM users) s")


def test_a_masked_column_in_where_produces_no_plan_but_is_rejected_by_check_statement():
    """build_mask_plan only shapes the *output*; the predicate ban lives in check_statement.

    Filtering on a masked column used to be allowed, which made result
    membership an oracle for the real value. It is now refused - by
    check_columns, which runs before any plan is built.
    """
    assert masked_columns("SELECT id FROM users WHERE email = 'a@b.c'") == []

    with pytest.raises(PolicyViolation) as exc_info:
        for stmt in pglast.parse_sql("SELECT id FROM users WHERE email = 'a@b.c'"):
            make_engine().check_statement(stmt)

    assert "is masked by the policy" in str(exc_info.value)


def test_a_masked_column_in_order_by_is_rejected_by_check_statement():
    assert masked_columns("SELECT id FROM users ORDER BY email") == []

    with pytest.raises(PolicyViolation) as exc_info:
        for stmt in pglast.parse_sql("SELECT id FROM users ORDER BY email"):
            make_engine().check_statement(stmt)

    assert "is masked by the policy" in str(exc_info.value)


# --- aggregates -----------------------------------------------------------


@pytest.mark.parametrize(
    "aggregate",
    ["count(email)", "count(DISTINCT email)", "count(*)", "count(upper(email))", "count(email) OVER ()"],
)
def test_count_over_a_masked_column_is_allowed(aggregate):
    """A row count reveals nothing about the values it counted."""
    assert masked_columns(f"SELECT {aggregate} FROM users") == []


@pytest.mark.parametrize(
    "aggregate",
    [
        # An exact-equality oracle: the count answers the guess.
        "count(*) FILTER (WHERE email = 'ceo@acme.com')",
        # Prefix enumeration, one character at a time.
        "count(CASE WHEN email LIKE 'a%' THEN 1 END)",
        # Binary search: ~30 queries recover an address exactly.
        "count(*) FILTER (WHERE email < 'm')",
        # The same thing behind a window frame.
        "count(*) FILTER (WHERE email = 'x') OVER ()",
        # `CASE <expr> WHEN` puts the comparison in the operand instead.
        "count(CASE email WHEN 'ceo@acme.com' THEN 1 END)",
        # NULLIF is an equality test written as a value.
        "count(nullif(email, 'ceo@acme.com'))",
        # The condition still counts when it is nested inside the argument.
        "count(coalesce(CASE WHEN email > 'm' THEN 1 END, 0))",
    ],
)
def test_a_predicate_over_a_masked_column_inside_count_is_refused(aggregate):
    """count() absorbs the value, but not a comparison that decides the count.

    Every one of these defeats masking outright - including a hash strategy,
    which the value-returning aggregates cannot.
    """
    assert "email" in rejects(f"SELECT {aggregate} FROM users")


def test_count_filter_over_a_masked_column_is_refused_by_check_statement():
    """`FILTER (WHERE ...)` is a predicate slot even though it hangs off a target entry."""
    with pytest.raises(PolicyViolation) as exc_info:
        for stmt in pglast.parse_sql("SELECT count(*) FILTER (WHERE email = 'ceo@acme.com') FROM users"):
            make_engine().check_statement(stmt)

    assert "is masked by the policy" in str(exc_info.value)


def test_count_filter_over_an_unmasked_column_is_still_allowed():
    assert masked_columns("SELECT count(*) FILTER (WHERE id > 5) FROM users") == []


@pytest.mark.parametrize(
    "aggregate",
    ["max(email)", "min(email)", "string_agg(email, ',')", "array_agg(email)", "json_agg(email)"],
)
def test_value_returning_aggregates_over_a_masked_column_are_refused(aggregate):
    assert "public.users.email" in rejects(f"SELECT {aggregate} FROM users")


def test_grouping_by_a_masked_column_still_masks_the_selected_copy():
    """The plan is unchanged - but check_statement refuses the GROUP BY itself."""
    assert masked_columns("SELECT email, count(*) FROM users GROUP BY email") == ["email"]

    with pytest.raises(PolicyViolation):
        for stmt in pglast.parse_sql("SELECT email, count(*) FROM users GROUP BY email"):
            make_engine().check_statement(stmt)


# --- SELECT * on a masked table -------------------------------------------


def test_star_over_a_masked_table_masks_by_source_column_name():
    """A wildcard cannot rename anything, so the source names are the output names."""
    assert masked_columns("SELECT * FROM users") == ["email", "ssn"]


def test_relation_qualified_star_is_masked():
    assert masked_columns("SELECT u.* FROM users u") == ["email", "ssn"]


def test_star_over_a_join_masks_every_masked_side():
    sql = "SELECT * FROM users u JOIN orders o ON o.user_id = u.id"
    assert masked_columns(sql) == ["email", "ssn"]


def test_star_over_an_unmasked_table_plans_nothing():
    assert masked_columns("SELECT * FROM orders") == []


def test_star_survives_a_nested_subquery():
    assert masked_columns("SELECT * FROM (SELECT * FROM users) s") == ["email", "ssn"]


def test_a_whole_row_reference_is_refused():
    """A composite value has no output column a per-column masker could reach."""
    message = rejects("SELECT u FROM users u")
    assert "composite" in message
    assert "public.users.email" in message


# --- subqueries and CTEs --------------------------------------------------


def test_a_subquery_surfacing_a_masked_column_under_a_new_name():
    assert masked_columns("SELECT contact FROM (SELECT email AS contact FROM users) s") == ["contact"]


def test_a_star_over_a_renaming_subquery():
    assert masked_columns("SELECT s.* FROM (SELECT email AS contact FROM users) s") == ["contact"]


def test_a_subquery_column_alias_list_renames_the_masked_column():
    assert masked_columns("SELECT s.x FROM (SELECT email FROM users) s(x)") == ["x"]


def test_a_subquery_that_drops_the_masked_column_plans_nothing():
    assert masked_columns("SELECT s.id FROM (SELECT id, email FROM users) s") == []


def test_a_cte_surfacing_a_masked_column():
    assert masked_columns("WITH c AS (SELECT email FROM users) SELECT email FROM c") == ["email"]


def test_a_cte_renaming_a_masked_column():
    assert masked_columns("WITH c AS (SELECT email AS e FROM users) SELECT c.e FROM c") == ["e"]


def test_a_cte_renamed_again_by_the_outer_query():
    sql = "WITH c AS (SELECT email AS e FROM users) SELECT c.e AS final FROM c"
    assert masked_columns(sql) == ["final"]


def test_a_star_over_a_cte_is_masked():
    assert masked_columns("WITH c AS (SELECT id, email FROM users) SELECT * FROM c") == ["email"]


def test_a_cte_column_alias_list_over_a_star_is_refused():
    """Positions are unknown behind a `*`, so the rename cannot be followed."""
    message = rejects("WITH c(x, y) AS (SELECT * FROM users) SELECT x FROM c")
    assert "renames its output columns" in message
    assert "email" in message


def test_a_recursive_cte_carries_the_mask_from_its_base_term():
    sql = """
        WITH RECURSIVE c AS (
            SELECT id, email FROM users
            UNION ALL
            SELECT c.id, c.email FROM c WHERE c.id > 0
        )
        SELECT email FROM c
    """
    assert masked_columns(sql) == ["email"]


def test_a_lateral_subquery_cannot_launder_a_masked_column():
    """The LATERAL body reads u.email from the table joined beside it."""
    assert masked_columns("SELECT s.e FROM users u, LATERAL (SELECT u.email AS e) s") == ["e"]


def test_a_scalar_subquery_in_the_target_list_is_refused():
    assert "(subquery).email" in rejects("SELECT (SELECT email FROM users LIMIT 1) AS e FROM orders")


# --- UNION arms -----------------------------------------------------------


def test_a_masked_left_arm_masks_the_union():
    assert masked_columns("SELECT email FROM users UNION SELECT note FROM orders") == ["email"]


def test_a_masked_right_arm_masks_the_union_under_the_left_arms_name():
    """Postgres names the output after the left arm; the right arm's rows land there too."""
    assert masked_columns("SELECT note FROM orders UNION SELECT email FROM users") == ["note"]


def test_union_masks_positionally_not_by_name():
    sql = "SELECT id, note FROM orders UNION ALL SELECT id, email FROM users"
    assert masked_columns(sql) == ["note"]


@pytest.mark.parametrize("operator", ["UNION", "UNION ALL", "INTERSECT", "EXCEPT"])
def test_every_set_operator_merges_masks(operator):
    assert masked_columns(f"SELECT note FROM orders {operator} SELECT email FROM users") == ["note"]


def test_a_union_of_two_unmasked_arms_plans_nothing():
    assert masked_columns("SELECT id FROM orders UNION SELECT id FROM users") == []


def test_a_union_inside_a_cte_still_surfaces_the_mask():
    sql = """
        WITH c AS (SELECT note AS v FROM orders UNION ALL SELECT email FROM users)
        SELECT v FROM c
    """
    assert masked_columns(sql) == ["v"]


# --- ambiguity ------------------------------------------------------------


def test_two_masked_sources_for_one_bare_name_are_refused():
    message = rejects("SELECT email FROM users u JOIN accounts a ON a.id = u.id")
    assert "public.users.email" in message
    assert "public.accounts.email" in message
    assert "Qualify it" in message


def test_qualifying_the_ambiguous_column_resolves_it():
    assert masked_columns("SELECT u.email FROM users u JOIN accounts a ON a.id = u.id") == ["email"]


def test_one_masked_source_beside_an_unmasked_table_masks_defensively():
    """orders has no `email`, so the bare name is users.email - and masking it is safe."""
    assert masked_columns("SELECT email FROM users u JOIN orders o ON o.user_id = u.id") == ["email"]


def test_the_same_table_joined_to_itself_is_not_ambiguous():
    assert masked_columns("SELECT email FROM users a JOIN users b ON a.id = b.id") == ["email"]


# --- cursors --------------------------------------------------------------


def test_a_cursor_over_a_masked_column_is_refused():
    """A later FETCH returns rows this layer never gets to attribute to a table."""
    message = rejects("DECLARE c CURSOR FOR SELECT email FROM users")
    assert "cursor" in message


def test_a_cursor_over_unmasked_columns_is_allowed():
    assert masked_columns("DECLARE c CURSOR FOR SELECT id FROM users") == []


def test_explain_has_no_rows_to_mask():
    assert masked_columns("EXPLAIN SELECT email FROM users") == []


# --- applying the plan to rows --------------------------------------------


@pytest.mark.asyncio
async def test_agent_sql_gets_masked_values_back():
    cells = await run(
        "SELECT id, email FROM users",
        [{"id": 1, "email": "ajay.ranwa@gokiwi.in"}],
        agent_sql=True,
    )
    assert cells == [{"id": 1, "email": "aj********@gokiwi.in"}]


@pytest.mark.asyncio
async def test_every_row_is_masked_not_just_the_first():
    rows = [{"email": f"user{n}@example.com"} for n in range(5)]
    cells = await run("SELECT email FROM users", rows, agent_sql=True)
    assert [row["email"] for row in cells] == ["us***@example.com"] * 5


@pytest.mark.asyncio
async def test_null_stays_null():
    cells = await run("SELECT email FROM users", [{"email": None}], agent_sql=True)
    assert cells == [{"email": None}]


@pytest.mark.asyncio
async def test_the_alias_is_the_key_that_gets_masked():
    cells = await run(
        "SELECT u.email AS contact FROM users u",
        [{"contact": "ajay@gokiwi.in"}],
        agent_sql=True,
    )
    assert cells == [{"contact": "aj**@gokiwi.in"}]


@pytest.mark.asyncio
async def test_a_quoted_alias_is_matched_case_insensitively():
    cells = await run(
        'SELECT u.email AS "Contact" FROM users u',
        [{"Contact": "ajay@gokiwi.in"}],
        agent_sql=True,
    )
    assert cells == [{"Contact": "aj**@gokiwi.in"}]


@pytest.mark.asyncio
async def test_a_star_masks_only_the_masked_columns_of_the_returned_row():
    cells = await run(
        "SELECT * FROM users",
        [{"id": 1, "name": "Ajay", "email": "ajay@gokiwi.in", "ssn": "123-45-6789"}],
        agent_sql=True,
    )
    assert cells == [{"id": 1, "name": "Ajay", "email": "aj**@gokiwi.in", "ssn": "***REDACTED***"}]


@pytest.mark.asyncio
async def test_a_column_the_plan_does_not_name_is_untouched():
    cells = await run("SELECT id, name FROM users", [{"id": 1, "name": "Ajay"}], agent_sql=True)
    assert cells == [{"id": 1, "name": "Ajay"}]


@pytest.mark.asyncio
async def test_no_rows_is_handled():
    driver, inner = driver_for([])
    inner.execute_query = AsyncMock(return_value=None)
    assert await driver.execute_query("SELECT email FROM users", agent_sql=True) is None


# --- internal versus agent SQL --------------------------------------------


@pytest.mark.asyncio
async def test_internal_queries_come_back_unmasked():
    """Server-authored SQL feeds the analysis tools; masking it would corrupt them."""
    cells = await run("SELECT id, email FROM users", [{"id": 1, "email": "ajay@gokiwi.in"}])
    assert cells == [{"id": 1, "email": "ajay@gokiwi.in"}]


@pytest.mark.asyncio
async def test_internal_queries_are_not_limited():
    driver, inner = driver_for([])
    await driver.execute_query("SELECT email FROM users")
    assert inner.execute_query.await_args.args[0] == "/* pgwarden */ SELECT email FROM users"


@pytest.mark.asyncio
async def test_agent_queries_are_masked_and_limited():
    driver, inner = driver_for([{"email": "ajay@gokiwi.in"}])
    rows = await driver.execute_query("SELECT email FROM users", agent_sql=True)
    assert inner.execute_query.await_args.args[0] == "/* pgwarden */ SELECT email FROM users LIMIT 500"
    assert rows is not None
    assert rows[0].cells == {"email": "aj**@gokiwi.in"}


@pytest.mark.asyncio
async def test_internal_queries_skip_the_provenance_rejections_too():
    """An analysis tool may legitimately aggregate over a masked column."""
    driver, inner = driver_for([{"max": "z@z.z"}])
    await driver.execute_query("SELECT max(email) FROM users")
    inner.execute_query.assert_awaited_once()


@pytest.mark.asyncio
async def test_agent_sql_defaults_to_off():
    """The unsafe behavior must be the one a caller has to ask for by name."""
    driver, inner = driver_for([{"email": "ajay@gokiwi.in"}])
    rows = await driver.execute_query("SELECT email FROM users")
    assert rows is not None
    assert rows[0].cells == {"email": "ajay@gokiwi.in"}
    assert inner.execute_query.await_args.args[0] == "/* pgwarden */ SELECT email FROM users"


@pytest.mark.asyncio
async def test_execute_param_query_is_an_internal_caller():
    driver, inner = driver_for([{"email": "ajay@gokiwi.in"}])
    rows = await SafeSqlDriver.execute_param_query(driver, "SELECT email FROM users WHERE id = {}", [1])
    assert rows is not None
    assert rows[0].cells == {"email": "ajay@gokiwi.in"}


@pytest.mark.asyncio
async def test_a_driver_without_a_policy_engine_masks_nothing():
    inner = Mock(spec=SqlDriver)
    inner.execute_query = AsyncMock(return_value=[SqlDriver.RowResult(cells={"email": "ajay@gokiwi.in"})])
    driver = SafeSqlDriver(inner)

    rows = await driver.execute_query("SELECT email FROM users", agent_sql=True)

    assert rows is not None
    assert rows[0].cells == {"email": "ajay@gokiwi.in"}


@pytest.mark.asyncio
async def test_an_engine_with_no_mask_rules_short_circuits():
    engine = make_engine(tables={"users": TablePolicy()})
    cells = await run("SELECT email FROM users", [{"email": "ajay@gokiwi.in"}], engine, agent_sql=True)
    assert cells == [{"email": "ajay@gokiwi.in"}]


@pytest.mark.asyncio
async def test_a_multi_statement_agent_query_is_refused():
    """Masking no longer has to guess which statement's rows come back.

    Merging every statement's plan was the conservative answer while
    multi-statement agent SQL was accepted. It is now refused outright: a second
    statement is also a second *execution*, and psycopg returns only the last
    one's rows. See tests/unit/test_agent_sql_invariant.py.
    """
    with pytest.raises(ValueError, match=r"(?i)one statement"):
        await run("SELECT id FROM orders; SELECT email FROM users", [{"email": "ajay@gokiwi.in"}], agent_sql=True)


# --- salt plumbing --------------------------------------------------------


def hashing_engine(**overrides) -> PolicyEngine:
    tables = {"users": TablePolicy(mask={"ssn": MaskRule(strategy="hash", params={"length": 16})})}
    return make_engine(tables=tables, **overrides)


@pytest.mark.asyncio
async def test_the_policys_mask_salt_reaches_the_hash_strategy():
    cells = await run("SELECT ssn FROM users", [{"ssn": "123-45-6789"}], hashing_engine(), agent_sql=True)
    digest = cells[0]["ssn"]
    assert digest != "123-45-6789"
    assert len(digest) == 16


@pytest.mark.asyncio
async def test_a_different_salt_produces_a_different_digest():
    rows = [{"ssn": "123-45-6789"}]
    one = await run("SELECT ssn FROM users", rows, hashing_engine(), agent_sql=True)
    two = await run("SELECT ssn FROM users", rows, hashing_engine(mask_salt="a-completely-different-salt"), agent_sql=True)
    assert one[0]["ssn"] != two[0]["ssn"]


@pytest.mark.asyncio
async def test_hashing_is_stable_across_rows_so_group_by_still_works():
    rows = [{"ssn": "123-45-6789"}, {"ssn": "999-99-9999"}, {"ssn": "123-45-6789"}]
    cells = await run("SELECT ssn FROM users", rows, hashing_engine(), agent_sql=True)
    assert cells[0]["ssn"] == cells[2]["ssn"]
    assert cells[0]["ssn"] != cells[1]["ssn"]


@pytest.mark.asyncio
async def test_the_env_salt_is_used_when_the_policy_does_not_set_one(monkeypatch):
    monkeypatch.setenv(MASK_SALT_ENV_VAR, "salt-from-the-environment")
    cells = await run("SELECT ssn FROM users", [{"ssn": "123-45-6789"}], hashing_engine(mask_salt=None), agent_sql=True)
    assert cells[0]["ssn"] != "123-45-6789"


@pytest.mark.asyncio
async def test_a_hash_rule_with_no_salt_anywhere_fails_the_query_rather_than_leaking(monkeypatch):
    monkeypatch.delenv(MASK_SALT_ENV_VAR, raising=False)
    driver, inner = driver_for([{"ssn": "123-45-6789"}], hashing_engine(mask_salt=None))

    with pytest.raises(PolicyConfigError, match="requires a salt"):
        await driver.execute_query("SELECT ssn FROM users", agent_sql=True)

    inner.execute_query.assert_not_awaited()


def test_maskers_are_bound_once_per_table_not_once_per_query():
    """Binding per row would re-validate the rule for every cell of a large scan."""
    engine = make_engine()
    first = plan("SELECT email FROM users", engine)["email"]
    second = plan("SELECT u.email FROM users u", engine)["email"]
    assert first is second


# --- loader-time validation -----------------------------------------------


def write_config(tmp_path, body: str):
    path = tmp_path / "policy.yaml"
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    return path


HASH_CONFIG = """
    databases:
      main:
        connection_url: "postgresql://user@localhost/main"
        {salt}
        tables:
          users:
            mask:
              ssn:
                strategy: hash
"""


def test_a_hash_rule_without_a_salt_fails_at_config_load(tmp_path, monkeypatch):
    """Bad masking config must stop the server, not surface mid-query."""
    monkeypatch.delenv(MASK_SALT_ENV_VAR, raising=False)

    with pytest.raises(PolicyConfigError) as exc_info:
        load_policy_config(write_config(tmp_path, HASH_CONFIG.format(salt="")), env={})

    message = str(exc_info.value)
    assert "requires a salt" in message
    assert "'ssn'" in message  # names the column
    assert "'users'" in message  # names the table
    assert "'main'" in message  # names the database


def test_a_hash_rule_loads_once_mask_salt_is_configured(tmp_path, monkeypatch):
    monkeypatch.delenv(MASK_SALT_ENV_VAR, raising=False)
    path = write_config(tmp_path, HASH_CONFIG.format(salt=f'mask_salt: "{SALT}"'))

    config = load_policy_config(path, env={})

    # mask_salt is a SecretStr, so it only compares equal once unwrapped -
    # which is the point: an accidental log line or repr shows '**********'.
    assert config.databases["main"].mask_salt_value() == SALT


def test_a_hash_rule_loads_from_the_environment_salt(tmp_path):
    path = write_config(tmp_path, HASH_CONFIG.format(salt=""))

    config = load_policy_config(path, env={MASK_SALT_ENV_VAR: SALT})

    assert config.databases["main"].mask_salt is None


def test_an_unknown_mask_parameter_fails_at_config_load(tmp_path):
    body = """
        databases:
          main:
            connection_url: "postgresql://user@localhost/main"
            tables:
              users:
                mask:
                  email:
                    strategy: partial
                    params:
                      keep_domain: true
    """

    with pytest.raises(PolicyConfigError, match="unknown parameter"):
        load_policy_config(write_config(tmp_path, body), env={})


def test_an_invalid_regex_pattern_fails_at_config_load(tmp_path):
    body = """
        databases:
          main:
            connection_url: "postgresql://user@localhost/main"
            tables:
              users:
                mask:
                  ssn:
                    strategy: regex
                    params:
                      pattern: "([unclosed"
    """

    with pytest.raises(PolicyConfigError, match="not a valid regular expression"):
        load_policy_config(write_config(tmp_path, body), env={})


def test_a_valid_mask_config_loads(tmp_path):
    body = """
        databases:
          main:
            connection_url: "postgresql://user@localhost/main"
            tables:
              users:
                mask:
                  email:
                    strategy: email
                  phone:
                    strategy: phone
                    params:
                      show_last: 4
    """

    config = load_policy_config(write_config(tmp_path, body), env={})

    assert set(config.databases["main"].tables["users"].mask) == {"email", "phone"}
