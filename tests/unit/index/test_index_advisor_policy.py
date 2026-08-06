"""Three residual ways agent-controlled data reached the database through the
index advisor, and the checks that close them.

1. The ``method="llm"`` branch sized its hypothetical indexes through
   ``hypopg_create_index()`` without ever validating the definition, so the
   table and columns an LLM invented went straight past the allowlist.
2. ``_estimate_table_size`` interpolated the relation as a *string literal* -
   ``FROM 'users'`` - which never parses, so it silently answered with its
   10MB default for every table it was ever asked about. Its sibling
   estimators reach their relation through ``quote_ident()`` and a ``pg_stats``
   predicate, neither of which leaves a ``RangeVar`` for the policy to see.
3. The DTA replayed the agent's workload without checking it first.
   ``replace_parameters`` reads ``pg_stats`` for every ``$n`` placeholder and
   substitutes a value *sampled out of the table* into the query text, which is
   reported back beside the recommendations - all before the EXPLAIN gave the
   driver its first look at the statement.
"""

from __future__ import annotations

import contextlib
from typing import Any
from typing import Callable
from typing import Iterator
from unittest.mock import AsyncMock
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from pglast import parse_sql
from pydantic import SecretStr

from pgwarden_mcp.index.dta_calc import DatabaseTuningAdvisor
from pgwarden_mcp.index.llm_opt import LLMOptimizerTool
from pgwarden_mcp.policy import ColumnPolicy
from pgwarden_mcp.policy import DatabasePolicy
from pgwarden_mcp.policy import PolicyEngine
from pgwarden_mcp.policy import PolicyViolation
from pgwarden_mcp.policy import TablePolicy
from pgwarden_mcp.sql import IndexDefinition
from pgwarden_mcp.sql import SafeSqlDriver
from pgwarden_mcp.sql import SqlDriver

Responder = Callable[[str], list[SqlDriver.RowResult]]


def make_engine() -> PolicyEngine:
    """``users`` is allowlisted but hides ``password_hash``; ``orders`` is open.

    Anything else - ``secret_table`` throughout these tests - is not
    allowlisted at all.
    """
    return PolicyEngine(
        DatabasePolicy(
            connection_url=SecretStr("postgresql://user@localhost/db"),
            allowed_schemas=["public"],
            tables={
                "users": TablePolicy(columns=ColumnPolicy(mode="exclude", list=["password_hash"])),
                "orders": TablePolicy(),
            },
        ),
        alias="main",
    )


@contextlib.contextmanager
def recording_driver(
    policy_engine: PolicyEngine | None = None,
    responder: Responder | None = None,
) -> Iterator[tuple[SafeSqlDriver, list[str]]]:
    """A real SafeSqlDriver whose statements are recorded instead of executed.

    The driver is real so that ``_validate`` - and with it the policy's
    statement checks and pglast's parser - runs exactly as it does in
    production; only the connection underneath is faked. The recorded list is
    therefore the true answer to "what would have reached the server".
    """
    executed: list[str] = []

    async def execute(
        self: SqlDriver,
        connection: Any,
        query: str,
        params: Any = None,
        force_readonly: bool = False,
    ) -> list[SqlDriver.RowResult]:
        executed.append(query)
        return responder(query) if responder else []

    with patch.object(SqlDriver, "_execute_with_connection", execute):
        base = SqlDriver(conn=MagicMock())
        yield SafeSqlDriver(sql_driver=base, timeout=None, policy_engine=policy_engine), executed


# ---------------------------------------------------------------------------
# Gap 1: the LLM branch sized indexes without validating them
# ---------------------------------------------------------------------------


def sizing_driver(policy_engine: PolicyEngine | None = None) -> MagicMock:
    """A driver stub that reports a size for any hypothetical index.

    ``_estimate_index_size_2`` passes its definition as a ``%s`` bind parameter,
    which no ``SafeSqlDriver`` can carry (see the module note in the report), so
    the guard is exercised against a stub driver instead. What matters here is
    whether the definition is validated *before* ``execute_query`` is reached.
    """
    driver = MagicMock(spec_set=["execute_query", "policy_engine"])
    driver.policy_engine = policy_engine
    driver.execute_query = AsyncMock(return_value=[SqlDriver.RowResult(cells={"size": 4096})])
    return driver


@pytest.mark.asyncio
async def test_llm_index_size_refuses_non_allowlisted_table():
    """`_estimate_index_size_2` must not simulate an index on a hidden table."""
    driver = sizing_driver(make_engine())
    tool = LLMOptimizerTool(driver)

    with pytest.raises(PolicyViolation, match="secret_table"):
        await tool._estimate_index_size_2({IndexDefinition(table="secret_table", columns=("id",))})  # type: ignore[reportPrivateUsage]

    driver.execute_query.assert_not_awaited()


@pytest.mark.asyncio
async def test_llm_index_size_refuses_hidden_column():
    """An index over an excluded column reports that the column exists."""
    driver = sizing_driver(make_engine())
    tool = LLMOptimizerTool(driver)

    with pytest.raises(PolicyViolation, match="password_hash"):
        await tool._estimate_index_size_2({IndexDefinition(table="users", columns=("password_hash",))})  # type: ignore[reportPrivateUsage]

    driver.execute_query.assert_not_awaited()


@pytest.mark.asyncio
async def test_llm_index_size_refuses_hidden_column_inside_an_expression():
    """The column names come from the parsed definition, not from the strings."""
    driver = sizing_driver(make_engine())
    tool = LLMOptimizerTool(driver)

    with pytest.raises(PolicyViolation, match="password_hash"):
        await tool._estimate_index_size_2({IndexDefinition(table="users", columns=("lower(password_hash)",))})  # type: ignore[reportPrivateUsage]

    driver.execute_query.assert_not_awaited()


@pytest.mark.asyncio
async def test_llm_index_size_refuses_a_definition_that_is_not_one_create_index():
    """Structure is checked even with no policy configured."""
    driver = sizing_driver(None)
    tool = LLMOptimizerTool(driver)

    with pytest.raises(ValueError):
        await tool._estimate_index_size_2({IndexDefinition(table="users", columns=("id); SELECT 1 --",))})  # type: ignore[reportPrivateUsage]

    driver.execute_query.assert_not_awaited()


@pytest.mark.asyncio
async def test_llm_index_size_refuses_the_whole_set_not_just_the_bad_index():
    """A refused index aborts the alternative rather than being scored as free."""
    driver = sizing_driver(make_engine())
    tool = LLMOptimizerTool(driver)
    index_set = {
        IndexDefinition(table="users", columns=("id",)),
        IndexDefinition(table="secret_table", columns=("id",)),
    }

    with pytest.raises(PolicyViolation):
        await tool._estimate_index_size_2(index_set)  # type: ignore[reportPrivateUsage]

    driver.execute_query.assert_not_awaited()


@pytest.mark.asyncio
async def test_llm_index_size_allows_a_permitted_index():
    """The guard must not break the ordinary case."""
    driver = sizing_driver(make_engine())
    tool = LLMOptimizerTool(driver)

    size = await tool._estimate_index_size_2({IndexDefinition(table="users", columns=("id",))}, min_size_penalty=0)  # type: ignore[reportPrivateUsage]

    assert size == 4096
    driver.execute_query.assert_awaited_once()
    assert "hypopg_create_index" in driver.execute_query.await_args.args[0]


# ---------------------------------------------------------------------------
# Gap 2: the size estimators
# ---------------------------------------------------------------------------


def _row_count(_query: str) -> list[SqlDriver.RowResult]:
    return [SqlDriver.RowResult(cells={"row_count": 42})]


@pytest.mark.asyncio
async def test_estimate_table_size_counts_rows():
    """The regression: this used to answer 10MB for every table, always.

    ``FROM 'users'`` puts a string constant where a relation belongs, so the
    statement failed to parse and the ``except`` below it returned the default.
    Every existing test mocked ``_estimate_table_size`` out, so nothing noticed.
    """
    with recording_driver(responder=_row_count) as (driver, executed):
        dta = DatabaseTuningAdvisor(sql_driver=driver)
        size = await dta._estimate_table_size("users")  # type: ignore[reportPrivateUsage]

    assert size == 42 * 1024, "estimator fell back to its 10MB default instead of counting"
    assert len(executed) == 1
    assert 'FROM "users"' in executed[0]


@pytest.mark.asyncio
async def test_estimate_table_size_quotes_a_schema_qualified_relation():
    """``public.users`` is two identifiers, not one identifier with a dot."""
    with recording_driver(responder=_row_count) as (driver, executed):
        dta = DatabaseTuningAdvisor(sql_driver=driver)
        size = await dta._estimate_table_size("public.users")  # type: ignore[reportPrivateUsage]

    assert size == 42 * 1024
    assert 'FROM "public"."users"' in executed[0]


@pytest.mark.parametrize(
    "table",
    [
        'users" ; DROP TABLE orders; --',
        "users; select 1",
        "pg_class, pg_authid",
        "a.b.c",
        "users)",
    ],
)
@pytest.mark.asyncio
async def test_estimate_table_size_refuses_a_table_name_that_is_not_an_identifier(table):
    """Refused rather than quoted: the callers only ever have identifiers."""
    with recording_driver(responder=_row_count) as (driver, executed):
        dta = DatabaseTuningAdvisor(sql_driver=driver)
        with pytest.raises(ValueError, match="not a valid table name"):
            await dta._estimate_table_size(table)  # type: ignore[reportPrivateUsage]
    assert executed == []


@pytest.mark.parametrize(
    "table",
    [
        "users') OR true --",
        "users; select 1",
        "a.b.c",
    ],
)
@pytest.mark.asyncio
async def test_estimate_index_size_refuses_a_table_name_that_is_not_an_identifier(table):
    with recording_driver(responder=_row_count) as (driver, executed):
        dta = DatabaseTuningAdvisor(sql_driver=driver)
        with pytest.raises(ValueError, match="not a valid table name"):
            await dta._estimate_index_size(table, ["id"])  # type: ignore[reportPrivateUsage]
    assert executed == []


@pytest.mark.asyncio
async def test_estimate_index_size_refuses_a_non_allowlisted_table():
    """pg_stats hides the table name in a predicate, where the policy is blind."""
    with recording_driver(make_engine(), _row_count) as (driver, executed):
        dta = DatabaseTuningAdvisor(sql_driver=driver)
        with pytest.raises(PolicyViolation, match="secret_table"):
            await dta._estimate_index_size("secret_table", ["id"])  # type: ignore[reportPrivateUsage]
    assert executed == []


@pytest.mark.asyncio
async def test_estimate_table_size_refuses_a_non_allowlisted_table():
    with recording_driver(make_engine(), _row_count) as (driver, executed):
        dta = DatabaseTuningAdvisor(sql_driver=driver)
        with pytest.raises(PolicyViolation, match="secret_table"):
            await dta._estimate_table_size("secret_table")  # type: ignore[reportPrivateUsage]
    assert executed == []


@pytest.mark.asyncio
async def test_get_table_size_refuses_a_non_allowlisted_table():
    """`pg_total_relation_size(quote_ident('secret_table'))` is an existence oracle.

    The guard also has to sit outside the try/except, or the fallback to
    ``_estimate_table_size`` would swallow the refusal and answer 10MB.
    """
    with recording_driver(make_engine(), _row_count) as (driver, executed):
        dta = DatabaseTuningAdvisor(sql_driver=driver)
        with pytest.raises(PolicyViolation, match="secret_table"):
            await dta._get_table_size("secret_table")  # type: ignore[reportPrivateUsage]
    assert executed == []


@pytest.mark.asyncio
async def test_get_table_size_allows_an_allowlisted_table():
    def rel_size(_query: str) -> list[SqlDriver.RowResult]:
        return [SqlDriver.RowResult(cells={"rel_size": 8192})]

    with recording_driver(make_engine(), rel_size) as (driver, executed):
        dta = DatabaseTuningAdvisor(sql_driver=driver)
        assert await dta._get_table_size("users") == 8192  # type: ignore[reportPrivateUsage]
    assert len(executed) == 1


# ---------------------------------------------------------------------------
# Gap 3: the workload the DTA replays
# ---------------------------------------------------------------------------


def _sampled_value(query: str) -> list[SqlDriver.RowResult]:
    """Stand in for pg_stats handing back a real value sampled from the table."""
    if "most_common_vals" in query:
        return [
            SqlDriver.RowResult(
                cells={
                    "data_type": "text",
                    "common_vals": ["SECRET-SAMPLED-VALUE"],
                    "common_freqs": [0.9],
                    "histogram_bounds": None,
                    "null_frac": 0.0,
                    "n_distinct": 5,
                    "correlation": 0.1,
                }
            )
        ]
    return []


@pytest.mark.asyncio
async def test_workload_query_on_a_hidden_table_is_refused_before_pg_stats_is_read():
    """The leak: parameter binding sampled the hidden table and echoed the value.

    ``replace_parameters`` resolves ``$1`` by reading ``most_common_vals`` for
    ``secret_table.ssn`` and pasting the result into the query text, which the
    advisor reports back with its recommendations. Nothing had checked the
    allowlist yet, because only the later EXPLAIN goes through the driver.
    """
    workload = [{"query": "SELECT * FROM secret_table WHERE ssn = $1", "queryid": "direct-0"}]

    with recording_driver(make_engine(), _sampled_value) as (driver, executed):
        dta = DatabaseTuningAdvisor(sql_driver=driver)
        with pytest.raises(PolicyViolation, match="secret_table"):
            await dta._validate_and_parse_workload(workload)  # type: ignore[reportPrivateUsage]

    assert executed == [], "pg_stats was read for a table the policy hides"


@pytest.mark.asyncio
async def test_workload_query_on_a_hidden_column_is_refused():
    """Column exclusion applies to the replayed workload too."""
    workload = [{"query": "SELECT password_hash FROM users WHERE id = $1", "queryid": "direct-0"}]

    with recording_driver(make_engine(), _sampled_value) as (driver, executed):
        dta = DatabaseTuningAdvisor(sql_driver=driver)
        with pytest.raises(PolicyViolation, match="password_hash"):
            await dta._validate_and_parse_workload(workload)  # type: ignore[reportPrivateUsage]

    assert executed == []


@pytest.mark.asyncio
async def test_allowed_workload_query_still_gets_its_parameters_bound():
    """The guard must not stop the advisor doing its job on an allowed table."""
    workload = [{"query": "SELECT id FROM users WHERE name = $1", "queryid": "direct-0"}]

    with recording_driver(make_engine(), _sampled_value) as (driver, _executed):
        dta = DatabaseTuningAdvisor(sql_driver=driver)
        validated = await dta._validate_and_parse_workload(workload)  # type: ignore[reportPrivateUsage]

    assert len(validated) == 1
    assert "$1" not in validated[0]["query"], "placeholder was left unbound"
    # `users` configures a column rule, so check_statistics_columns already
    # refuses most_common_vals and the binder falls back to a generic value.
    # That side channel is closed for a *restricted* table; the gap this module
    # covers is the one that stayed open when nothing was restricted.
    assert "SECRET-SAMPLED-VALUE" not in validated[0]["query"]


@pytest.mark.asyncio
async def test_workload_on_a_hidden_table_is_refused_even_with_no_column_rules():
    """The narrowest form of the leak, and the reason check_statement is needed.

    ``check_statistics_columns`` bows out entirely when no table configures
    ``columns`` or ``mask`` - so with a pure allowlist policy the binder was
    free to read ``most_common_vals`` for any table at all and paste a real
    sampled value into the reported query text.
    """
    engine = PolicyEngine(
        DatabasePolicy(
            connection_url=SecretStr("postgresql://user@localhost/db"),
            allowed_schemas=["public"],
            tables={"orders": TablePolicy()},
        ),
        alias="main",
    )
    workload = [{"query": "SELECT * FROM secret_table WHERE ssn = $1", "queryid": "direct-0"}]

    with recording_driver(engine, _sampled_value) as (driver, executed):
        dta = DatabaseTuningAdvisor(sql_driver=driver)
        with pytest.raises(PolicyViolation, match="secret_table"):
            await dta._validate_and_parse_workload(workload)  # type: ignore[reportPrivateUsage]

    assert executed == []


@pytest.mark.asyncio
async def test_non_analyzable_workload_statements_are_skipped_not_refused():
    """A pg_stat_statements workload full of writes must still yield SELECTs.

    The policy check deliberately runs *after* the analyzability filter: a
    write statement is dropped from the workload as it always was, rather than
    failing the whole analysis through the policy's statement-kind rule.
    """
    workload = [
        {"query": "INSERT INTO secret_table (id) VALUES (1)", "queryid": "direct-0"},
        {"query": "SELECT id FROM users WHERE id = 1", "queryid": "direct-1"},
    ]

    with recording_driver(make_engine(), _sampled_value) as (driver, _executed):
        dta = DatabaseTuningAdvisor(sql_driver=driver)
        validated = await dta._validate_and_parse_workload(workload)  # type: ignore[reportPrivateUsage]

    assert [q["queryid"] for q in validated] == ["direct-1"]


@pytest.mark.asyncio
async def test_explain_path_policy_checks_the_workload_query():
    """Pin the claim that the hypothetical-index EXPLAIN is agent-provenance SQL.

    This is the check that was already in place; it is asserted here so that
    dropping ``agent_sql=True`` from that call site, or routing the EXPLAIN
    around ``SafeSqlDriver``, fails a test rather than a review.
    """
    with recording_driver(make_engine()) as (driver, executed):
        dta = DatabaseTuningAdvisor(sql_driver=driver)
        with pytest.raises(PolicyViolation, match="secret_table"):
            await dta.get_explain_plan_with_indexes("select * from secret_table", frozenset())

    assert executed == []


@pytest.mark.asyncio
async def test_generate_candidates_validates_before_probing_the_catalog():
    """`_filter_long_text_columns` puts agent table names in front of the server.

    It probes ``information_schema.columns`` and ``pg_stats`` for every
    candidate's table and column, with both names buried in a ``WHERE`` list
    where neither the driver nor the policy can see them - so the validation
    has to happen before that call, not only before ``hypopg_create_index()``.
    """
    query = "select id from secret_table where id = 1"
    workload = [(query, parse_sql(query)[0].stmt, 1.0)]

    with recording_driver(make_engine()) as (driver, executed):
        dta = DatabaseTuningAdvisor(sql_driver=driver)
        with patch.object(
            dta._sql_bind_params,  # type: ignore[reportPrivateUsage]
            "extract_stmt_columns",
            return_value={"secret_table": {"id"}},
        ):
            with pytest.raises(PolicyViolation, match="secret_table"):
                await dta.generate_candidates(workload, set())

    assert executed == [], "the catalog was probed for a table the policy hides"
