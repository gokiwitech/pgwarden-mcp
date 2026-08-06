"""The agent-SQL invariant: agent text never becomes more than one statement.

``execute_sql`` is not the only door an agent's SQL walks through - ``explain_query``
takes a raw ``sql`` argument too, and the DTA index advisor replays the queries an
agent hands to ``analyze_query_indexes``. Two properties have to hold on every one
of those paths:

* **structure** - agent text is parsed and re-attached as a *node*, never pasted
  into a SQL string, so a ``;`` in it cannot open a second free-standing statement
  (psycopg returns the *last* statement's rows, which is what made the second
  statement a working exfiltration channel);
* **provenance** - the SQL is marked ``agent_sql=True`` so the policy's row limits
  and PII masks actually run. The flag defaults to False, which is fail-open, so
  this module also enumerates every ``execute_query`` call site in the source tree
  and pins how each one is classified.

The hypothetical-index checks live here too: a hypopg index definition is an
opaque string constant as far as ``check_statement`` is concerned, so the table
and columns inside it have to be checked against the policy explicitly.
"""

from __future__ import annotations

import ast
import pathlib
from typing import Any
from unittest.mock import AsyncMock
from unittest.mock import MagicMock
from unittest.mock import Mock

import pglast
import pytest

from pgwarden_mcp.artifacts import ErrorResult
from pgwarden_mcp.explain import ExplainPlanTool
from pgwarden_mcp.index.dta_calc import DatabaseTuningAdvisor
from pgwarden_mcp.index.index_opt_base import IndexRecommendation
from pgwarden_mcp.policy import ColumnPolicy
from pgwarden_mcp.policy import DatabasePolicy
from pgwarden_mcp.policy import MaskRule
from pgwarden_mcp.policy import PolicyEngine
from pgwarden_mcp.policy import TablePolicy
from pgwarden_mcp.sql import IndexDefinition
from pgwarden_mcp.sql import SafeSqlDriver
from pgwarden_mcp.sql import SqlDriver

# The payload the security review confirmed: the second statement's rows are the
# ones psycopg hands back, and it labels them "QUERY PLAN" so the explain tool
# walks straight into them.
EXFILTRATION_PAYLOAD = 'SELECT 1; SELECT json_build_array(json_agg(email)) AS "QUERY PLAN" FROM users'

# Same trick with a cursor: DECLARE has no LIMIT to clamp and its rows arrive
# through a later FETCH.
CURSOR_PAYLOAD = "SELECT 1; DECLARE c CURSOR FOR SELECT email FROM users"

#: A minimal but complete EXPLAIN (FORMAT JSON) plan node.
TRIVIAL_PLAN = {
    "Plan": {
        "Node Type": "Result",
        "Startup Cost": 0.0,
        "Total Cost": 1.0,
        "Plan Rows": 1,
        "Plan Width": 4,
    }
}


class MockCell:
    def __init__(self, data: dict[str, Any]) -> None:
        self.cells = data


def make_engine(**overrides: Any) -> PolicyEngine:
    """A policy allowing public.users (email masked) and public.orders."""
    kwargs: dict[str, Any] = {
        "connection_url": "postgresql://user@localhost/db",
        "allowed_schemas": ["public"],
        "tables": {
            "users": TablePolicy(mask={"email": MaskRule(strategy="email")}),
            "orders": TablePolicy(),
        },
        "mask_salt": "unit-test-salt-0123456789",
    }
    kwargs.update(overrides)
    return PolicyEngine(DatabasePolicy(**kwargs), alias="main")


def safe_driver(rows: list[dict[str, Any]] | None = None, engine: PolicyEngine | None = None) -> tuple[SafeSqlDriver, Mock]:
    """A SafeSqlDriver over a mock, returning `rows` for every query."""
    inner = Mock(spec=SqlDriver)
    inner.execute_query = AsyncMock(return_value=[SqlDriver.RowResult(cells=dict(row)) for row in rows or []])
    return SafeSqlDriver(inner, policy_engine=engine or make_engine()), inner


def plan_driver() -> MagicMock:
    """A bare mock driver that answers every EXPLAIN with a trivial plan."""
    driver = MagicMock()
    driver.execute_query = AsyncMock(return_value=[MockCell({"QUERY PLAN": [TRIVIAL_PLAN]})])
    return driver


def executed_sql(driver: MagicMock | Mock) -> list[str]:
    """Every SQL string the driver was asked to run."""
    return [call.args[0] if call.args else call.kwargs["query"] for call in driver.execute_query.call_args_list]


# --- structure: agent text may never become a second statement ------------


@pytest.mark.asyncio
async def test_multi_statement_sql_is_refused_by_explain():
    driver = plan_driver()
    result = await ExplainPlanTool(sql_driver=driver).explain("SELECT 1; SELECT 2")

    assert isinstance(result, ErrorResult)
    assert "one" in result.to_text().lower() and "statement" in result.to_text().lower()
    assert all("SELECT 2" not in sql for sql in executed_sql(driver))


@pytest.mark.asyncio
async def test_json_agg_exfiltration_payload_is_refused():
    """The confirmed exploit: a second statement masquerading as a QUERY PLAN."""
    driver = plan_driver()
    result = await ExplainPlanTool(sql_driver=driver).explain(EXFILTRATION_PAYLOAD)

    assert isinstance(result, ErrorResult)
    assert all("json_agg" not in sql for sql in executed_sql(driver))


@pytest.mark.asyncio
async def test_declare_cursor_payload_is_refused():
    driver = plan_driver()
    result = await ExplainPlanTool(sql_driver=driver).explain(CURSOR_PAYLOAD)

    assert isinstance(result, ErrorResult)
    assert all("CURSOR" not in sql.upper() for sql in executed_sql(driver))


@pytest.mark.asyncio
async def test_multi_statement_sql_is_refused_by_explain_analyze():
    driver = plan_driver()
    result = await ExplainPlanTool(sql_driver=driver).explain_analyze(EXFILTRATION_PAYLOAD)

    assert isinstance(result, ErrorResult)
    assert all("json_agg" not in sql for sql in executed_sql(driver))


@pytest.mark.asyncio
async def test_multi_statement_sql_is_refused_with_hypothetical_indexes():
    driver = plan_driver()
    result = await ExplainPlanTool(sql_driver=driver).explain_with_hypothetical_indexes(
        EXFILTRATION_PAYLOAD,
        [{"table": "users", "columns": ["email"]}],
    )

    assert isinstance(result, ErrorResult)
    assert all("json_agg" not in sql for sql in executed_sql(driver))


@pytest.mark.asyncio
async def test_explain_sql_is_a_single_parsed_statement():
    """Whatever reaches the driver parses to exactly one EXPLAIN statement."""
    driver = plan_driver()
    await ExplainPlanTool(sql_driver=driver).explain("SELECT id FROM orders WHERE id = 1")

    explains = [sql for sql in executed_sql(driver) if "EXPLAIN" in sql]
    assert explains
    for sql in explains:
        parsed = pglast.parse_sql(sql)
        assert len(parsed) == 1
        assert isinstance(parsed[0].stmt, pglast.ast.ExplainStmt)


@pytest.mark.asyncio
async def test_unparseable_sql_is_refused_before_execution():
    driver = plan_driver()
    result = await ExplainPlanTool(sql_driver=driver).explain("SELECT FROM WHERE )(")

    assert isinstance(result, ErrorResult)
    assert driver.execute_query.await_count == 0


# --- provenance: the explain path must declare agent-supplied SQL ---------


@pytest.mark.asyncio
async def test_explain_marks_its_sql_as_agent_provenance():
    driver = plan_driver()
    await ExplainPlanTool(sql_driver=driver).explain("SELECT id FROM orders")

    explain_calls = [call for call in driver.execute_query.call_args_list if "EXPLAIN" in (call.args[0] if call.args else "")]
    assert explain_calls
    assert all(call.kwargs.get("agent_sql") is True for call in explain_calls)


@pytest.mark.asyncio
async def test_hypothetical_index_explain_marks_agent_provenance():
    driver = plan_driver()
    await ExplainPlanTool(sql_driver=driver).explain_with_hypothetical_indexes(
        "SELECT id FROM orders",
        [{"table": "orders", "columns": ["id"]}],
    )

    explain_calls = [call for call in driver.execute_query.call_args_list if "EXPLAIN" in (call.args[0] if call.args else "")]
    assert explain_calls
    assert all(call.kwargs.get("agent_sql") is True for call in explain_calls)


@pytest.mark.asyncio
async def test_agent_provenance_turns_masking_on_for_the_explain_path():
    """A masked column reached through EXPLAIN's driver call is still masked."""
    driver, _inner = safe_driver([{"email": "alice@example.com"}])
    rows = await driver.execute_query("SELECT email FROM users", agent_sql=True)
    assert rows is not None
    assert rows[0].cells["email"] != "alice@example.com"


# --- the same invariant, enforced inside the driver -----------------------


@pytest.mark.asyncio
async def test_driver_refuses_multi_statement_agent_sql():
    driver, inner = safe_driver()
    with pytest.raises(ValueError, match=r"(?i)one statement"):
        await driver.execute_query("SELECT id FROM orders; SELECT id FROM orders", agent_sql=True)
    assert inner.execute_query.await_count == 0


@pytest.mark.asyncio
async def test_driver_still_allows_multi_statement_server_sql():
    """Server-authored SQL (health checks, DTA) is unaffected by the new rule."""
    driver, inner = safe_driver([{"id": 1}])
    await driver.execute_query("SELECT id FROM orders; SELECT id FROM orders")
    assert inner.execute_query.await_count == 1


@pytest.mark.asyncio
async def test_driver_allows_the_hypopg_prologue_before_agent_sql():
    """hypopg indexes are session state, so the prologue shares the driver call."""
    driver, inner = safe_driver([{"QUERY PLAN": [{}]}])
    await driver.execute_query(
        "SELECT hypopg_reset();SELECT hypopg_create_index('CREATE INDEX i ON orders USING btree (id)');EXPLAIN (FORMAT JSON) SELECT id FROM orders",
        agent_sql=True,
    )
    assert inner.execute_query.await_count == 1


@pytest.mark.asyncio
async def test_driver_refuses_a_statement_after_the_agent_statement():
    driver, inner = safe_driver()
    with pytest.raises(ValueError, match=r"(?i)one statement"):
        await driver.execute_query("SELECT id FROM orders; SELECT hypopg_reset()", agent_sql=True)
    assert inner.execute_query.await_count == 0


@pytest.mark.parametrize(
    "smuggled",
    [
        # A FROM clause makes it a table read, not a prologue call.
        "SELECT hypopg_reset() FROM orders",
        # A non-constant argument can carry a whole subquery.
        "SELECT hypopg_create_index((SELECT id::text FROM orders LIMIT 1))",
        # Any other function is outside the two the prologue is allowed to call.
        "SELECT count(*) FROM orders",
        # A set operation grafts a second query onto the "prologue".
        "SELECT hypopg_reset()::text UNION ALL SELECT id::text FROM orders",
    ],
)
@pytest.mark.asyncio
async def test_the_prologue_exemption_does_not_stretch(smuggled: str):
    """Only a bare hypopg call may precede the agent's statement."""
    driver, inner = safe_driver()
    with pytest.raises(ValueError, match=r"(?i)one statement"):
        await driver.execute_query(f"{smuggled}; EXPLAIN (FORMAT JSON) SELECT id FROM orders", agent_sql=True)
    assert inner.execute_query.await_count == 0


# --- FINDING 12: hypopg index definitions are policy-checked --------------


@pytest.mark.asyncio
async def test_hypothetical_index_on_a_denied_table_is_refused():
    driver, inner = safe_driver([{"QUERY PLAN": [TRIVIAL_PLAN]}])
    result = await ExplainPlanTool(sql_driver=driver).explain_with_hypothetical_indexes(
        "SELECT 1",
        [{"table": "not_allowlisted", "columns": ["ssn"]}],
    )

    assert isinstance(result, ErrorResult)
    assert "not_allowlisted" in result.to_text()
    assert all("not_allowlisted" not in sql for sql in executed_sql(inner))


@pytest.mark.asyncio
async def test_hypothetical_index_on_a_hidden_column_is_refused():
    engine = make_engine(
        tables={
            "users": TablePolicy(columns=ColumnPolicy(mode="exclude", list=["ssn"])),
            "orders": TablePolicy(),
        }
    )
    driver, inner = safe_driver([{"QUERY PLAN": [TRIVIAL_PLAN]}], engine=engine)
    result = await ExplainPlanTool(sql_driver=driver).explain_with_hypothetical_indexes(
        "SELECT 1",
        [{"table": "users", "columns": ["ssn"]}],
    )

    assert isinstance(result, ErrorResult)
    assert "ssn" in result.to_text()
    assert all("ssn" not in sql for sql in executed_sql(inner))


@pytest.mark.asyncio
async def test_hypothetical_index_on_an_allowed_table_still_works():
    driver, inner = safe_driver([{"QUERY PLAN": [TRIVIAL_PLAN]}])
    result = await ExplainPlanTool(sql_driver=driver).explain_with_hypothetical_indexes(
        "SELECT id FROM orders",
        [{"table": "orders", "columns": ["id"]}],
    )

    assert not isinstance(result, ErrorResult)
    assert any("hypopg_create_index" in sql for sql in executed_sql(inner))


@pytest.mark.parametrize(
    ("index", "expected"),
    [
        ({"table": "orders (id); DROP INDEX x; --", "columns": ["id"]}, "not a valid table name"),
        ({"table": "orders", "columns": ["id"], "using": "btree (id)) ; SELECT 1 --"}, "not a valid index access method"),
        ({"table": "orders", "columns": ["id) ; SELECT 1 --"]}, "Invalid index definition"),
    ],
)
@pytest.mark.asyncio
async def test_hypothetical_index_cannot_break_out_of_the_definition_string(index: dict[str, Any], expected: str):
    """Each of table / using / columns is interpolated into the CREATE INDEX text."""
    driver = plan_driver()
    result = await ExplainPlanTool(sql_driver=driver).explain_with_hypothetical_indexes("SELECT 1", [index])

    assert isinstance(result, ErrorResult)
    assert expected in result.to_text()
    assert driver.execute_query.await_count == 0


@pytest.mark.parametrize(
    "index",
    [
        IndexDefinition(table="orders) ; SELECT 1 --", columns=("id",)),
        IndexDefinition(table="orders", columns=("id) ; SELECT 1 --",)),
        IndexDefinition(table="orders", columns=("id",), using="btree) ; SELECT 1 --"),
    ],
)
def test_an_index_definition_that_is_not_one_create_index_is_refused(index: IndexDefinition):
    """The definition is handed to hypopg as an opaque constant, so it is parsed here."""
    with pytest.raises(ValueError, match="Invalid index definition"):
        index.parse()


def test_index_definition_reports_the_columns_an_expression_reads():
    """Functional index columns are legal, so the names come from the parse tree."""
    index = IndexDefinition(table="users", columns=("lower(email)", "id"))
    assert index.referenced_columns() == {"email", "id"}


# --- FINDING 11: the DTA catalog lookup is parameterised ------------------

DTA_INJECTION_TABLE = "orders') or true --"


@pytest.mark.asyncio
async def test_dta_long_text_filter_parameterises_table_names():
    """`RangeVar.relname` comes from the agent's own query text."""
    driver = MagicMock()
    driver.execute_query = AsyncMock(return_value=[])

    advisor = DatabaseTuningAdvisor(driver)
    await advisor._filter_long_text_columns([IndexRecommendation(table=DTA_INJECTION_TABLE, columns=("id",))])  # type: ignore[arg-type]

    assert driver.execute_query.await_count == 1
    sql = executed_sql(driver)[0]

    # The injected text must survive only as a single quoted constant.
    parsed = pglast.parse_sql(sql)
    assert len(parsed) == 1
    constants = {node.val.sval for node in _walk(parsed[0]) if isinstance(node, pglast.ast.A_Const) and isinstance(node.val, pglast.ast.String)}
    assert DTA_INJECTION_TABLE in constants
    # ...and never as raw, unescaped text that would close the IN list.
    assert f"'{DTA_INJECTION_TABLE}'" not in sql


@pytest.mark.asyncio
async def test_dta_long_text_filter_escapes_embedded_quotes():
    driver = MagicMock()
    driver.execute_query = AsyncMock(return_value=[])

    advisor = DatabaseTuningAdvisor(driver)
    await advisor._filter_long_text_columns([IndexRecommendation(table="t", columns=("it's",))])  # type: ignore[arg-type]

    sql = executed_sql(driver)[0]
    assert len(pglast.parse_sql(sql)) == 1


def _walk(node: Any):
    """Yield every pglast node under `node`."""
    if isinstance(node, (list, tuple)):
        for item in node:
            yield from _walk(item)
        return
    if not isinstance(node, pglast.ast.Node):
        return
    yield node
    for slot in node.__slots__:
        if slot.startswith("_"):
            continue
        try:
            yield from _walk(getattr(node, slot))
        except AttributeError:
            continue


# --- the call-site inventory ----------------------------------------------

SRC_ROOT = pathlib.Path(__file__).resolve().parents[2] / "src"

#: Call sites whose SQL carries text an agent supplied. Every one of them must
#: pass ``agent_sql=True`` so the policy's row limits and masks run.
AGENT_PROVENANCE_CALL_SITES = {
    ("pgwarden_mcp/explain/explain_plan.py", "ExplainPlanTool._run_explain_query"),
    ("pgwarden_mcp/explain/explain_plan.py", "ExplainPlanTool.generate_explain_plan_with_hypothetical_indexes"),
    ("pgwarden_mcp/server.py", "execute_sql"),
}

#: Call sites whose SQL is written by this server. Their results are consumed by
#: the server's own analysis code, so injecting a LIMIT or masking a catalog
#: column would corrupt them - they must NOT be marked agent_sql.
SERVER_AUTHORED_CALL_SITES = {
    ("pgwarden_mcp/database_health/buffer_health_calc.py", "BufferHealthCalc.index_hit_rate"),
    ("pgwarden_mcp/database_health/buffer_health_calc.py", "BufferHealthCalc.table_hit_rate"),
    ("pgwarden_mcp/database_health/connection_health_calc.py", "ConnectionHealthCalc._get_total_connections"),
    ("pgwarden_mcp/database_health/connection_health_calc.py", "ConnectionHealthCalc._get_idle_connections"),
    ("pgwarden_mcp/database_health/constraint_health_calc.py", "ConstraintHealthCalc._get_invalid_constraints"),
    ("pgwarden_mcp/database_health/constraint_health_calc.py", "ConstraintHealthCalc._get_total_constraints"),
    ("pgwarden_mcp/database_health/constraint_health_calc.py", "ConstraintHealthCalc._get_active_constraints"),
    ("pgwarden_mcp/database_health/index_health_calc.py", "IndexHealthCalc.index_bloat"),
    ("pgwarden_mcp/database_health/index_health_calc.py", "IndexHealthCalc._indexes"),
    ("pgwarden_mcp/database_health/index_health_calc.py", "IndexHealthCalc.unused_indexes"),
    ("pgwarden_mcp/database_health/replication_calc.py", "ReplicationCalc._is_replica"),
    ("pgwarden_mcp/database_health/replication_calc.py", "ReplicationCalc._get_replication_lag"),
    ("pgwarden_mcp/database_health/replication_calc.py", "ReplicationCalc._get_replication_slots"),
    ("pgwarden_mcp/database_health/replication_calc.py", "ReplicationCalc._is_replicating"),
    ("pgwarden_mcp/database_health/replication_calc.py", "ReplicationCalc._get_server_version"),
    ("pgwarden_mcp/database_health/sequence_health_calc.py", "SequenceHealthCalc._get_sequence_metrics"),
    ("pgwarden_mcp/database_health/sequence_health_calc.py", "SequenceHealthCalc._read_sequence_value"),
    ("pgwarden_mcp/database_health/vacuum_health_calc.py", "VacuumHealthCalc._get_transaction_id_metrics"),
    ("pgwarden_mcp/database_health/vacuum_health_calc.py", "VacuumHealthCalc._get_vacuum_stats"),
    ("pgwarden_mcp/index/dta_calc.py", "DatabaseTuningAdvisor.generate_candidates"),
    ("pgwarden_mcp/index/dta_calc.py", "DatabaseTuningAdvisor._filter_long_text_columns"),
    ("pgwarden_mcp/index/dta_calc.py", "DatabaseTuningAdvisor._get_existing_indexes"),
    ("pgwarden_mcp/index/index_opt_base.py", "IndexTuningBase.analyze_workload"),
    ("pgwarden_mcp/index/index_opt_base.py", "IndexTuningBase._run_prechecks"),
    ("pgwarden_mcp/index/index_opt_base.py", "IndexTuningBase._get_query_stats_direct"),
    ("pgwarden_mcp/index/index_opt_base.py", "IndexTuningBase._estimate_index_size"),
    ("pgwarden_mcp/index/index_opt_base.py", "IndexTuningBase._get_table_size"),
    ("pgwarden_mcp/index/index_opt_base.py", "IndexTuningBase._estimate_table_size"),
    ("pgwarden_mcp/index/llm_opt.py", "LLMOptimizerTool._estimate_index_size_2"),
    ("pgwarden_mcp/index/llm_opt.py", "LLMOptimizerTool._get_index_columns"),
    ("pgwarden_mcp/server.py", "list_schemas"),
    ("pgwarden_mcp/server.py", "list_objects"),
    ("pgwarden_mcp/server.py", "get_object_details"),
    ("pgwarden_mcp/sql/bind_params.py", "SqlBindParams._get_column_statistics"),
    ("pgwarden_mcp/sql/extension_utils.py", "get_postgres_version"),
    ("pgwarden_mcp/sql/extension_utils.py", "check_extension"),
    ("pgwarden_mcp/top_queries/top_queries_calc.py", "TopQueriesCalc.get_top_queries_by_time"),
    ("pgwarden_mcp/top_queries/top_queries_calc.py", "TopQueriesCalc.get_top_resource_queries"),
}

#: SafeSqlDriver forwards to the driver it wraps; provenance was already decided
#: by the caller that reached it, so its own calls are plumbing, not call sites.
_PLUMBING_FILES = {"pgwarden_mcp/sql/safe_sql.py", "pgwarden_mcp/sql/sql_driver.py"}


def _collect_call_sites() -> dict[tuple[str, str], set[bool]]:
    """Map (file, enclosing qualname) -> whether each call passes agent_sql=True."""
    sites: dict[tuple[str, str], set[bool]] = {}

    for path in sorted(SRC_ROOT.rglob("*.py")):
        relative = path.relative_to(SRC_ROOT).as_posix()
        if relative in _PLUMBING_FILES:
            continue
        tree = ast.parse(path.read_text())
        stack: list[str] = []

        def visit(node: ast.AST, relative: str = relative, stack: list[str] = stack) -> None:
            named = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            if named:
                stack.append(node.name)  # type: ignore[attr-defined]
            if isinstance(node, ast.Call):
                func = node.func
                name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else None
                if name in ("execute_query", "execute_param_query"):
                    marked = any(kw.arg == "agent_sql" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords)
                    sites.setdefault((relative, ".".join(stack)), set()).add(marked)
            for child in ast.iter_child_nodes(node):
                visit(child)
            if named:
                stack.pop()

        visit(tree)

    return sites


def test_every_execute_query_call_site_is_classified():
    """A new call site must be classified as agent- or server-provenance."""
    unknown = sorted(set(_collect_call_sites()) - AGENT_PROVENANCE_CALL_SITES - SERVER_AUTHORED_CALL_SITES)
    assert not unknown, (
        "New execute_query/execute_param_query call site(s) found. Decide whether the SQL "
        "carries agent-supplied text: if it does, pass agent_sql=True and add it to "
        f"AGENT_PROVENANCE_CALL_SITES; otherwise add it to SERVER_AUTHORED_CALL_SITES. {unknown}"
    )


def test_agent_provenance_call_sites_pass_agent_sql():
    sites = _collect_call_sites()
    for site in sorted(AGENT_PROVENANCE_CALL_SITES):
        assert site in sites, f"{site} no longer calls execute_query - update the inventory"
        assert sites[site] == {True}, f"{site} runs agent-supplied SQL and must pass agent_sql=True"


def test_server_authored_call_sites_do_not_pass_agent_sql():
    sites = _collect_call_sites()
    for site in sorted(SERVER_AUTHORED_CALL_SITES):
        assert sites.get(site, {False}) == {False}, (
            f"{site} runs server-authored SQL; marking it agent_sql=True would inject a LIMIT into an analysis query or mask a catalog column"
        )
