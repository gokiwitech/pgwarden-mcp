"""Resilience tests for DatabaseHealthTool.

A single failing check (for example a policy that denies ``pg_stat_activity``)
must not discard the output of every check that already succeeded.

These tests replace the health calculators with stubs so no database is needed;
they exercise the orchestration in ``DatabaseHealthTool.health`` only.
"""

from __future__ import annotations

from typing import Callable
from typing import Dict
from typing import List
from typing import Optional

import pytest

from pgwarden_mcp.database_health import database_health as database_health_module
from pgwarden_mcp.database_health.database_health import CHECK_ERROR_PREFIX
from pgwarden_mcp.database_health.database_health import DatabaseHealthTool

# Calculator class name -> the check methods DatabaseHealthTool invokes on it.
CALC_METHODS: Dict[str, List[str]] = {
    "IndexHealthCalc": [
        "invalid_index_check",
        "duplicate_index_check",
        "index_bloat",
        "unused_indexes",
    ],
    "ConnectionHealthCalc": ["connection_health_check"],
    "VacuumHealthCalc": ["transaction_id_danger_check"],
    "SequenceHealthCalc": ["sequence_danger_check"],
    "ReplicationCalc": ["replication_health_check"],
    "BufferHealthCalc": ["index_hit_rate", "table_hit_rate"],
    "ConstraintHealthCalc": ["invalid_constraints_check"],
}

ALL_METHODS = [method for methods in CALC_METHODS.values() for method in methods]

# The report labels, in the order DatabaseHealthTool emits them for health_type="all".
ALL_LABELS = [
    "Invalid index check",
    "Duplicate index check",
    "Index bloat",
    "Unused index check",
    "Connection health",
    "Vacuum health",
    "Sequence health",
    "Replication health",
    "Buffer health for indexes",
    "Buffer health for tables",
    "Constraint health",
]


class FakePolicyViolation(ValueError):  # noqa: N818 - mirrors the policy layer's PolicyViolation name
    """Stand-in for the policy layer's rejection, which subclasses ValueError."""


def _ok_text(method_name: str) -> str:
    return f"stub-ok:{method_name}"


def _make_check(method_name: str, failures: Dict[str, BaseException]) -> Callable[..., object]:
    async def _check(self, *args, **kwargs) -> str:
        if method_name in failures:
            raise failures[method_name]
        return _ok_text(method_name)

    return _check


@pytest.fixture
def install_stub_calcs(monkeypatch):
    """Return a factory that swaps every health calculator for a stub.

    The factory takes a mapping of check-method name -> exception to raise; every
    other check returns a recognizable success string.
    """

    def _install(failures: Optional[Dict[str, BaseException]] = None) -> DatabaseHealthTool:
        failures = failures or {}
        unknown = set(failures) - set(ALL_METHODS)
        assert not unknown, f"unknown check methods requested: {sorted(unknown)}"

        for class_name, methods in CALC_METHODS.items():
            namespace: Dict[str, object] = {"__init__": lambda self, sql_driver: None}
            for method in methods:
                namespace[method] = _make_check(method, failures)
            monkeypatch.setattr(
                database_health_module,
                class_name,
                type(class_name, (), namespace),
            )

        return DatabaseHealthTool(sql_driver=object())

    return _install


@pytest.mark.asyncio
async def test_healthy_run_output_is_unchanged(install_stub_calcs):
    """With no failures the report keeps its original shape: one line per check, no summary."""
    tool = install_stub_calcs()

    result = await tool.health(health_type="all")

    expected = "".join(f"{label}: {_ok_text(method)}\n" for label, method in zip(ALL_LABELS, ALL_METHODS))
    assert result == expected
    assert CHECK_ERROR_PREFIX not in result
    assert "Health check summary" not in result


@pytest.mark.asyncio
async def test_one_failing_check_does_not_suppress_the_others(install_stub_calcs):
    """The regression under test: a denied pg_stat_activity used to nuke the whole report."""
    tool = install_stub_calcs({"connection_health_check": FakePolicyViolation("relation 'pg_stat_activity' is denied by policy")})

    result = await tool.health(health_type="all")

    # Every other check still reports its normal output.
    for label, method in zip(ALL_LABELS, ALL_METHODS):
        if method == "connection_health_check":
            continue
        assert f"{label}: {_ok_text(method)}" in result

    # The failing check reports its own error, naming itself and the underlying message.
    assert f"Connection health: {CHECK_ERROR_PREFIX} FakePolicyViolation: relation 'pg_stat_activity' is denied by policy" in result

    # The old behavior returned only this line and nothing else.
    assert not result.startswith("Error calculating database health")


@pytest.mark.asyncio
async def test_multiple_failures_are_reported_independently(install_stub_calcs):
    """Both real-world policy failures at once: connection denied and sequence rejected."""
    tool = install_stub_calcs(
        {
            "connection_health_check": FakePolicyViolation("relation 'pg_stat_activity' is denied by policy"),
            "sequence_danger_check": FakePolicyViolation("relation 'pg_sequences' is not in the table allowlist"),
        }
    )

    result = await tool.health(health_type="all")

    assert f"Connection health: {CHECK_ERROR_PREFIX}" in result
    assert f"Sequence health: {CHECK_ERROR_PREFIX}" in result
    assert "pg_sequences' is not in the table allowlist" in result

    # The nine survivors are intact.
    for label, method in zip(ALL_LABELS, ALL_METHODS):
        if method in {"connection_health_check", "sequence_danger_check"}:
            continue
        assert f"{label}: {_ok_text(method)}" in result

    assert "Health check summary: 2 of 11 checks failed (Connection health, Sequence health)." in result


@pytest.mark.asyncio
async def test_report_ordering_is_preserved_when_a_check_fails(install_stub_calcs):
    """Failure lines stay in place; ordering must not shift for the LLM consumer."""
    tool = install_stub_calcs({"index_bloat": RuntimeError("boom")})

    result = await tool.health(health_type="all")

    positions = [result.index(f"{label}:") for label in ALL_LABELS]
    assert positions == sorted(positions)
    assert result.splitlines()[2] == f"Index bloat: {CHECK_ERROR_PREFIX} RuntimeError: boom"


@pytest.mark.asyncio
async def test_all_checks_failing_is_clearly_reported(install_stub_calcs):
    """An all-fail run must not read as an empty success."""
    tool = install_stub_calcs({method: RuntimeError(f"down:{method}") for method in ALL_METHODS})

    result = await tool.health(health_type="all")

    for label in ALL_LABELS:
        assert f"{label}: {CHECK_ERROR_PREFIX} RuntimeError:" in result

    assert "Health check summary: all 11 checks failed" in result
    assert "No health data could be collected." in result
    assert "No health checks were performed." not in result


@pytest.mark.asyncio
async def test_failure_isolated_within_a_single_health_type(install_stub_calcs):
    """Sub-checks of one health type are isolated from each other too."""
    tool = install_stub_calcs({"unused_indexes": RuntimeError("pg_stat_user_indexes denied")})

    result = await tool.health(health_type="index")

    assert f"Invalid index check: {_ok_text('invalid_index_check')}" in result
    assert f"Duplicate index check: {_ok_text('duplicate_index_check')}" in result
    assert f"Index bloat: {_ok_text('index_bloat')}" in result
    assert f"Unused index check: {CHECK_ERROR_PREFIX} RuntimeError: pg_stat_user_indexes denied" in result
    assert "Health check summary: 1 of 4 checks failed (Unused index check)." in result
    # Checks belonging to other health types were not requested and must be absent.
    assert "Connection health" not in result


@pytest.mark.asyncio
async def test_only_requested_checks_run(install_stub_calcs):
    """A comma-separated subset still isolates failures to the requested checks."""
    tool = install_stub_calcs({"connection_health_check": RuntimeError("denied")})

    result = await tool.health(health_type="connection,vacuum")

    assert f"Connection health: {CHECK_ERROR_PREFIX} RuntimeError: denied" in result
    assert f"Vacuum health: {_ok_text('transaction_id_danger_check')}" in result
    assert "Health check summary: 1 of 2 checks failed (Connection health)." in result
    assert "Index bloat" not in result


@pytest.mark.parametrize(
    "health_type",
    ["bogus", "index,bogus", "", "all,nope"],
)
@pytest.mark.asyncio
async def test_invalid_health_type_fails_loudly_as_a_single_error(install_stub_calcs, health_type):
    """A bad health_type is a caller mistake, not a partial failure.

    Nothing ran, so there is no partial output to preserve: the tool returns one
    actionable error instead of folding it into per-check reporting.
    """
    tool = install_stub_calcs()

    result = await tool.health(health_type=health_type)

    assert result.startswith(f"Invalid health types provided: '{health_type}'.")
    assert "Valid values are: all, buffer, connection, constraint, index, replication, sequence, vacuum." in result
    # No check output and no per-check error reporting leaked in.
    assert CHECK_ERROR_PREFIX not in result
    assert "Health check summary" not in result
    assert "stub-ok:" not in result


@pytest.mark.asyncio
async def test_base_exceptions_are_not_swallowed(install_stub_calcs):
    """Cancellation and other BaseExceptions must propagate, not be reported as a check failure."""

    class Interrupt(BaseException):
        pass

    tool = install_stub_calcs({"connection_health_check": Interrupt()})

    with pytest.raises(Interrupt):
        await tool.health(health_type="all")
