"""Tests for when SqlDriver decides the connection behind it is dead.

A failing statement and a failing connection are not the same event. Only the
second one may invalidate the pool: rebuilding it on every SQL error lets an
agent churn connections against the database by repeating a broken query.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any
from unittest.mock import AsyncMock

import psycopg
import psycopg_pool
import pytest

from pgwarden_mcp.sql.sql_driver import DbConnPool
from pgwarden_mcp.sql.sql_driver import SqlDriver
from pgwarden_mcp.sql.sql_driver import is_infrastructure_error

TEST_URL = "postgresql://user:pw@localhost:5432/db"

#: Errors PostgreSQL answers a bad statement with. The connection that carried
#: the answer is healthy, so none of these may cost the pool.
QUERY_ERRORS: list[tuple[type[Exception], str]] = [
    (psycopg.errors.UndefinedColumn, 'column "nope" does not exist'),
    (psycopg.errors.UndefinedTable, 'relation "nope" does not exist'),
    (psycopg.errors.SyntaxError, 'syntax error at or near "FROM"'),
    (psycopg.errors.DivisionByZero, "division by zero"),
    (psycopg.errors.InsufficientPrivilege, "permission denied for table orders"),
    (psycopg.errors.DatatypeMismatch, "argument of WHERE must be type boolean"),
    # psycopg maps these onto OperationalError, but they are statement-scoped:
    # the connection is fine and the caller is expected to retry the query.
    (psycopg.errors.QueryCanceled, "canceling statement due to statement timeout"),
    (psycopg.errors.DeadlockDetected, "deadlock detected"),
    (psycopg.errors.SerializationFailure, "could not serialize access"),
]

#: Errors that mean the connection - not the statement - failed.
INFRASTRUCTURE_ERRORS: list[tuple[type[BaseException], str]] = [
    (psycopg.OperationalError, "server closed the connection unexpectedly"),
    (psycopg.errors.AdminShutdown, "terminating connection due to administrator command"),
    (psycopg.errors.ConnectionException, "connection exception"),
    (psycopg.InterfaceError, "the connection is closed"),
    (psycopg_pool.PoolTimeout, "couldn't get a connection after 30.00 sec"),
    (asyncio.TimeoutError, "timed out"),
    (ConnectionResetError, "connection reset by peer"),
]


def _ids(cases: Sequence[tuple[type[BaseException], str]]) -> list[str]:
    return [case[0].__name__ for case in cases]


class _FakeCursor:
    """Cursor whose ``execute`` always raises the error under test."""

    def __init__(self, error: BaseException) -> None:
        self._error = error
        self.description: Any = None

    async def __aenter__(self) -> _FakeCursor:
        return self

    async def __aexit__(self, *exc_info: Any) -> bool:
        return False

    async def execute(self, query: Any, params: Any = None) -> None:
        raise self._error


class _FakeConnection:
    """Connection that hands out a cursor which fails."""

    def __init__(self, error: BaseException) -> None:
        self._error = error
        self.rollbacks = 0

    def cursor(self, row_factory: Any = None) -> _FakeCursor:
        return _FakeCursor(self._error)

    async def rollback(self) -> None:
        self.rollbacks += 1

    async def __aenter__(self) -> _FakeConnection:
        return self

    async def __aexit__(self, *exc_info: Any) -> bool:
        return False


class _FakeAsyncPool:
    """Stands in for the psycopg AsyncConnectionPool inside DbConnPool."""

    def __init__(self, connection: _FakeConnection) -> None:
        self._connection = connection

    def connection(self) -> _FakeConnection:
        return self._connection


def _driver_over_failing_pool(error: BaseException) -> tuple[SqlDriver, DbConnPool]:
    """A pooled driver whose next statement raises ``error``."""
    pool = DbConnPool(TEST_URL)
    pool._is_valid = True  # type: ignore[reportPrivateUsage]
    pool.pool_connect = AsyncMock(return_value=_FakeAsyncPool(_FakeConnection(error)))  # type: ignore[method-assign]
    return SqlDriver(conn=pool), pool


# --- classification -------------------------------------------------------


@pytest.mark.parametrize(("error_type", "message"), QUERY_ERRORS, ids=_ids(QUERY_ERRORS))
def test_query_errors_are_not_infrastructure_failures(error_type: type[BaseException], message: str) -> None:
    assert not is_infrastructure_error(error_type(message))


@pytest.mark.parametrize(("error_type", "message"), INFRASTRUCTURE_ERRORS, ids=_ids(INFRASTRUCTURE_ERRORS))
def test_connection_errors_are_infrastructure_failures(error_type: type[BaseException], message: str) -> None:
    assert is_infrastructure_error(error_type(message))


def test_a_valueerror_wrapping_a_connection_failure_is_an_infrastructure_failure() -> None:
    """DbConnPool.pool_connect re-raises a dead host as ``ValueError ... from e``."""
    try:
        try:
            raise psycopg.OperationalError("could not translate host name")
        except psycopg.OperationalError as cause:
            raise ValueError("Connection attempt failed: could not translate host name") from cause
    except ValueError as e:
        assert is_infrastructure_error(e)


def test_a_valueerror_wrapping_a_policy_refusal_is_not_an_infrastructure_failure() -> None:
    """A guardrail rejection reaches the driver as a bare ValueError."""
    assert not is_infrastructure_error(ValueError("Table 'secrets' is not allowed by the active policy"))


def test_a_cause_cycle_does_not_hang_the_walk() -> None:
    first = ValueError("first")
    second = ValueError("second")
    first.__cause__ = second
    second.__cause__ = first

    assert not is_infrastructure_error(first)


# --- what a failing statement costs ---------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(("error_type", "message"), QUERY_ERRORS, ids=_ids(QUERY_ERRORS))
async def test_a_query_error_leaves_the_pool_healthy(error_type: type[BaseException], message: str) -> None:
    driver, pool = _driver_over_failing_pool(error_type(message))

    with pytest.raises(error_type):
        await driver.execute_query("SELECT nope FROM orders")  # type: ignore[arg-type]

    assert pool.is_valid is True
    assert pool.last_error is None


@pytest.mark.asyncio
@pytest.mark.parametrize(("error_type", "message"), INFRASTRUCTURE_ERRORS, ids=_ids(INFRASTRUCTURE_ERRORS))
async def test_a_connection_error_invalidates_the_pool(error_type: type[BaseException], message: str) -> None:
    driver, pool = _driver_over_failing_pool(error_type(message))

    with pytest.raises(error_type):
        await driver.execute_query("SELECT 1")  # type: ignore[arg-type]

    assert pool.is_valid is False
    assert pool.last_error is not None


@pytest.mark.asyncio
async def test_a_failed_connection_attempt_invalidates_the_pool() -> None:
    """pool_connect itself failing is the plainest infrastructure failure there is."""
    cause = psycopg.OperationalError("could not connect to server")
    wrapped = ValueError("Connection attempt failed: could not connect to server")
    wrapped.__cause__ = cause

    pool = DbConnPool(TEST_URL)
    pool._is_valid = True  # type: ignore[reportPrivateUsage]
    pool.pool_connect = AsyncMock(side_effect=wrapped)  # type: ignore[method-assign]
    driver = SqlDriver(conn=pool)

    with pytest.raises(ValueError):
        await driver.execute_query("SELECT 1")  # type: ignore[arg-type]

    assert pool.is_valid is False


@pytest.mark.asyncio
async def test_repeated_query_errors_never_reconnect() -> None:
    """The churn this guards against: a loop of bad SQL must not recycle the pool."""
    driver, pool = _driver_over_failing_pool(psycopg.errors.UndefinedColumn('column "nope" does not exist'))

    for _ in range(5):
        with pytest.raises(psycopg.errors.UndefinedColumn):
            await driver.execute_query("SELECT nope FROM orders")  # type: ignore[arg-type]

    assert pool.is_valid is True
    # One call per query, and every one of them found the pool already valid.
    assert pool.pool_connect.call_count == 5  # type: ignore[attr-defined]


# --- direct (unpooled) connections ----------------------------------------


@pytest.mark.asyncio
async def test_a_query_error_keeps_a_direct_connection() -> None:
    connection = _FakeConnection(psycopg.errors.UndefinedColumn('column "nope" does not exist'))
    driver = SqlDriver(conn=connection)

    with pytest.raises(psycopg.errors.UndefinedColumn):
        await driver.execute_query("SELECT nope FROM orders")  # type: ignore[arg-type]

    assert driver.conn is connection


@pytest.mark.asyncio
async def test_a_connection_error_discards_a_direct_connection() -> None:
    connection = _FakeConnection(psycopg.OperationalError("server closed the connection unexpectedly"))
    driver = SqlDriver(conn=connection)

    with pytest.raises(psycopg.OperationalError):
        await driver.execute_query("SELECT 1")  # type: ignore[arg-type]

    assert driver.conn is None
