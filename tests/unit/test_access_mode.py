import asyncio
from unittest.mock import AsyncMock
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from pydantic import SecretStr

from pgwarden_mcp.policy import DatabasePolicy
from pgwarden_mcp.policy import PolicyEngine
from pgwarden_mcp.policy.registry import ConnectionRegistry
from pgwarden_mcp.server import AccessMode
from pgwarden_mcp.server import get_sql_driver
from pgwarden_mcp.sql.safe_sql import SafeSqlDriver
from pgwarden_mcp.sql.sql_driver import DbConnPool
from pgwarden_mcp.sql.sql_driver import SqlDriver

CONNECTION_URL = "postgresql://u@h/d"


@pytest.fixture
def mock_db_connection():
    """Mock database connection pool."""
    conn = MagicMock(spec=DbConnPool)
    conn.is_valid = True
    return conn


def registry_for(pool, engine=None, database_policy=None, enforce_policy=False):
    """A ConnectionRegistry stand-in that always hands out `pool` and `engine` from `get()`.

    `database_policy` defaults to a real `DatabasePolicy` with `access_mode=None` (the
    permissive fallback shape) rather than a bare `MagicMock`: `get_sql_driver` reads
    `.access_mode` off it through `!=`/`or` comparisons against the real `AccessMode` enum,
    and a loose `MagicMock()` would satisfy those comparisons without actually exercising
    the per-database logic.

    `engine` defaults to a real `PolicyEngine` built from that policy - the real
    `ConnectionRegistry._build_entry` always builds one, whether or not a policy file was
    supplied; `get_sql_driver` reads the policy straight off it (`engine.policy`), so a
    `None` engine here would not match what the real registry ever returns.
    `enforce_policy`, not the engine's presence, is what decides whether it gets policed.
    """
    if database_policy is None:
        database_policy = DatabasePolicy(connection_url=SecretStr(CONNECTION_URL))
    if engine is None:
        engine = PolicyEngine(database_policy)
    registry = MagicMock(spec=ConnectionRegistry)
    registry.get = AsyncMock(return_value=(pool, engine))
    registry.enforce_policy = enforce_policy
    return registry


@pytest.mark.parametrize(
    "access_mode,expected_driver_type",
    [
        (AccessMode.UNRESTRICTED, SqlDriver),
        (AccessMode.RESTRICTED, SafeSqlDriver),
    ],
)
@pytest.mark.asyncio
async def test_get_sql_driver_returns_correct_driver(access_mode, expected_driver_type, mock_db_connection):
    """Test that get_sql_driver returns the correct driver type based on access mode."""
    with (
        patch("pgwarden_mcp.server.current_access_mode", access_mode),
        patch("pgwarden_mcp.server.registry", registry_for(mock_db_connection)),
    ):
        driver = await get_sql_driver()
        assert isinstance(driver, expected_driver_type)

        # When in RESTRICTED mode, verify timeout is set
        if access_mode == AccessMode.RESTRICTED:
            assert isinstance(driver, SafeSqlDriver)
            assert driver.timeout == 30


@pytest.mark.asyncio
async def test_get_sql_driver_sets_timeout_in_restricted_mode(mock_db_connection):
    """Test that get_sql_driver sets the timeout in restricted mode."""
    with (
        patch("pgwarden_mcp.server.current_access_mode", AccessMode.RESTRICTED),
        patch("pgwarden_mcp.server.registry", registry_for(mock_db_connection)),
    ):
        driver = await get_sql_driver()
        assert isinstance(driver, SafeSqlDriver)
        assert driver.timeout == 30
        assert hasattr(driver, "sql_driver")


@pytest.mark.asyncio
async def test_get_sql_driver_in_unrestricted_mode_no_timeout(mock_db_connection):
    """Test that get_sql_driver in unrestricted mode is a regular SqlDriver."""
    with (
        patch("pgwarden_mcp.server.current_access_mode", AccessMode.UNRESTRICTED),
        patch("pgwarden_mcp.server.registry", registry_for(mock_db_connection)),
    ):
        driver = await get_sql_driver()
        assert isinstance(driver, SqlDriver)
        assert not hasattr(driver, "timeout")


# --- the full per-database access-mode behavior matrix ---------------------
#
# `effective_access_mode` treats the CLI `--access-mode` flag as a floor, never a
# ceiling, and a database's own `access_mode` can only tighten it - never loosen
# it. `get_sql_driver` layers a second, independent decision on top: whether a
# `PolicyEngine` is actually threaded into the `SafeSqlDriver` it returns, which
# depends on whether a policy file was loaded (`registry.enforce_policy`) *and*
# the database was not explicitly opted out (`access_mode: unrestricted`). The
# six rows below are the design doc's behavior matrix; each fixes both
# decisions independently so that flipping either one changes the outcome.


@pytest.mark.parametrize(
    "server_default,db_access_mode,has_policy_file,expected_driver_type,expected_policy_engine",
    [
        # server_default=UNRESTRICTED, db=UNRESTRICTED, policy file present -> plain SqlDriver.
        (AccessMode.UNRESTRICTED, AccessMode.UNRESTRICTED, True, SqlDriver, "n/a"),
        # server_default=RESTRICTED, db=UNRESTRICTED, policy file present -> the flag floors
        # it to SafeSqlDriver, but the database opted out of its own engine.
        (AccessMode.RESTRICTED, AccessMode.UNRESTRICTED, True, SafeSqlDriver, None),
        # server_default=UNRESTRICTED, db=RESTRICTED, policy file present -> the database's
        # own mode tightens the floor and the real engine is threaded through.
        (AccessMode.UNRESTRICTED, AccessMode.RESTRICTED, True, SafeSqlDriver, "engine"),
        # server_default=RESTRICTED, db=RESTRICTED, policy file present -> both agree.
        (AccessMode.RESTRICTED, AccessMode.RESTRICTED, True, SafeSqlDriver, "engine"),
        # server_default=UNRESTRICTED, db access_mode unset, policy file present -> regression
        # guard: an unset per-database access_mode must still be policed under a policy file.
        (AccessMode.UNRESTRICTED, None, True, SafeSqlDriver, "engine"),
        # No policy file at all (registry.enforce_policy=False): today's pre-Feature-1
        # behavior, unaffected by the (unset) per-database access_mode.
        (AccessMode.UNRESTRICTED, None, False, SqlDriver, "n/a"),
        (AccessMode.RESTRICTED, None, False, SafeSqlDriver, None),
    ],
    ids=[
        "flag=unrestricted,db=unrestricted,policy-file -> SqlDriver",
        "flag=restricted,db=unrestricted,policy-file -> SafeSqlDriver(engine=None), floor wins",
        "flag=unrestricted,db=restricted,policy-file -> SafeSqlDriver(engine)",
        "flag=restricted,db=restricted,policy-file -> SafeSqlDriver(engine)",
        "flag=unrestricted,db=unset,policy-file -> SafeSqlDriver(engine), regression guard",
        "no-policy-file,flag=unrestricted -> SqlDriver",
        "no-policy-file,flag=restricted -> SafeSqlDriver(engine=None)",
    ],
)
@pytest.mark.asyncio
async def test_get_sql_driver_behavior_matrix(
    server_default,
    db_access_mode,
    has_policy_file,
    expected_driver_type,
    expected_policy_engine,
    mock_db_connection,
):
    """Every row of the design doc's per-database access-mode behavior matrix.

    `database_policy` and `engine` are real `DatabasePolicy` / `PolicyEngine` instances, not
    mocks: `get_sql_driver` compares `database_policy.access_mode` against the real
    `AccessMode` enum, and the `is` check on `driver.policy_engine` below is only meaningful
    against a real object identity.
    """
    database_policy = DatabasePolicy(connection_url=SecretStr(CONNECTION_URL), access_mode=db_access_mode)
    engine = PolicyEngine(database_policy)

    with (
        patch("pgwarden_mcp.server.current_access_mode", server_default),
        patch(
            "pgwarden_mcp.server.registry",
            registry_for(mock_db_connection, engine=engine, database_policy=database_policy, enforce_policy=has_policy_file),
        ),
    ):
        driver = await get_sql_driver()

    assert isinstance(driver, expected_driver_type)
    if isinstance(driver, SafeSqlDriver):
        if expected_policy_engine == "engine":
            assert driver.policy_engine is engine
        else:
            assert driver.policy_engine is expected_policy_engine  # None
    else:
        # A plain SqlDriver never carries a policy engine at all - there is nothing to assert
        # beyond the type, which is what "n/a" in the matrix means.
        assert not hasattr(driver, "policy_engine")


@pytest.mark.asyncio
async def test_get_sql_driver_reads_the_policy_off_the_returned_engine_not_a_second_lookup(mock_db_connection):
    """Regression test for a torn read: `get_sql_driver` must derive `database_policy`
    from `database_policy_engine.policy`, not from an independent `registry.policy(alias)`
    call. Two separate lookups into `ConnectionRegistry._entries` can straddle a
    `SIGHUP` reload that changes a database's DSN - `registry.get()` can return an
    engine captured before the reload's entry swap while a fresh `registry.policy()`
    call right after would already see the entry the swap put in its place, pairing
    the old engine with the new policy's access_mode.

    `registry.policy` here is rigged to return a policy that disagrees with the one
    actually bound to `engine`, standing in for exactly that stale/fresh mismatch. If
    `get_sql_driver` ever reads it, this test must catch it.
    """
    database_policy = DatabasePolicy(connection_url=SecretStr(CONNECTION_URL), access_mode=AccessMode.RESTRICTED)
    engine = PolicyEngine(database_policy)
    mismatched_policy = DatabasePolicy(connection_url=SecretStr(CONNECTION_URL), access_mode=AccessMode.UNRESTRICTED)

    registry = MagicMock(spec=ConnectionRegistry)
    registry.get = AsyncMock(return_value=(mock_db_connection, engine))
    registry.enforce_policy = True
    registry.policy = MagicMock(return_value=mismatched_policy)

    with (
        patch("pgwarden_mcp.server.current_access_mode", AccessMode.UNRESTRICTED),
        patch("pgwarden_mcp.server.registry", registry),
    ):
        driver = await get_sql_driver()

    registry.policy.assert_not_called()
    assert isinstance(driver, SafeSqlDriver)
    assert driver.policy_engine is engine


@pytest.mark.asyncio
async def test_command_line_parsing():
    """Test that command-line arguments correctly set the access mode."""
    import sys

    from pgwarden_mcp.server import main

    # Mock sys.argv and asyncio.run
    original_argv = sys.argv
    original_run = asyncio.run

    try:
        # Test with --access-mode=restricted
        sys.argv = [
            "pgwarden_mcp",
            "postgresql://user:password@localhost/db",
            "--access-mode=restricted",
        ]
        asyncio.run = AsyncMock()

        with (
            patch("pgwarden_mcp.server.current_access_mode", AccessMode.UNRESTRICTED),
            patch("pgwarden_mcp.server.ConnectionRegistry.connect_all", AsyncMock()),
            patch("pgwarden_mcp.server.mcp.run_stdio_async", AsyncMock()),
            patch("pgwarden_mcp.server.shutdown", AsyncMock()),
        ):
            # Reset the current_access_mode to UNRESTRICTED
            import pgwarden_mcp.server

            pgwarden_mcp.server.current_access_mode = AccessMode.UNRESTRICTED

            # Run main (partially mocked to avoid actual connection)
            try:
                await main()
            except Exception:
                pass

            # Verify the mode was changed to RESTRICTED
            assert pgwarden_mcp.server.current_access_mode == AccessMode.RESTRICTED

    finally:
        # Restore original values
        sys.argv = original_argv
        asyncio.run = original_run
