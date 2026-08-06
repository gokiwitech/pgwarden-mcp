import asyncio
from unittest.mock import AsyncMock
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

from pgwarden_mcp.policy.registry import ConnectionRegistry
from pgwarden_mcp.server import AccessMode
from pgwarden_mcp.server import get_sql_driver
from pgwarden_mcp.sql.safe_sql import SafeSqlDriver
from pgwarden_mcp.sql.sql_driver import DbConnPool
from pgwarden_mcp.sql.sql_driver import SqlDriver


@pytest.fixture
def mock_db_connection():
    """Mock database connection pool."""
    conn = MagicMock(spec=DbConnPool)
    conn.is_valid = True
    return conn


def registry_for(pool, engine=None):
    """A ConnectionRegistry stand-in that always hands out `pool` and `engine`."""
    registry = MagicMock(spec=ConnectionRegistry)
    registry.get = AsyncMock(return_value=(pool, engine))
    registry.enforce_policy = engine is not None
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
