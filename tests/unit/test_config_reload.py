"""Tests for `pgwarden_mcp.server.reload_policy` - the SIGHUP entry point.

`registry.reload()`'s own `ReloadResult` classification is covered end to end
in `tests/unit/test_connection_registry.py`; that is deliberately not repeated
here. This file is about `reload_policy`'s own orchestration: it must load and
validate the new config before touching anything (fail closed), serialize
concurrent callers on `_reload_lock`, warn when a reload silently changes what
`execute_sql`'s `readOnlyHint` annotation promised at startup, and call
`registry.reload` then `registry.connect_all` in that order.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from unittest.mock import AsyncMock
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from pydantic import SecretStr

from pgwarden_mcp.policy.exceptions import PolicyConfigError
from pgwarden_mcp.policy.models import AccessMode
from pgwarden_mcp.policy.models import DatabasePolicy
from pgwarden_mcp.policy.models import PolicyConfig
from pgwarden_mcp.policy.registry import ConnectionRegistry
from pgwarden_mcp.policy.registry import ReloadResult
from pgwarden_mcp.server import reload_policy

CONNECTION_URL = "postgresql://u@h/d"

LOGGER_NAME = "pgwarden_mcp.server"


def _config(**databases: DatabasePolicy) -> PolicyConfig:
    return PolicyConfig(databases=databases)


def _database_policy(*, access_mode: AccessMode | None = None) -> DatabasePolicy:
    return DatabasePolicy(connection_url=SecretStr(CONNECTION_URL), access_mode=access_mode)


def _mock_registry() -> MagicMock:
    """A `ConnectionRegistry` stand-in with `reload`/`connect_all` as AsyncMocks."""
    registry = MagicMock(spec=ConnectionRegistry)
    registry.reload = AsyncMock(return_value=ReloadResult(added=[], updated=[], reconnected=[], removed=[]))
    registry.connect_all = AsyncMock()
    return registry


# --- fail closed -------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_failing_reload_never_touches_the_registry(caplog):
    """A broken config must never reach registry.reload / registry.connect_all."""
    registry = _mock_registry()

    with (
        patch("pgwarden_mcp.server.config_path", "/etc/pgwarden/policy.yaml"),
        patch("pgwarden_mcp.server.registry", registry),
        patch("pgwarden_mcp.server.load_policy_config", side_effect=PolicyConfigError("malformed YAML at line 3")),
        caplog.at_level(logging.INFO, logger=LOGGER_NAME),
    ):
        await reload_policy()

    registry.reload.assert_not_called()
    registry.connect_all.assert_not_called()

    error_records = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(error_records) == 1
    assert "malformed YAML at line 3" in error_records[0].message

    # No info-level "Reloaded ..." line must appear alongside the failure.
    assert not any("Reloaded" in r.message for r in caplog.records)


@pytest.mark.asyncio
async def test_a_failing_reload_leaves_aliases_and_policies_untouched(caplog):
    """The same fail-closed guarantee, phrased against a real registry.

    A real ConnectionRegistry (not a mock) makes the "untouched" claim
    concrete: aliases() and policy() must report exactly what they did before
    the failed reload attempt.
    """
    good_config = _config(default=_database_policy())
    real_registry = ConnectionRegistry(good_config, enforce_policy=True)

    with (
        patch("pgwarden_mcp.server.config_path", "/etc/pgwarden/policy.yaml"),
        patch("pgwarden_mcp.server.registry", real_registry),
        patch("pgwarden_mcp.server.load_policy_config", side_effect=PolicyConfigError("missing ${VAR}")),
        caplog.at_level(logging.ERROR, logger=LOGGER_NAME),
    ):
        await reload_policy()

    assert real_registry.aliases() == ["default"]
    assert real_registry.policy("default") is good_config.databases["default"]
    assert any(r.levelno == logging.ERROR for r in caplog.records)


# --- no-op without a config path ---------------------------------------------


@pytest.mark.asyncio
async def test_reload_policy_is_a_no_op_when_config_path_is_none():
    registry = _mock_registry()

    with (
        patch("pgwarden_mcp.server.config_path", None),
        patch("pgwarden_mcp.server.registry", registry),
        patch("pgwarden_mcp.server.load_policy_config") as mock_load,
    ):
        await reload_policy()

    mock_load.assert_not_called()
    registry.reload.assert_not_called()
    registry.connect_all.assert_not_called()


# --- successful reload: ordering and logging ---------------------------------


@pytest.mark.asyncio
async def test_a_successful_reload_calls_reload_then_connect_all_and_logs_the_summary(caplog):
    new_config = _config(x=_database_policy())
    registry = _mock_registry()
    call_order: list[str] = []

    async def fake_reload(cfg: PolicyConfig) -> ReloadResult:
        call_order.append("reload")
        return ReloadResult(added=["x"], updated=[], reconnected=[], removed=[])

    async def fake_connect_all() -> None:
        call_order.append("connect_all")

    registry.reload = AsyncMock(side_effect=fake_reload)
    registry.connect_all = AsyncMock(side_effect=fake_connect_all)

    with (
        patch("pgwarden_mcp.server.config_path", "/etc/pgwarden/policy.yaml"),
        patch("pgwarden_mcp.server.registry", registry),
        patch("pgwarden_mcp.server.load_policy_config", return_value=new_config),
        caplog.at_level(logging.INFO, logger=LOGGER_NAME),
    ):
        await reload_policy()

    registry.reload.assert_awaited_once_with(new_config)
    registry.connect_all.assert_awaited_once()
    assert call_order == ["reload", "connect_all"]

    info_records = [r for r in caplog.records if r.levelno == logging.INFO]
    assert any("Reloaded" in r.message and "x" in r.message for r in info_records)


# --- concurrency: reload_policy serializes on _reload_lock -------------------


@pytest.mark.asyncio
async def test_concurrent_reload_policy_calls_serialize(caplog):
    """Two overlapping reload_policy() calls must never run load_policy_config concurrently.

    The first fake load_policy_config call blocks on an Event until released,
    forcing a second, concurrently-fired reload_policy() call to either wait on
    _reload_lock (correct) or run alongside it (a bug the `active` counter below
    would catch immediately: it would observe `active == 2`).
    """
    registry = _mock_registry()
    registry.reload = AsyncMock(side_effect=lambda cfg: ReloadResult(added=[], updated=["default"], reconnected=[], removed=[]))

    # reload_policy() runs load_policy_config via `asyncio.to_thread`, i.e. on a
    # real worker thread, not as a coroutine - so the fake below is a plain
    # synchronous callable and uses `threading` primitives (not `asyncio` ones)
    # to block and to guard the shared counters. If two calls ever ran this
    # section concurrently without `_reload_lock` serializing them, `active`
    # would observe 2 and `max_active` would catch it.
    release_first = threading.Event()
    first_call_started = threading.Event()
    counters_lock = threading.Lock()
    active = 0
    max_active = 0
    calls = 0

    def fake_load_policy_config(path: str) -> PolicyConfig:
        nonlocal active, max_active, calls
        with counters_lock:
            calls += 1
            this_call = calls
            active += 1
            max_active = max(max_active, active)
        try:
            if this_call == 1:
                first_call_started.set()
                release_first.wait()
            return _config(default=_database_policy())
        finally:
            with counters_lock:
                active -= 1

    loop = asyncio.get_running_loop()

    with (
        patch("pgwarden_mcp.server.config_path", "/etc/pgwarden/policy.yaml"),
        patch("pgwarden_mcp.server.registry", registry),
        patch("pgwarden_mcp.server.load_policy_config", side_effect=fake_load_policy_config),
        caplog.at_level(logging.INFO, logger=LOGGER_NAME),
    ):
        task1 = asyncio.create_task(reload_policy())
        # first_call_started is a threading.Event set from the worker thread;
        # wait for it off the event loop thread so this coroutine doesn't spin.
        await loop.run_in_executor(None, first_call_started.wait)

        task2 = asyncio.create_task(reload_policy())
        task3 = asyncio.create_task(reload_policy())
        # Give task2/task3 a chance to run - if they weren't blocked on
        # _reload_lock, they would race ahead into load_policy_config right now,
        # while task1's call is still parked on release_first.
        await asyncio.sleep(0.01)
        assert active == 1, "task2/task3 entered load_policy_config without waiting for _reload_lock"

        release_first.set()
        await asyncio.gather(task1, task2, task3)

    # The load_policy_config section never had more than one caller inside it
    # at once - this is the actual serialization property under test.
    assert max_active == 1
    assert calls == 3
    assert registry.reload.await_count == 3


# --- stale-annotation warning -------------------------------------------------


@pytest.mark.asyncio
async def test_reload_warns_when_a_database_newly_becomes_effectively_unrestricted(caplog):
    # current_access_mode is UNRESTRICTED so that each database's own
    # access_mode is honored rather than floored to RESTRICTED -
    # effective_access_mode only forces RESTRICTED when the *server default*
    # is RESTRICTED, regardless of what a database asks for.
    startup_config = _config(
        restricted_db=_database_policy(access_mode=AccessMode.RESTRICTED),
    )
    new_config = _config(
        restricted_db=_database_policy(access_mode=AccessMode.RESTRICTED),
        new_db=_database_policy(access_mode=AccessMode.UNRESTRICTED),
    )
    registry = _mock_registry()

    with (
        patch("pgwarden_mcp.server.config_path", "/etc/pgwarden/policy.yaml"),
        patch("pgwarden_mcp.server.registry", registry),
        patch("pgwarden_mcp.server._startup_policy_config", startup_config),
        patch("pgwarden_mcp.server.current_access_mode", AccessMode.UNRESTRICTED),
        patch("pgwarden_mcp.server.load_policy_config", return_value=new_config),
        caplog.at_level(logging.WARNING, logger=LOGGER_NAME),
    ):
        await reload_policy()

    warning_records = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warning_records) == 1
    message = warning_records[0].message
    assert "new_db" in message
    assert "readOnlyHint" in message
    assert "restart" in message


@pytest.mark.asyncio
async def test_reload_is_silent_when_the_unrestricted_set_does_not_grow(caplog):
    """No new effectively-unrestricted alias -> no stale-annotation warning.

    Covers both the identical-set case and the shrinking case (an alias that
    was unrestricted at startup is no longer present) - neither should warn,
    since the warning is only about newly *gaining* unrestricted access.
    """
    startup_config = _config(
        open_db=_database_policy(access_mode=AccessMode.UNRESTRICTED),
        restricted_db=_database_policy(access_mode=AccessMode.RESTRICTED),
    )
    new_config = _config(
        # 'open_db' kept its unrestricted mode (not new), 'restricted_db' is
        # gone entirely (a shrink, not a growth).
        open_db=_database_policy(access_mode=AccessMode.UNRESTRICTED),
    )
    registry = _mock_registry()

    with (
        patch("pgwarden_mcp.server.config_path", "/etc/pgwarden/policy.yaml"),
        patch("pgwarden_mcp.server.registry", registry),
        patch("pgwarden_mcp.server._startup_policy_config", startup_config),
        patch("pgwarden_mcp.server.current_access_mode", AccessMode.UNRESTRICTED),
        patch("pgwarden_mcp.server.load_policy_config", return_value=new_config),
        caplog.at_level(logging.WARNING, logger=LOGGER_NAME),
    ):
        await reload_policy()

    warning_records = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert warning_records == []
