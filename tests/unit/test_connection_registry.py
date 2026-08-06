"""Tests for the multi-database connection registry."""

from __future__ import annotations

import asyncio
from typing import ClassVar
from typing import Optional
from unittest.mock import AsyncMock
from unittest.mock import patch

import pytest
from pydantic import SecretStr

from pgwarden_mcp.policy import registry as registry_module
from pgwarden_mcp.policy.engine import PolicyEngine
from pgwarden_mcp.policy.loader import build_default_policy_config
from pgwarden_mcp.policy.models import DatabasePolicy
from pgwarden_mcp.policy.models import PolicyConfig
from pgwarden_mcp.policy.models import TablePolicy
from pgwarden_mcp.policy.registry import ConnectionRegistry
from pgwarden_mcp.policy.registry import DatabaseSelectionError
from pgwarden_mcp.policy.registry import RegistryClosedError

# A password that must never show up in anything the registry says.
SECRET = "sup3rs3cr3t"

SINGLE_URL = f"postgresql://user:{SECRET}@analytics.example.com:5432/analytics"
BILLING_URL = f"postgresql://user:{SECRET}@billing.example.com:5432/billing"


class FakePool:
    """Stand-in for DbConnPool that records connect/close calls instead of dialing out."""

    # connection_url -> instance, so tests can reach the pool of a given alias.
    instances: ClassVar[dict[str, FakePool]] = {}

    def __init__(self, connection_url: Optional[str] = None) -> None:  # noqa: UP007
        self.connection_url = connection_url
        self.connect_calls = 0
        self.close_calls = 0
        self.fail = False
        self.delay = 0.0
        # Raised by close(), to check that shutdown swallows it.
        self.close_error: Optional[Exception] = None  # noqa: UP007
        # Set as soon as a connection attempt begins, so a test can join an
        # in-flight connect without sleeping on a guess.
        self.connect_started = asyncio.Event()
        self._is_valid = False
        if connection_url is not None:
            FakePool.instances[connection_url] = self

    @property
    def is_valid(self) -> bool:
        return self._is_valid

    async def pool_connect(self, connection_url: Optional[str] = None) -> object:  # noqa: UP007
        self.connect_calls += 1
        self.connect_started.set()
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.fail:
            self._is_valid = False
            raise ValueError(f"Connection attempt failed: could not translate host name for {self.connection_url}")
        self._is_valid = True
        return object()

    async def close(self) -> None:
        self.close_calls += 1
        self._is_valid = False
        if self.close_error is not None:
            raise self.close_error


@pytest.fixture
def no_connect_backoff(monkeypatch):
    """Retry a failed alias immediately, instead of after the usual few seconds."""
    monkeypatch.setattr(registry_module, "FAILED_CONNECT_BACKOFF_SECONDS", 0.0)


@pytest.fixture
def fake_pools():
    """Make ConnectionRegistry build FakePools instead of real connection pools."""
    FakePool.instances = {}
    with patch("pgwarden_mcp.policy.registry.DbConnPool", FakePool):
        yield FakePool.instances


def multi_config() -> PolicyConfig:
    """Two databases, so that an alias is required."""
    return PolicyConfig(
        databases={
            "analytics": DatabasePolicy(
                connection_url=SecretStr(SINGLE_URL),
                allowed_schemas=["public"],
                tables={"orders": TablePolicy()},
            ),
            "billing": DatabasePolicy(
                connection_url=SecretStr(BILLING_URL),
                allowed_schemas=["public"],
                tables={"invoices": TablePolicy()},
            ),
        }
    )


# --- alias resolution -----------------------------------------------------


@pytest.mark.asyncio
async def test_single_database_resolves_without_an_alias(fake_pools):
    registry = ConnectionRegistry(build_default_policy_config(SINGLE_URL))

    assert registry.aliases() == ["default"]

    pool, engine = await registry.get()

    assert pool is fake_pools[SINGLE_URL]
    assert isinstance(engine, PolicyEngine)
    assert engine.alias == "default"


@pytest.mark.asyncio
async def test_single_database_also_resolves_by_name(fake_pools):
    registry = ConnectionRegistry(build_default_policy_config(SINGLE_URL))

    pool, _ = await registry.get("default")

    assert pool is fake_pools[SINGLE_URL]


@pytest.mark.asyncio
async def test_multiple_databases_require_an_alias(fake_pools):
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)

    with pytest.raises(DatabaseSelectionError) as excinfo:
        await registry.get()

    message = str(excinfo.value)
    assert "required" in message
    # The valid choices have to be in the message: that is what lets the caller retry.
    assert "analytics" in message
    assert "billing" in message


@pytest.mark.asyncio
async def test_each_alias_gets_its_own_pool_and_engine(fake_pools):
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)

    analytics_pool, analytics_engine = await registry.get("analytics")
    billing_pool, billing_engine = await registry.get("billing")

    assert analytics_pool is not billing_pool
    assert analytics_pool is fake_pools[SINGLE_URL]
    assert billing_pool is fake_pools[BILLING_URL]
    assert analytics_engine.alias == "analytics"
    assert billing_engine.alias == "billing"
    assert analytics_engine.is_table_allowed("public", "orders")
    assert not analytics_engine.is_table_allowed("public", "invoices")


@pytest.mark.asyncio
async def test_unknown_alias_lists_the_valid_ones(fake_pools):
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)

    with pytest.raises(DatabaseSelectionError) as excinfo:
        await registry.get("warehouse")

    message = str(excinfo.value)
    assert "warehouse" in message
    assert "analytics" in message
    assert "billing" in message


@pytest.mark.asyncio
async def test_empty_registry_reports_that_nothing_is_configured():
    registry = ConnectionRegistry()

    assert registry.aliases() == []
    assert registry.config is None
    assert registry.enforce_policy is False

    with pytest.raises(DatabaseSelectionError) as excinfo:
        await registry.get()

    assert "No database is configured" in str(excinfo.value)


def test_alias_errors_never_leak_credentials(fake_pools):
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)

    messages = []
    for alias in (None, "warehouse"):
        with pytest.raises(DatabaseSelectionError) as excinfo:
            registry.resolve_alias(alias)
        messages.append(str(excinfo.value))

    for message in messages:
        assert SECRET not in message
        assert "postgresql://" not in message
        assert "example.com" not in message


# --- lazy connection ------------------------------------------------------


def test_construction_does_not_connect():
    """Building the registry must not touch the network.

    One dead database would otherwise stop the whole server from starting.
    """
    with patch("pgwarden_mcp.policy.registry.DbConnPool.pool_connect", AsyncMock()) as mock_connect:
        registry = ConnectionRegistry(multi_config(), enforce_policy=True)

        assert registry.aliases() == ["analytics", "billing"]
        mock_connect.assert_not_awaited()


@pytest.mark.asyncio
async def test_pool_is_connected_on_first_use_and_reused(fake_pools):
    registry = ConnectionRegistry(build_default_policy_config(SINGLE_URL))
    pool = None

    for _ in range(3):
        pool, _ = await registry.get()

    assert pool is not None
    assert pool.connect_calls == 1  # type: ignore[attr-defined]
    assert pool.is_valid


@pytest.mark.asyncio
async def test_concurrent_cold_start_connects_only_once(fake_pools):
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)
    pool = fake_pools[SINGLE_URL]
    # Force the two callers to overlap inside pool_connect.
    pool.delay = 0.05

    results = await asyncio.gather(*(registry.get("analytics") for _ in range(5)))

    assert pool.connect_calls == 1
    assert all(result[0] is pool for result in results)


# --- connect_all ----------------------------------------------------------


@pytest.mark.asyncio
async def test_connect_all_connects_every_database(fake_pools):
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)

    await registry.connect_all()

    assert fake_pools[SINGLE_URL].is_valid
    assert fake_pools[BILLING_URL].is_valid


@pytest.mark.asyncio
async def test_connect_all_tolerates_an_unreachable_database(fake_pools):
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)
    fake_pools[BILLING_URL].fail = True

    # Must not raise: the reachable databases stay usable.
    await registry.connect_all()

    assert fake_pools[SINGLE_URL].is_valid
    assert not fake_pools[BILLING_URL].is_valid

    pool, _ = await registry.get("analytics")
    assert pool is fake_pools[SINGLE_URL]

    with pytest.raises(ValueError):
        await registry.get("billing")


@pytest.mark.asyncio
async def test_a_failed_pool_is_retried_later(fake_pools, no_connect_backoff):
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)
    billing = fake_pools[BILLING_URL]
    billing.fail = True

    await registry.connect_all()
    assert billing.connect_calls == 1

    # The database comes back.
    billing.fail = False
    pool, _ = await registry.get("billing")

    assert pool is billing
    assert billing.connect_calls == 2
    assert billing.is_valid


@pytest.mark.asyncio
async def test_connect_all_on_an_empty_registry_is_a_no_op():
    await ConnectionRegistry().connect_all()


# --- shutdown -------------------------------------------------------------


@pytest.mark.asyncio
async def test_close_closes_every_pool(fake_pools):
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)
    await registry.connect_all()

    await registry.close()

    assert fake_pools[SINGLE_URL].close_calls == 1
    assert fake_pools[BILLING_URL].close_calls == 1
    assert not fake_pools[SINGLE_URL].is_valid
    assert not fake_pools[BILLING_URL].is_valid


@pytest.mark.asyncio
async def test_close_closes_pools_that_were_never_connected(fake_pools):
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)

    await registry.close()

    assert fake_pools[SINGLE_URL].close_calls == 1
    assert fake_pools[BILLING_URL].close_calls == 1


@pytest.mark.asyncio
async def test_close_during_an_in_flight_connect_leaves_no_live_pool(fake_pools):
    """Shutdown must not race a cold start into leaving a connected pool behind.

    The server closes the registry on SIGTERM while tool handlers are still
    running, so a connect that started just before then must not finish into a
    usable pool afterwards.
    """
    registry = ConnectionRegistry(build_default_policy_config(SINGLE_URL))
    pool = fake_pools[SINGLE_URL]
    pool.delay = 0.05

    in_flight = asyncio.create_task(registry.get())
    await pool.connect_started.wait()

    await registry.close()

    with pytest.raises(RegistryClosedError):
        await in_flight

    assert not pool.is_valid
    assert registry.closed


@pytest.mark.asyncio
async def test_close_does_not_wait_forever_for_a_hung_connect(fake_pools, monkeypatch):
    """A database that is not answering must not hold shutdown open.

    close() gives up on the lock, closes the pool anyway, and the connect that
    outlives it closes what it built rather than leaving it connected.
    """
    monkeypatch.setattr(registry_module, "CLOSE_LOCK_TIMEOUT_SECONDS", 0.01)
    registry = ConnectionRegistry(build_default_policy_config(SINGLE_URL))
    pool = fake_pools[SINGLE_URL]
    pool.delay = 0.1

    in_flight = asyncio.create_task(registry.get())
    await pool.connect_started.wait()

    await registry.close()
    assert pool.close_calls == 1

    with pytest.raises(RegistryClosedError):
        await in_flight

    assert not pool.is_valid
    assert pool.close_calls == 2


@pytest.mark.asyncio
async def test_get_after_close_does_not_reopen_a_pool(fake_pools):
    """A late tool call must fail, not dial production back up."""
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)
    await registry.connect_all()
    pool = fake_pools[SINGLE_URL]
    connects_before_shutdown = pool.connect_calls

    await registry.close()

    with pytest.raises(RegistryClosedError) as excinfo:
        await registry.get("analytics")

    assert "shutting down" in str(excinfo.value)
    assert pool.connect_calls == connects_before_shutdown
    assert not pool.is_valid


@pytest.mark.asyncio
async def test_connect_all_after_close_reopens_nothing(fake_pools):
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)
    await registry.close()

    await registry.connect_all()

    for url in (SINGLE_URL, BILLING_URL):
        assert fake_pools[url].connect_calls == 0
        assert not fake_pools[url].is_valid


@pytest.mark.asyncio
async def test_close_is_idempotent_and_never_raises(fake_pools):
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)
    await registry.connect_all()

    for _ in range(3):
        await registry.close()

    assert registry.closed
    for url in (SINGLE_URL, BILLING_URL):
        assert not fake_pools[url].is_valid


@pytest.mark.asyncio
async def test_close_swallows_a_pool_that_fails_to_close(fake_pools):
    """One pool that cannot be closed must not abort the rest of the shutdown."""
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)
    await registry.connect_all()
    fake_pools[SINGLE_URL].close_error = RuntimeError(f"boom while closing {SINGLE_URL}")

    await registry.close()

    assert fake_pools[BILLING_URL].close_calls == 1
    assert not fake_pools[BILLING_URL].is_valid


@pytest.mark.asyncio
async def test_close_never_leaks_a_password_from_a_failing_pool(fake_pools, caplog):
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)
    fake_pools[SINGLE_URL].close_error = RuntimeError(f"boom while closing {SINGLE_URL}")

    with caplog.at_level("WARNING"):
        await registry.close()

    assert SECRET not in caplog.text


@pytest.mark.asyncio
async def test_closing_an_empty_registry_is_a_no_op():
    registry = ConnectionRegistry()

    await registry.close()

    assert registry.closed


# --- failed connections are not retried in a tight loop -------------------


@pytest.mark.asyncio
async def test_a_fresh_failure_is_not_immediately_retried(fake_pools):
    """A known-dead alias fails fast instead of waiting out another connect."""
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)
    billing = fake_pools[BILLING_URL]
    billing.fail = True

    with pytest.raises(ValueError):
        await registry.get("billing")
    with pytest.raises(ValueError) as excinfo:
        await registry.get("billing")

    assert billing.connect_calls == 1
    message = str(excinfo.value)
    assert "billing" in message
    assert SECRET not in message


@pytest.mark.asyncio
async def test_the_failure_is_forgotten_once_the_backoff_expires(fake_pools, monkeypatch):
    monkeypatch.setattr(registry_module, "FAILED_CONNECT_BACKOFF_SECONDS", 0.01)
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)
    billing = fake_pools[BILLING_URL]
    billing.fail = True

    with pytest.raises(ValueError):
        await registry.get("billing")

    await asyncio.sleep(0.02)
    billing.fail = False
    pool, _ = await registry.get("billing")

    assert pool is billing
    assert billing.connect_calls == 2
    assert billing.is_valid


@pytest.mark.asyncio
async def test_concurrent_callers_of_a_dead_alias_connect_once(fake_pools):
    """N callers of an unreachable alias must not queue up N connect attempts."""
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)
    billing = fake_pools[BILLING_URL]
    billing.fail = True
    billing.delay = 0.05

    results = await asyncio.gather(*(registry.get("billing") for _ in range(5)), return_exceptions=True)

    assert billing.connect_calls == 1
    assert all(isinstance(result, ValueError) for result in results)


@pytest.mark.asyncio
async def test_a_successful_connect_clears_an_earlier_failure(fake_pools, monkeypatch):
    """A recovered alias must not be held back by the failure it recovered from."""
    monkeypatch.setattr(registry_module, "FAILED_CONNECT_BACKOFF_SECONDS", 0.01)
    registry = ConnectionRegistry(multi_config(), enforce_policy=True)
    billing = fake_pools[BILLING_URL]
    billing.fail = True

    with pytest.raises(ValueError):
        await registry.get("billing")

    await asyncio.sleep(0.02)
    billing.fail = False
    await registry.get("billing")

    # The pool dies again (a lost connection invalidates it) and must reconnect
    # straight away: the old failure is history.
    monkeypatch.setattr(registry_module, "FAILED_CONNECT_BACKOFF_SECONDS", 60.0)
    billing._is_valid = False
    await registry.get("billing")

    assert billing.connect_calls == 3
    assert billing.is_valid
