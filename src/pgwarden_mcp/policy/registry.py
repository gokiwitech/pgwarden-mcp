"""Registry of every database the server may query.

The server is multi-database. A :class:`ConnectionRegistry` owns one
:class:`~pgwarden_mcp.sql.sql_driver.DbConnPool` and one
:class:`~pgwarden_mcp.policy.engine.PolicyEngine` per configured alias, so a
tool call can name the database it wants and still get exactly the policy that
was configured for it.

Connections are made lazily, on first use of an alias: one unreachable database
must not stop the server from serving the others. :meth:`ConnectionRegistry.connect_all`
warms every pool at startup but never raises - it mirrors the tolerance the
single-database server always had for a database that is temporarily down.

:meth:`ConnectionRegistry.close` is terminal. The server closes the registry on
SIGTERM while tool handlers may still be running, so a registry that merely
closed its pools would be re-opened by the next tool call and leave connections
to a production database behind after shutdown. Once closed, the registry hands
out nothing and connects to nothing.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass

from ..sql.sql_driver import DbConnPool
from ..sql.sql_driver import obfuscate_password
from .engine import PolicyEngine
from .exceptions import PolicyError
from .models import DatabasePolicy
from .models import PolicyConfig

logger = logging.getLogger(__name__)

#: How long a failed connection attempt is remembered before another one is
#: made. Connecting to an unreachable host takes as long as the pool's own
#: timeout (30s by default), and the per-alias lock serialises callers, so
#: without this every concurrent caller of a dead alias waits for all the
#: attempts queued ahead of it. Remembering the failure for a few seconds turns
#: that into one slow caller and N fast failures, while still retrying often
#: enough that a database coming back is picked up on the next tool call.
FAILED_CONNECT_BACKOFF_SECONDS = 5.0

#: How long :meth:`ConnectionRegistry.close` waits for an in-flight connection
#: attempt on one alias before closing its pool anyway. Shutdown must not hang
#: for the full connect timeout of a database that is not answering.
CLOSE_LOCK_TIMEOUT_SECONDS = 5.0


class DatabaseSelectionError(PolicyError):
    """Raised when a tool call does not identify exactly one configured database.

    The message is surfaced verbatim to the calling agent, so it always lists
    the configured aliases: that is what lets the model retry correctly. It
    never contains a connection URL.
    """


class RegistryClosedError(PolicyError):
    """Raised when a database is asked for after the registry has been closed.

    The server closes the registry once, on the way down. A tool call that
    arrives after that must fail rather than silently open a fresh connection
    to the database the operator just asked the server to let go of.
    """


@dataclass
class _RegistryEntry:
    """Everything the registry knows about one alias."""

    alias: str
    policy: DatabasePolicy
    engine: PolicyEngine
    pool: DbConnPool
    # Guards pool creation so two concurrent tool calls against the same cold
    # alias do not both build an AsyncConnectionPool. Also held by close(), so
    # that shutdown cannot cut across a half-built pool.
    lock: asyncio.Lock
    # Monotonic timestamp of the last failed connection attempt, and the
    # (password-obfuscated) message it failed with. Together they are the
    # negative cache described by FAILED_CONNECT_BACKOFF_SECONDS; both are
    # cleared as soon as a connection succeeds.
    last_failure_at: float | None = None
    last_failure_message: str | None = None


@dataclass
class ReloadResult:
    """What changed when a policy config was hot-reloaded."""

    added: list[str]
    updated: list[str]  # same DSN, new policy
    reconnected: list[str]  # DSN changed, pool rebuilt
    removed: list[str]


class ConnectionRegistry:
    """Maps database aliases to their connection pool and policy engine."""

    def __init__(self, config: PolicyConfig | None = None, *, enforce_policy: bool = False) -> None:
        """Build a registry from a policy configuration.

        Args:
            config: The databases this server knows about. ``None`` means
                nothing has been configured yet (the state of the module-level
                registry before ``main()`` runs).
            enforce_policy: Whether the operator actually supplied a policy
                file. When False the configuration is the permissive fallback
                built for a bare ``PGWARDEN_DATABASE_URI`` run, and callers should keep
                the historical un-policed behavior.
        """
        self._config = config
        self._enforce_policy = enforce_policy
        self._entries: dict[str, _RegistryEntry] = {}
        # Set by close() before it takes any lock, and never cleared: shutdown
        # is one-way. Read on the hot path without a lock (a stale False only
        # costs one more re-check under the lock, which is where the decision
        # that matters is actually made).
        self._closed = False

        if config is not None:
            for alias, policy in config.databases.items():
                self._entries[alias] = self._build_entry(alias, policy)

    def _build_entry(self, alias: str, policy: DatabasePolicy) -> _RegistryEntry:
        """Build a fresh registry entry for `alias`, with a not-yet-connected pool."""
        return _RegistryEntry(
            alias=alias,
            policy=policy,
            engine=PolicyEngine(policy, alias=alias),
            # DbConnPool only records the URL here; it connects on first
            # use. connection_dsn() is the supported unwrap of the
            # SecretStr the policy holds - the plaintext goes to the
            # driver and nowhere else.
            pool=DbConnPool(policy.connection_dsn()),
            lock=asyncio.Lock(),
        )

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------

    @property
    def config(self) -> PolicyConfig | None:
        """The configuration this registry was built from, if any."""
        return self._config

    @property
    def enforce_policy(self) -> bool:
        """True when the operator supplied a policy file."""
        return self._enforce_policy

    def aliases(self) -> list[str]:
        """Every configured database alias, sorted."""
        return sorted(self._entries)

    def policy(self, alias: str) -> DatabasePolicy:
        """The policy configured for ``alias``.

        Raises:
            DatabaseSelectionError: If the alias is not configured.
        """
        return self._entries[self.resolve_alias(alias)].policy

    def engine(self, alias: str) -> PolicyEngine:
        """The policy engine guarding ``alias``.

        Raises:
            DatabaseSelectionError: If the alias is not configured.
        """
        return self._entries[self.resolve_alias(alias)].engine

    def __contains__(self, alias: object) -> bool:
        return alias in self._entries

    def __len__(self) -> int:
        return len(self._entries)

    # ------------------------------------------------------------------
    # Alias resolution
    # ------------------------------------------------------------------

    def resolve_alias(self, alias: str | None) -> str:
        """Turn an optional caller-supplied alias into a configured one.

        A single-database server keeps working without the caller ever naming a
        database. With several databases configured the caller must choose, and
        the error says which values are valid so the model can retry.

        Raises:
            DatabaseSelectionError: If nothing is configured, if the alias is
                unknown, or if the alias was omitted while several databases
                are configured.
        """
        known = self.aliases()

        if not known:
            raise DatabaseSelectionError(
                "No database is configured. Start the server with a PGWARDEN_DATABASE_URI or a --config policy file.",
            )

        if alias is None:
            if len(known) == 1:
                return known[0]
            raise DatabaseSelectionError(
                f"This server is configured with {len(known)} databases, so the 'database' parameter is required. "
                f"Valid values: {', '.join(known)}. Call list_databases for details about each one.",
            )

        if alias in self._entries:
            return alias

        # NOTE: never echo connection URLs here - they carry credentials.
        raise DatabaseSelectionError(
            f"Unknown database '{alias}'. Configured databases: {', '.join(known)}. Call list_databases to see them.",
        )

    # ------------------------------------------------------------------
    # Connections
    # ------------------------------------------------------------------

    @property
    def closed(self) -> bool:
        """True once :meth:`close` has been called. Never goes back to False."""
        return self._closed

    async def get(self, alias: str | None = None) -> tuple[DbConnPool, PolicyEngine]:
        """Resolve ``alias`` to a connected pool and its policy engine.

        The pool is created on first use and reused afterwards.

        Raises:
            RegistryClosedError: If the registry has been closed.
            DatabaseSelectionError: If the alias cannot be resolved.
            ValueError: If the database cannot be connected to. The pool stays
                usable, so a later call retries the connection.
        """
        self._raise_if_closed()
        entry = self._entries[self.resolve_alias(alias)]
        await self._ensure_connected(entry)
        return entry.pool, entry.engine

    async def connect_all(self) -> None:
        """Try to connect every configured database, logging - not raising - failures.

        Used at startup so that the common case (everything reachable) fails
        fast and loudly in the log, while an unreachable database still leaves
        a usable server. Failed pools are retried on first use.
        """
        if not self._entries or self._closed:
            return

        await asyncio.gather(*(self._connect_quietly(entry) for entry in self._entries.values()))

    # ------------------------------------------------------------------
    # Reload
    # ------------------------------------------------------------------

    async def reload(self, config: PolicyConfig) -> ReloadResult:
        """Apply a newly loaded policy config, reusing pools whose DSN is unchanged.

        Mutating an existing entry's `policy`/`engine` races a concurrent `get()`,
        but the assignment is atomic: a caller gets cleanly either the old or the
        new engine, never a torn one. Because `get()` returns a snapshot, a query
        already executing finishes under the policy it started with - reload only
        takes effect on the next tool call, which is the correct semantic for a
        guardrail.

        Raises:
            RegistryClosedError: If the registry has been closed.
        """
        self._raise_if_closed()
        old = self._entries
        new_entries: dict[str, _RegistryEntry] = {}
        retired: list[_RegistryEntry] = []
        added: list[str] = []
        updated: list[str] = []
        reconnected: list[str] = []

        for alias, policy in config.databases.items():
            existing = old.get(alias)
            if existing is None:
                new_entries[alias] = self._build_entry(alias, policy)
                added.append(alias)
            elif existing.policy.connection_dsn() != policy.connection_dsn():
                retired.append(existing)
                new_entries[alias] = self._build_entry(alias, policy)
                reconnected.append(alias)
            else:
                existing.policy = policy
                existing.engine = PolicyEngine(policy, alias=alias)
                new_entries[alias] = existing
                updated.append(alias)

        removed = sorted(set(old) - set(config.databases))
        retired.extend(old[alias] for alias in removed)

        self._config = config
        self._entries = new_entries
        self._enforce_policy = True

        # After the swap: no new caller can reach a retired pool.
        for entry in retired:
            await self._close_entry(entry)

        return ReloadResult(added=added, updated=updated, reconnected=reconnected, removed=removed)

    async def close(self) -> None:
        """Close every pool and refuse every later use. Idempotent, never raises.

        The closed flag is set before any pool is touched, so a tool call that
        arrives during shutdown fails instead of building a fresh pool. Each
        pool is then closed while holding that alias's lock, which is the lock
        :meth:`_ensure_connected` holds across ``pool_connect()``: shutdown
        therefore cannot close a half-built pool and leave the connect that is
        still running to hand back a live one. The wait for that lock is
        bounded - see ``CLOSE_LOCK_TIMEOUT_SECONDS`` - and a connect that
        outlives the wait closes its own pool when it finds the registry shut.
        """
        self._closed = True
        for entry in self._entries.values():
            try:
                await self._close_entry(entry)
            except Exception as e:  # pragma: no cover - _close_entry already swallows
                logger.warning("Error closing connection pool for database '%s': %s", entry.alias, obfuscate_password(str(e)))

    async def _close_entry(self, entry: _RegistryEntry) -> None:
        """Close one alias's pool, waiting a bounded time for its lock."""
        acquired = False
        try:
            await asyncio.wait_for(entry.lock.acquire(), timeout=CLOSE_LOCK_TIMEOUT_SECONDS)
            acquired = True
        except asyncio.TimeoutError:
            logger.warning(
                "Timed out waiting for an in-flight connection to database '%s'; closing its pool anyway.",
                entry.alias,
            )

        try:
            await entry.pool.close()
        except Exception as e:  # pragma: no cover - DbConnPool.close already swallows
            logger.warning("Error closing connection pool for database '%s': %s", entry.alias, obfuscate_password(str(e)))
        finally:
            if acquired:
                entry.lock.release()

    def _raise_if_closed(self) -> None:
        """Refuse to serve a database once the registry has been closed."""
        if self._closed:
            raise RegistryClosedError("The server is shutting down and its database connections have been closed.")

    def _raise_if_recently_failed(self, entry: _RegistryEntry) -> None:
        """Fail fast while ``entry``'s last connection failure is still fresh."""
        failed_at = entry.last_failure_at
        if failed_at is None:
            return

        age = time.monotonic() - failed_at
        if age >= FAILED_CONNECT_BACKOFF_SECONDS:
            return

        raise ValueError(
            f"Database '{entry.alias}' could not be connected to {age:.1f}s ago and is not being retried yet: {entry.last_failure_message}"
        )

    async def _ensure_connected(self, entry: _RegistryEntry) -> None:
        """Connect ``entry``'s pool if it is not already valid.

        The double check around the lock keeps the hot path lock-free while
        making sure that concurrent cold starts create a single pool. Both the
        closed flag and the negative cache are re-read under the lock, because
        either can be set by whoever held the lock before us.
        """
        if entry.pool.is_valid:
            return

        self._raise_if_recently_failed(entry)

        async with entry.lock:
            if entry.pool.is_valid:
                return
            self._raise_if_closed()
            self._raise_if_recently_failed(entry)

            try:
                # pool_connect() is idempotent and safe to retry: it resets its own
                # state and closes any half-built pool before raising.
                await entry.pool.pool_connect()
            except Exception as e:
                entry.last_failure_at = time.monotonic()
                entry.last_failure_message = obfuscate_password(str(e)) or repr(e)
                raise

            if self._closed:
                # close() gave up waiting for this lock. The pool it closed is
                # the one this call just rebuilt, so let go of it here rather
                # than leave a live pool behind a shut-down registry.
                await entry.pool.close()
                self._raise_if_closed()

            entry.last_failure_at = None
            entry.last_failure_message = None
            logger.info("Connected to database '%s'", entry.alias)

    async def _connect_quietly(self, entry: _RegistryEntry) -> None:
        """connect_all's per-database worker: log failures instead of raising."""
        try:
            await self._ensure_connected(entry)
        except Exception as e:
            logger.warning(
                "Could not connect to database '%s': %s",
                entry.alias,
                obfuscate_password(str(e)),
            )
            logger.warning(
                "The MCP server will start, but queries against '%s' will fail until it becomes reachable.",
                entry.alias,
            )
