"""Backward compatibility for the environment variables renamed to PGWARDEN_*.

When this project was renamed from ``postgres-mcp`` to ``pgwarden-mcp`` its
environment variables were renamed too. ``DATABASE_URI`` in particular is what
every existing deployment (and all of upstream's documentation) sets, so it
still works - it just logs a deprecation warning naming its replacement.

The table has to cover *every* renamed variable, not just the ones read in
``server.main()``: ``PGWARDEN_MASK_SALT`` is resolved down in
``policy.masking`` and ``PGWARDEN_INCLUDE_LANGFUSE_TRACE`` in
``index.presentation``, and a missing salt is a hard startup failure for any
policy that uses the ``hash`` strategy.
"""

import logging

import pytest

from pgwarden_mcp.env_compat import DEPRECATED_ENV_ALIASES
from pgwarden_mcp.env_compat import get_env_with_legacy_fallback

# (current name, pre-rename name) for every variable that keeps an alias.
ALIASED = [
    ("PGWARDEN_DATABASE_URI", "DATABASE_URI"),
    ("PGWARDEN_CONFIG", "POSTGRES_MCP_CONFIG"),
    ("PGWARDEN_MASK_SALT", "POSTGRES_MCP_MASK_SALT"),
    ("PGWARDEN_INCLUDE_LANGFUSE_TRACE", "POSTGRES_MCP_INCLUDE_LANGFUSE_TRACE"),
]


@pytest.fixture(autouse=True)
def clear_env(monkeypatch):
    """Start every test from an environment with none of these names set."""
    for current, legacy in ALIASED:
        monkeypatch.delenv(current, raising=False)
        monkeypatch.delenv(legacy, raising=False)


def test_the_alias_table_matches_the_documented_pairs():
    assert DEPRECATED_ENV_ALIASES == dict(ALIASED)


@pytest.mark.parametrize("current,legacy", ALIASED)
def test_returns_none_when_neither_name_is_set(current, legacy):
    assert get_env_with_legacy_fallback(current) is None


@pytest.mark.parametrize("current,legacy", ALIASED)
def test_the_current_name_is_read_without_a_warning(current, legacy, monkeypatch, caplog):
    monkeypatch.setenv(current, "from-the-new-name")

    with caplog.at_level(logging.WARNING, logger="pgwarden_mcp.env_compat"):
        assert get_env_with_legacy_fallback(current) == "from-the-new-name"

    assert caplog.records == []


@pytest.mark.parametrize("current,legacy", ALIASED)
def test_the_legacy_name_still_works_and_warns(current, legacy, monkeypatch, caplog):
    monkeypatch.setenv(legacy, "from-the-old-name")

    with caplog.at_level(logging.WARNING, logger="pgwarden_mcp.env_compat"):
        assert get_env_with_legacy_fallback(current) == "from-the-old-name"

    assert len(caplog.records) == 1
    message = caplog.records[0].getMessage()
    # The warning has to name both the variable being deprecated and the one to
    # move to, otherwise it does not tell an operator what to change.
    assert legacy in message
    assert current in message
    assert "deprecated" in message.lower()


@pytest.mark.parametrize("current,legacy", ALIASED)
def test_the_current_name_wins_when_both_are_set(current, legacy, monkeypatch, caplog):
    monkeypatch.setenv(current, "from-the-new-name")
    monkeypatch.setenv(legacy, "from-the-old-name")

    with caplog.at_level(logging.WARNING, logger="pgwarden_mcp.env_compat"):
        assert get_env_with_legacy_fallback(current) == "from-the-new-name"

    # No warning: the operator has already migrated, the stale variable is
    # simply still lying around.
    assert caplog.records == []


@pytest.mark.parametrize("current,legacy", ALIASED)
def test_an_explicitly_blank_current_name_is_not_a_fallback(current, legacy, monkeypatch):
    """A blank value is "set", so it must not silently resurrect the old name."""
    monkeypatch.setenv(current, "")
    monkeypatch.setenv(legacy, "from-the-old-name")

    assert get_env_with_legacy_fallback(current) == ""


def test_a_name_with_no_legacy_alias_reads_straight_from_the_environment(monkeypatch):
    monkeypatch.setenv("PGWARDEN_NOT_A_REAL_VARIABLE", "read-directly")

    assert get_env_with_legacy_fallback("PGWARDEN_NOT_A_REAL_VARIABLE") == "read-directly"
    assert get_env_with_legacy_fallback("PGWARDEN_ALSO_NOT_REAL") is None


# --- the injected-mapping form -------------------------------------------
#
# The masking layer and the policy loader both take an ``env`` mapping instead
# of reading ``os.environ`` directly, so the fallback has to work there too -
# otherwise those callers would silently lose it.


@pytest.mark.parametrize("current,legacy", ALIASED)
def test_an_explicit_env_mapping_gets_the_same_fallback(current, legacy, caplog):
    with caplog.at_level(logging.WARNING, logger="pgwarden_mcp.env_compat"):
        assert get_env_with_legacy_fallback(current, {legacy: "from-the-old-name"}) == "from-the-old-name"

    assert len(caplog.records) == 1
    assert legacy in caplog.records[0].getMessage()


@pytest.mark.parametrize("current,legacy", ALIASED)
def test_an_explicit_env_mapping_ignores_the_process_environment(current, legacy, monkeypatch):
    """Passing a mapping means *that* mapping, not it plus os.environ."""
    monkeypatch.setenv(current, "from-the-process")
    monkeypatch.setenv(legacy, "from-the-process-legacy")

    assert get_env_with_legacy_fallback(current, {}) is None


@pytest.mark.parametrize("current,legacy", ALIASED)
def test_the_current_name_wins_inside_an_explicit_env_mapping(current, legacy):
    env = {current: "from-the-new-name", legacy: "from-the-old-name"}

    assert get_env_with_legacy_fallback(current, env) == "from-the-new-name"


# --- the consumers that are not server.py ---------------------------------
#
# PGWARDEN_MASK_SALT is resolved in policy.masking and
# PGWARDEN_INCLUDE_LANGFUSE_TRACE in index.presentation. Neither goes through
# server.main(), so the alias table alone does not prove they honor it.


def test_the_mask_salt_honors_its_legacy_name_from_the_process_environment(monkeypatch):
    from pgwarden_mcp.policy.masking import resolve_mask_salt

    monkeypatch.setenv("POSTGRES_MCP_MASK_SALT", "legacy-salt-value-1234")

    assert resolve_mask_salt() == "legacy-salt-value-1234"


def test_the_mask_salt_honors_its_legacy_name_from_an_injected_mapping():
    from pgwarden_mcp.policy.masking import resolve_mask_salt

    assert resolve_mask_salt(None, {"POSTGRES_MCP_MASK_SALT": "legacy-salt-value-1234"}) == "legacy-salt-value-1234"


def test_the_mask_salt_prefers_the_current_name_over_the_legacy_one(monkeypatch):
    from pgwarden_mcp.policy.masking import resolve_mask_salt

    monkeypatch.setenv("PGWARDEN_MASK_SALT", "current-salt-value-1234")
    monkeypatch.setenv("POSTGRES_MCP_MASK_SALT", "legacy-salt-value-1234")

    assert resolve_mask_salt() == "current-salt-value-1234"


def test_a_hash_rule_starts_with_only_the_legacy_salt_exported(monkeypatch):
    """The whole point: a deployment on the old name must not fail to start."""
    from pgwarden_mcp.policy.masking import apply_mask
    from pgwarden_mcp.policy.masking import validate_mask_rule

    monkeypatch.setenv("POSTGRES_MCP_MASK_SALT", "legacy-salt-value-1234")

    validate_mask_rule({"strategy": "hash"})
    assert apply_mask({"strategy": "hash"}, "value") is not None


@pytest.mark.parametrize("name", ["PGWARDEN_INCLUDE_LANGFUSE_TRACE", "POSTGRES_MCP_INCLUDE_LANGFUSE_TRACE"])
def test_the_langfuse_toggle_reads_either_name(name, monkeypatch):
    monkeypatch.delenv("PGWARDEN_INCLUDE_LANGFUSE_TRACE", raising=False)
    monkeypatch.delenv("POSTGRES_MCP_INCLUDE_LANGFUSE_TRACE", raising=False)
    monkeypatch.setenv(name, "false")

    assert get_env_with_legacy_fallback("PGWARDEN_INCLUDE_LANGFUSE_TRACE") == "false"
