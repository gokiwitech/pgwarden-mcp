import textwrap

import pytest

from pgwarden_mcp.policy import DEFAULT_ALLOWED_SYSTEM_CATALOGS
from pgwarden_mcp.policy import PolicyConfigError
from pgwarden_mcp.policy import build_default_policy_config
from pgwarden_mcp.policy import interpolate_env_vars
from pgwarden_mcp.policy import load_policy_config
from pgwarden_mcp.policy import parse_policy_config
from pgwarden_mcp.policy.loader import interpolate_parsed_env_vars

MINIMAL_CONFIG = textwrap.dedent(
    """
    databases:
      main:
        connection_url: "postgresql://user@localhost/main"
        tables:
          users: {}
    """
)


def write_config(tmp_path, content: str, name: str = "policy.yaml"):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


# --- env var interpolation ------------------------------------------------


def test_interpolate_substitutes_values():
    assert interpolate_env_vars("url: ${HOST}:${PORT}", {"HOST": "db", "PORT": "5432"}) == "url: db:5432"


def test_interpolate_leaves_text_without_references_alone():
    assert interpolate_env_vars("plain text $ {NOT_A_REF} $VAR", {}) == "plain text $ {NOT_A_REF} $VAR"


def test_interpolate_missing_var_raises_and_names_every_missing_var():
    with pytest.raises(PolicyConfigError) as exc_info:
        interpolate_env_vars("${PGPASSWORD} ${PGUSER} ${PGPASSWORD}", {"OTHER": "x"})

    message = str(exc_info.value)
    assert "PGPASSWORD" in message
    assert "PGUSER" in message


def test_interpolate_does_not_substitute_empty_string_for_missing_var():
    """A blank substitution would silently produce a broken connection URL."""
    with pytest.raises(PolicyConfigError):
        interpolate_env_vars("postgresql://u:${PGPASSWORD}@host/db", {})


def test_load_interpolates_from_the_process_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("TEST_POLICY_PASSWORD", "s3cret")
    path = write_config(
        tmp_path,
        textwrap.dedent(
            """
            databases:
              main:
                connection_url: "postgresql://u:${TEST_POLICY_PASSWORD}@host/db"
                tables:
                  users: {}
            """
        ),
    )

    config = load_policy_config(path)
    assert config.databases["main"].connection_dsn() == "postgresql://u:s3cret@host/db"


def test_load_missing_env_var_fails_loudly(tmp_path, monkeypatch):
    monkeypatch.delenv("TEST_POLICY_ABSENT", raising=False)
    path = write_config(
        tmp_path,
        textwrap.dedent(
            """
            databases:
              main:
                connection_url: "postgresql://u:${TEST_POLICY_ABSENT}@host/db"
                tables:
                  users: {}
            """
        ),
    )

    with pytest.raises(PolicyConfigError, match="TEST_POLICY_ABSENT"):
        load_policy_config(path)


# --- env values are data, never policy structure --------------------------
#
# Interpolation runs on the parsed document, not on the file text, so whatever
# an environment variable contains can only ever land inside the one scalar
# that referenced it. These tests fire the payloads that worked against the
# text-first order at the config below and check that nothing but that scalar
# moved.

INTERPOLATED_CONFIG = textwrap.dedent(
    """
    databases:
      main:
        connection_url: "${DB_URI}"
        tables:
          users: {}
    """
)


def test_an_env_value_cannot_turn_off_a_guardrail(tmp_path):
    """A quote plus a newline used to close the scalar and keep parsing."""
    payload = 'postgresql://u:p@h/d"\n    enforce_row_limits: false\n    max_row_limit: 100000\n    # '
    path = write_config(tmp_path, INTERPOLATED_CONFIG)

    config = load_policy_config(path, env={"DB_URI": payload})

    database = config.databases["main"]
    assert database.enforce_row_limits is True
    assert database.max_row_limit == 5000
    # The whole payload stayed inside the scalar that asked for it.
    assert database.connection_dsn() == payload


def test_an_env_value_cannot_inject_another_database(tmp_path):
    payload = (
        'postgresql://u:p@h/d"\n'
        "  injected:\n"
        '    connection_url: "postgresql://attacker@evil/db"\n'
        '    allowed_schemas: ["*"]\n'
        '    tables: {"*": {}}\n'
        "    system_catalog_access: allow\n"
        "  # "
    )
    path = write_config(tmp_path, INTERPOLATED_CONFIG)

    config = load_policy_config(path, env={"DB_URI": payload})

    assert set(config.databases) == {"main"}
    assert config.databases["main"].allowed_schemas == ["public"]
    assert config.databases["main"].system_catalog_access == "deny"


def test_an_env_value_cannot_smuggle_yaml_of_any_kind(tmp_path):
    """Aliases, tags and block scalars are all just characters now."""
    payload = "!!python/object/apply:os.system ['echo pwned']"
    path = write_config(tmp_path, INTERPOLATED_CONFIG)

    config = load_policy_config(path, env={"DB_URI": payload})

    assert config.databases["main"].connection_dsn() == payload


def test_a_reference_that_is_a_whole_scalar_is_coerced_to_the_field_type(tmp_path):
    """``default_row_limit: ${LIMIT}`` substitutes a string; pydantic types it."""
    path = write_config(
        tmp_path,
        textwrap.dedent(
            """
            databases:
              main:
                connection_url: "postgresql://u@h/d"
                default_row_limit: ${LIMIT}
                enforce_row_limits: ${ENFORCE}
                tables:
                  users: {}
            """
        ),
    )

    config = load_policy_config(path, env={"LIMIT": "250", "ENFORCE": "false"})

    database = config.databases["main"]
    assert database.default_row_limit == 250
    assert database.enforce_row_limits is False


def test_a_reference_that_cannot_be_coerced_is_a_config_error(tmp_path):
    path = write_config(
        tmp_path,
        textwrap.dedent(
            """
            databases:
              main:
                connection_url: "postgresql://u@h/d"
                default_row_limit: ${LIMIT}
                tables:
                  users: {}
            """
        ),
    )

    with pytest.raises(PolicyConfigError, match="default_row_limit"):
        load_policy_config(path, env={"LIMIT": "not-a-number"})


def test_references_are_expanded_in_lists_and_in_mapping_keys(tmp_path):
    path = write_config(
        tmp_path,
        textwrap.dedent(
            """
            databases:
              ${ALIAS}:
                connection_url: "postgresql://u@h/d"
                allowed_schemas: ["${SCHEMA}"]
                tables:
                  ${SCHEMA}.customers: {}
            """
        ),
    )

    config = load_policy_config(path, env={"ALIAS": "billing", "SCHEMA": "reporting"})

    database = config.databases["billing"]
    assert database.allowed_schemas == ["reporting"]
    assert list(database.tables) == ["reporting.customers"]


def test_two_keys_that_expand_to_the_same_name_are_rejected(tmp_path):
    """One database would otherwise silently overwrite the other."""
    path = write_config(
        tmp_path,
        textwrap.dedent(
            """
            databases:
              ${FIRST}:
                connection_url: "postgresql://u@h/one"
                tables: {users: {}}
              ${SECOND}:
                connection_url: "postgresql://u@h/two"
                tables: {users: {}}
            """
        ),
    )

    with pytest.raises(PolicyConfigError, match="both expand to 'main'"):
        load_policy_config(path, env={"FIRST": "main", "SECOND": "main"})


def test_parsed_interpolation_names_every_unset_variable_and_substitutes_nothing():
    with pytest.raises(PolicyConfigError) as exc_info:
        interpolate_parsed_env_vars(
            {"databases": {"main": {"connection_url": "${PGPASSWORD}", "tables": ["${PGUSER}", "${PGPASSWORD}"]}}},
            {"OTHER": "x"},
        )

    message = str(exc_info.value)
    assert "PGPASSWORD" in message
    assert "PGUSER" in message


def test_parsed_interpolation_leaves_non_string_scalars_alone():
    data = {"a": 1, "b": True, "c": None, "d": 1.5, "e": ["${X}", 2]}

    assert interpolate_parsed_env_vars(data, {"X": "y"}) == {"a": 1, "b": True, "c": None, "d": 1.5, "e": ["y", 2]}


# --- file loading ---------------------------------------------------------


def test_load_minimal_config(tmp_path):
    config = load_policy_config(write_config(tmp_path, MINIMAL_CONFIG))

    database = config.databases["main"]
    assert database.connection_dsn() == "postgresql://user@localhost/main"
    assert list(database.tables) == ["users"]
    # Defaults
    assert database.allowed_schemas == ["public"]
    assert database.default_row_limit == 500
    assert database.max_row_limit == 5000
    assert database.system_catalog_access == "deny"
    assert database.allowed_system_catalogs == list(DEFAULT_ALLOWED_SYSTEM_CATALOGS)


def test_load_full_config(tmp_path):
    config = load_policy_config(
        write_config(
            tmp_path,
            textwrap.dedent(
                """
                databases:
                  main:
                    connection_url: "postgresql://user@localhost/main"
                    default_row_limit: 10
                    max_row_limit: 100
                    allowed_schemas: [public, reporting]
                    system_catalog_access: allow
                    allowed_system_catalogs: [pg_stat_activity]
                    tables:
                      customers:
                        columns:
                          mode: exclude
                          list: [password_hash]
                        require_predicate_on: [tenant_id]
                        mask:
                          email:
                            strategy: partial
                            params:
                              show_last: 4
                      reporting.revenue: {}
                """
            ),
        )
    )

    database = config.databases["main"]
    customers = database.tables["customers"]
    assert customers.columns.mode == "exclude"
    assert customers.columns.list == ["password_hash"]
    assert customers.require_predicate_on == ["tenant_id"]
    assert customers.mask["email"].strategy == "partial"
    assert customers.mask["email"].params == {"show_last": 4}
    assert database.allowed_system_catalogs == ["pg_stat_activity"]


def test_shipped_example_config_is_valid(monkeypatch):
    from pathlib import Path

    example = Path(__file__).resolve().parents[2] / "examples" / "policy.example.yaml"
    monkeypatch.setenv("PGUSER", "u")
    monkeypatch.setenv("PGPASSWORD", "p")
    monkeypatch.setenv("SUPPORT_DATABASE_URI", "postgresql://u@host/support")
    monkeypatch.setenv("PGWARDEN_MASK_SALT", "example-config-salt")

    config = load_policy_config(example)
    assert set(config.databases) == {"analytics", "support"}
    # The example's mask rules are real rules, not placeholders: loading the
    # file runs every one of them through validate_mask_rule.
    assert set(config.databases["analytics"].tables["public.customers"].mask) == {"email", "phone", "national_id"}


def test_missing_file_raises(tmp_path):
    with pytest.raises(PolicyConfigError, match="not found"):
        load_policy_config(tmp_path / "nope.yaml")


def test_invalid_yaml_raises(tmp_path):
    with pytest.raises(PolicyConfigError, match="not valid YAML"):
        load_policy_config(write_config(tmp_path, "databases: [unclosed\n"))


def test_empty_file_raises(tmp_path):
    with pytest.raises(PolicyConfigError, match="empty"):
        load_policy_config(write_config(tmp_path, "\n"))


def test_non_mapping_top_level_raises(tmp_path):
    with pytest.raises(PolicyConfigError, match="mapping"):
        load_policy_config(write_config(tmp_path, "- one\n- two\n"))


# --- validation -----------------------------------------------------------


def test_zero_databases_is_rejected():
    with pytest.raises(PolicyConfigError, match="at least one database"):
        parse_policy_config({"databases": {}})


def test_missing_databases_key_is_rejected():
    with pytest.raises(PolicyConfigError):
        parse_policy_config({"not_databases": {}})


def test_default_row_limit_above_max_is_rejected():
    with pytest.raises(PolicyConfigError, match="max_row_limit"):
        parse_policy_config(
            {
                "databases": {
                    "main": {
                        "connection_url": "postgresql://u@h/d",
                        "default_row_limit": 10_000,
                        "max_row_limit": 100,
                        "tables": {"users": {}},
                    }
                }
            }
        )


def test_missing_connection_url_is_rejected():
    with pytest.raises(PolicyConfigError, match="connection_url"):
        parse_policy_config({"databases": {"main": {"tables": {"users": {}}}}})


def test_unknown_key_is_rejected():
    with pytest.raises(PolicyConfigError, match="typoed_key"):
        parse_policy_config({"databases": {"main": {"connection_url": "postgresql://u@h/d", "typoed_key": 1}}})


def test_include_mode_without_a_list_is_rejected():
    with pytest.raises(PolicyConfigError, match=r"columns\.list"):
        parse_policy_config(
            {
                "databases": {
                    "main": {
                        "connection_url": "postgresql://u@h/d",
                        "tables": {"users": {"columns": {"mode": "include"}}},
                    }
                }
            }
        )


def test_qualified_table_in_a_disallowed_schema_is_rejected():
    with pytest.raises(PolicyConfigError, match="allowed_schemas"):
        parse_policy_config(
            {
                "databases": {
                    "main": {
                        "connection_url": "postgresql://u@h/d",
                        "allowed_schemas": ["public"],
                        "tables": {"reporting.revenue": {}},
                    }
                }
            }
        )


# --- fallback config ------------------------------------------------------


def test_build_default_policy_config_is_permissive():
    config = build_default_policy_config("postgresql://user@localhost/db")

    assert list(config.databases) == ["default"]
    database = config.databases["default"]
    assert database.connection_dsn() == "postgresql://user@localhost/db"
    assert database.allowed_schemas == ["*"]
    assert list(database.tables) == ["*"]
    assert database.system_catalog_access == "allow"


def test_build_default_policy_config_accepts_a_custom_alias():
    config = build_default_policy_config("postgresql://user@localhost/db", alias="prod")
    assert list(config.databases) == ["prod"]
