"""Load-time diagnostics for policy configs that do not mean what they say.

Each case here validates cleanly field-by-field and then either makes a table
impossible to query, or attaches a restriction that nothing will ever apply.
The point of catching them at load time is that neither failure mode leaves a
usable trail at query time: one rejects every query with a message about the
query, the other rejects nothing at all and quietly leaves data readable. So
every test asserts on the *message*, not just the exception type - it has to
name the table, the field and the edit that fixes it.

The last section covers the cases that are only *probably* wrong. Those are
logged rather than raised, because refusing to start would be the wrong answer
for an operator who meant it - but the tests still pin the wording, since a
warning nobody can act on is no better than silence.
"""

from __future__ import annotations

import logging
import textwrap
from typing import Any
from typing import Dict

import pytest
from pydantic import ValidationError

from pgwarden_mcp.policy import DatabasePolicy
from pgwarden_mcp.policy import MaskRule
from pgwarden_mcp.policy import PolicyConfigError
from pgwarden_mcp.policy import TablePolicy
from pgwarden_mcp.policy import build_default_policy_config
from pgwarden_mcp.policy import load_policy_config
from pgwarden_mcp.policy import parse_policy_config
from pgwarden_mcp.policy.models import AccessMode


def config_with(tables: Dict[str, Any], **database_overrides: Any) -> Dict[str, Any]:
    """A single-database config whose only interesting part is ``tables``."""
    database: Dict[str, Any] = {"connection_url": "postgresql://u@h/d", "tables": tables}
    database.update(database_overrides)
    return {"databases": {"main": database}}


def message_of(tables: Dict[str, Any], **database_overrides: Any) -> str:
    """Parse a config expected to fail and return the error message."""
    with pytest.raises(PolicyConfigError) as exc_info:
        parse_policy_config(config_with(tables, **database_overrides))
    return str(exc_info.value)


# --- require_predicate_on vs. the column allowlist ----------------------------


def test_required_predicate_on_a_column_an_include_list_omits_is_rejected():
    """The table would demand a predicate on a column no query may reference."""
    message = message_of({"tickets": {"columns": {"mode": "include", "list": ["id"]}, "require_predicate_on": ["tenant_id"]}})

    assert "tickets" in message
    assert "tenant_id" in message
    assert "require_predicate_on" in message
    assert "columns.mode='include'" in message
    assert "not readable" in message
    assert "unqueryable" in message
    # Actionable: both ways out are spelled out.
    assert "Add 'tenant_id' to the columns.list of 'tickets'" in message
    assert "remove 'tenant_id' from the require_predicate_on of 'tickets'" in message


def test_required_predicate_on_a_column_an_exclude_list_hides_is_rejected():
    message = message_of({"customers": {"columns": {"mode": "exclude", "list": ["tenant_id"]}, "require_predicate_on": ["tenant_id"]}})

    assert "customers" in message
    assert "columns.mode='exclude'" in message
    assert "Remove 'tenant_id' from the columns.list of 'customers'" in message
    assert "remove 'tenant_id' from the require_predicate_on of 'customers'" in message


def test_required_predicate_column_matching_is_case_insensitive():
    """`TENANT_ID` in the include list covers a `tenant_id` filter, as at query time."""
    config = parse_policy_config(
        config_with({"tickets": {"columns": {"mode": "include", "list": ["id", "TENANT_ID"]}, "require_predicate_on": ["tenant_id"]}})
    )
    assert config.databases["main"].tables["tickets"].require_predicate_on == ["tenant_id"]


def test_required_predicate_on_a_readable_column_is_accepted():
    config = parse_policy_config(
        config_with({"tickets": {"columns": {"mode": "include", "list": ["id", "tenant_id"]}, "require_predicate_on": ["tenant_id"]}})
    )
    assert config.databases["main"].tables["tickets"].columns.list == ["id", "tenant_id"]


def test_required_predicate_with_no_column_rules_at_all_is_accepted():
    """mode='all' hides nothing, so any required predicate is satisfiable."""
    config = parse_policy_config(config_with({"tickets": {"require_predicate_on": ["tenant_id"]}}))
    assert config.databases["main"].tables["tickets"].require_predicate_on == ["tenant_id"]


def test_the_offending_table_is_named_even_when_other_tables_are_fine():
    message = message_of(
        {
            "orders": {},
            "tickets": {"columns": {"mode": "include", "list": ["id"]}, "require_predicate_on": ["tenant_id"]},
        }
    )
    assert "'tickets'" in message


# --- require_predicate_on vs. masking -----------------------------------------


def test_a_required_predicate_on_a_masked_column_is_rejected():
    """Masked columns cannot appear in WHERE, so the filter is unsatisfiable."""
    message = message_of({"customers": {"require_predicate_on": ["email"], "mask": {"email": {"strategy": "email"}}}})

    assert "customers" in message
    assert "email" in message
    assert "require_predicate_on" in message
    assert "WHERE, ORDER BY or GROUP BY" in message
    # Actionable: names both edits and says to keep only one.
    assert "Remove 'email' from the require_predicate_on of 'customers'" in message
    assert "remove the mask rule for 'customers.email'" in message
    assert "keep one of the two" in message


def test_required_predicate_versus_mask_matching_is_case_insensitive():
    message = message_of({"customers": {"require_predicate_on": ["Email"], "mask": {"email": {"strategy": "email"}}}})
    assert "require_predicate_on" in message
    assert "customers" in message


def test_masking_a_column_that_is_not_a_required_predicate_is_accepted():
    config = parse_policy_config(config_with({"customers": {"require_predicate_on": ["tenant_id"], "mask": {"email": {"strategy": "email"}}}}))
    assert set(config.databases["main"].tables["customers"].mask) == {"email"}


# --- the pre-release name of require_predicate_on -------------------------


def test_the_old_required_filters_key_names_the_rename():
    """`extra="forbid"` would call it an unknown key; the message has to do better."""
    message = message_of({"customers": {"required_filters": ["tenant_id"]}})

    assert "extra inputs are not permitted" not in message.lower()
    assert "'required_filters' has been renamed to 'require_predicate_on'" in message
    # Locatable: pydantic still reports which table carried the old key.
    assert "customers" in message


def test_the_old_required_filters_key_explains_why_it_was_renamed():
    """An operator who believed the old name isolated tenants has to read otherwise."""
    message = message_of({"customers": {"required_filters": ["tenant_id"]}})

    assert "nothing checks *which* values" in message
    assert "another tenant's id" in message
    assert "row-level security" in message


def test_the_old_name_is_rejected_even_beside_the_new_one():
    """No silent merge: a config carrying both keys is still an error."""
    message = message_of({"customers": {"required_filters": ["tenant_id"], "require_predicate_on": ["tenant_id"]}})
    assert "has been renamed" in message


def test_the_old_name_is_not_a_deprecated_alias():
    """Nothing accepts it - the feature has never shipped, so there is nothing to keep working."""
    with pytest.raises(PolicyConfigError):
        parse_policy_config(config_with({"customers": {"required_filters": ["tenant_id"]}}))

    with pytest.raises(ValidationError):
        TablePolicy(required_filters=["tenant_id"])  # type: ignore[call-arg]


# --- rules under the "*" table key ----------------------------------------


@pytest.mark.parametrize(
    ("rule", "expected_field"),
    [
        ({"columns": {"mode": "include", "list": ["id"]}}, "columns"),
        ({"columns": {"mode": "all", "list": ["ssn"]}}, "columns"),
        ({"require_predicate_on": ["tenant_id"]}, "require_predicate_on"),
        ({"mask": {"email": {"strategy": "email"}}}, "mask"),
    ],
)
def test_per_table_rules_under_the_wildcard_key_are_rejected(rule, expected_field):
    """`tables: {"*": {...}}` validates but is matched by name, so it never applies."""
    message = message_of({"*": rule})

    assert expected_field in message
    assert "never be applied" in message
    assert "matched by exact table name" in message
    # Actionable: says what "*" does mean and how to keep it.
    assert "only grants access to every table" in message
    assert "'*: {}'" in message


def test_every_rule_under_the_wildcard_key_is_listed_in_the_error():
    message = message_of(
        {
            "*": {
                "columns": {"mode": "exclude", "list": ["ssn"]},
                "require_predicate_on": ["tenant_id"],
                "mask": {"email": {"strategy": "email"}},
            }
        }
    )
    assert "columns, require_predicate_on, mask" in message


def test_a_bare_wildcard_grant_is_still_accepted():
    config = parse_policy_config(config_with({"*": {}}, allowed_schemas=["*"]))
    assert list(config.databases["main"].tables) == ["*"]


def test_the_wildcard_grant_coexists_with_named_tables_that_carry_rules():
    """Only the "*" entry itself may not carry rules; named entries still can."""
    config = parse_policy_config(
        config_with(
            {
                "*": {},
                "customers": {"columns": {"mode": "exclude", "list": ["ssn"]}},
            },
            allowed_schemas=["*"],
        )
    )
    assert config.databases["main"].tables["customers"].columns.mode == "exclude"


def test_the_default_fallback_policy_still_builds():
    """build_default_policy_config puts a rule-free TablePolicy under "*"."""
    config = build_default_policy_config("postgresql://user@localhost/db")
    assert list(config.databases["default"].tables) == ["*"]


# --- unquoted YAML null as a masking strategy -----------------------------


def test_unquoted_null_strategy_explains_the_yaml_footgun(tmp_path):
    """`strategy: null` is YAML's absent value, not the 'null' masking strategy."""
    path = tmp_path / "policy.yaml"
    path.write_text(
        textwrap.dedent(
            """
            databases:
              main:
                connection_url: "postgresql://u@h/d"
                tables:
                  ticket_comments:
                    mask:
                      attachment_path:
                        strategy: null
            """
        ),
        encoding="utf-8",
    )

    with pytest.raises(PolicyConfigError) as exc_info:
        load_policy_config(path)

    message = str(exc_info.value)
    assert "masking strategy is null" in message
    assert "unquoted 'null' in YAML is the absent value" in message
    assert 'strategy: "null"' in message
    # The pydantic error location pins it to the exact column.
    assert "attachment_path" in message
    # No raw pydantic type complaint standing on its own.
    assert "Input should be a valid string" not in message


def test_quoted_null_strategy_is_the_real_strategy_and_is_accepted(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text(
        textwrap.dedent(
            """
            databases:
              main:
                connection_url: "postgresql://u@h/d"
                tables:
                  ticket_comments:
                    mask:
                      attachment_path:
                        strategy: "null"
            """
        ),
        encoding="utf-8",
    )

    config = load_policy_config(path)
    assert config.databases["main"].tables["ticket_comments"].mask["attachment_path"].strategy == "null"


def test_a_missing_strategy_key_is_still_reported_as_missing():
    """The null guard must not swallow the plain 'no strategy given' case."""
    message = message_of({"ticket_comments": {"mask": {"attachment_path": {"params": {}}}}})
    assert "strategy" in message


# --- a columns.list that columns.mode='all' throws away -------------------


def test_a_column_list_under_mode_all_is_rejected():
    """`{mode: all, list: [ssn]}` reads as a restriction but leaves ssn readable."""
    message = message_of({"customers": {"columns": {"mode": "all", "list": ["ssn"]}}})

    assert "customers" in message
    assert "'ssn'" in message
    assert "columns.mode='all'" in message
    assert "ignores columns.list" in message
    assert "would stay readable" in message
    # Actionable: both intended modes are named, as is the do-nothing edit.
    assert "Set columns.mode of 'customers' to 'exclude'" in message
    assert "'include' to make them the only readable ones" in message
    assert "delete columns.list from 'customers'" in message


def test_every_ignored_column_is_named_in_the_error():
    message = message_of({"customers": {"columns": {"mode": "all", "list": ["ssn", "password_hash"]}}})
    assert "'ssn', 'password_hash'" in message


def test_mode_all_with_no_list_is_the_normal_unrestricted_table():
    config = parse_policy_config(config_with({"customers": {"columns": {"mode": "all"}}}))
    assert config.databases["main"].tables["customers"].columns.mode == "all"


def test_an_ignored_column_list_is_found_on_a_schema_qualified_table_too():
    message = message_of(
        {"reporting.customers": {"columns": {"mode": "all", "list": ["ssn"]}}},
        allowed_schemas=["reporting"],
    )
    assert "reporting.customers" in message


# --- an empty allowed_schemas ---------------------------------------------


def test_empty_allowed_schemas_is_rejected():
    """`allowed_schemas: []` parses fine and locks every table away."""
    message = message_of({"customers": {}, "orders": {}}, allowed_schemas=[])

    assert "allowed_schemas is empty" in message
    assert "every table reference is rejected" in message
    # The consequence operators miss: the tables they listed do not survive it.
    assert "including the tables listed under 'tables' (customers, orders)" in message
    assert "listing a table cannot bring it back" in message
    # Actionable: the two working values, and what omitting the key does.
    assert "for example ['public']" in message
    assert "write ['*'] to allow every schema" in message
    assert "falls back to ['public']" in message


def test_empty_allowed_schemas_is_rejected_even_with_no_tables_configured():
    message = message_of({}, allowed_schemas=[])
    assert "allowed_schemas is empty" in message
    # Nothing to enumerate, so the message must not trail an empty list.
    assert "including the tables listed" not in message


def test_the_empty_schema_list_is_reported_before_the_table_schema_mismatch():
    """Naming the real cause beats complaining that 'reporting' is not allowed."""
    message = message_of({"reporting.daily": {}}, allowed_schemas=[])
    assert "allowed_schemas is empty" in message


def test_the_default_schema_list_and_an_explicit_one_are_both_accepted():
    assert parse_policy_config(config_with({"customers": {}})).databases["main"].allowed_schemas == ["public"]
    assert parse_policy_config(config_with({"customers": {}}, allowed_schemas=["*"])).databases["main"].allowed_schemas == ["*"]


# --- access_mode ------------------------------------------------------------


def test_unrestricted_alone_is_accepted():
    """No other database-level rule is set, so there is nothing to silently skip.

    Built by hand rather than through ``config_with``: that helper always writes a
    ``tables`` key (even as ``{}``), and ``tables`` is one of the fields the validator
    checks by *presence in* ``model_fields_set``, not by value - so an empty ``tables: {}``
    written explicitly would already count as "carrying a rule".
    """
    config = parse_policy_config({"databases": {"main": {"connection_url": "postgresql://u@h/d", "access_mode": "unrestricted"}}})
    assert config.databases["main"].access_mode == AccessMode.UNRESTRICTED


def test_access_mode_unset_is_accepted_and_defaults_to_none():
    config = parse_policy_config(config_with({}))
    assert config.databases["main"].access_mode is None


def test_restricted_alongside_real_policy_rules_is_accepted():
    """`restricted` is the mode meant to carry rules; it must not be second-guessed."""
    config = parse_policy_config(
        config_with({"customers": {"columns": {"mode": "exclude", "list": ["ssn"]}}}, access_mode="restricted", mask_salt="somesalt")
    )
    assert config.databases["main"].access_mode == AccessMode.RESTRICTED
    assert config.databases["main"].tables["customers"].columns.mode == "exclude"


def test_unrestricted_with_tables_is_rejected():
    message = message_of({"customers": {}}, access_mode="unrestricted")

    assert "access_mode: unrestricted" in message
    assert "tables" in message
    assert "Remove tables" in message
    assert "set access_mode: restricted" in message


def test_unrestricted_with_mask_salt_is_rejected():
    """``tables={}`` from ``config_with`` is itself explicit, so it is named too - only
    ``mask_salt`` being present is asserted here; see ``test_unrestricted_alone_is_accepted``
    for why an empty ``tables`` still counts."""
    message = message_of({}, access_mode="unrestricted", mask_salt="somesalt")

    assert "access_mode: unrestricted" in message
    assert "mask_salt" in message
    assert "Remove " in message
    assert "set access_mode: restricted" in message


def test_unrestricted_with_an_explicitly_set_allowed_schemas_is_rejected():
    """`allowed_schemas` defaults to `["public"]`, so only writing it out counts as setting it.

    Mirrors the ``model_fields_set`` distinction the ``_warn_about_unused_catalog_allowlist``
    test above already exercises for a different field: the default value looks identical to
    an operator writing it explicitly, but only the latter should be treated as a real rule.
    """
    message = message_of({}, access_mode="unrestricted", allowed_schemas=["public"])

    assert "access_mode: unrestricted" in message
    assert "allowed_schemas" in message
    assert "Remove " in message


def test_unrestricted_with_tables_and_mask_salt_names_both_in_one_message():
    message = message_of({"customers": {}}, access_mode="unrestricted", mask_salt="somesalt")

    assert "tables" in message
    assert "mask_salt" in message
    assert "Remove tables, mask_salt" in message


def test_the_rejection_message_still_carries_the_database_location_prefix():
    """The alias is not in the raised ValueError's own text - only the loader's location prefix supplies it.

    Mirrors the two-part assertion in
    ``test_a_cross_field_validation_error_does_not_echo_the_connection_url`` for a different
    model-level validator on the same class: the location and the message text are checked
    separately because pydantic inserts its own "Value error, " marker between them.
    """
    message = message_of({"customers": {}}, access_mode="unrestricted")
    assert "databases.main: " in message
    assert "access_mode: unrestricted runs this database with no policy engine at all" in message


# --- warnings: config that is suspicious but has a legitimate reading -----


def warnings_from(tables: Dict[str, Any], caplog: pytest.LogCaptureFixture, **database_overrides: Any) -> str:
    """Parse a config expected to load and return everything it warned about."""
    with caplog.at_level(logging.WARNING, logger="pgwarden_mcp.policy.loader"):
        parse_policy_config(config_with(tables, **database_overrides), source="policy.yaml")
    return "\n".join(record.getMessage() for record in caplog.records)


def test_a_catalog_allowlist_next_to_system_catalog_access_allow_warns(caplog):
    """The allow branch returns before the list is consulted, so it does nothing."""
    warnings = warnings_from({}, caplog, system_catalog_access="allow", allowed_system_catalogs=["pg_class", "pg_index"])

    assert "policy.yaml" in warnings
    assert "'main'" in warnings
    assert "system_catalog_access: allow" in warnings
    assert "allowed_system_catalogs list (2 entries) has no effect" in warnings
    # Actionable: keep the list and enforce it, or drop it and mean the grant.
    assert "Set system_catalog_access: deny" in warnings
    assert "delete the list" in warnings


def test_a_catalog_allowlist_under_deny_is_doing_its_job_and_is_silent(caplog):
    warnings = warnings_from({}, caplog, system_catalog_access="deny", allowed_system_catalogs=["pg_class"])
    assert "allowed_system_catalogs" not in warnings


def test_allow_without_an_explicit_catalog_list_is_silent(caplog):
    """The field always has a default value; only a written-out list is worth a warning."""
    warnings = warnings_from({}, caplog, system_catalog_access="allow")
    assert warnings == ""


def test_a_bare_table_key_with_rules_warns_when_several_schemas_are_allowed(caplog):
    """`customers:` written for public.customers also covers reporting.customers."""
    warnings = warnings_from(
        {"customers": {"columns": {"mode": "exclude", "list": ["ssn"]}}},
        caplog,
        allowed_schemas=["public", "reporting"],
    )

    assert "policy.yaml" in warnings
    assert "table key 'customers'" in warnings
    assert "not schema-qualified" in warnings
    assert "ANY allowed schema (public, reporting)" in warnings
    # The rules at stake, and why a second schema is not harmless.
    assert "(columns)" in warnings
    assert "leaves the other's columns exposed" in warnings
    # Actionable: the exact key to write instead.
    assert "Qualify the key as 'public.customers'" in warnings


def test_the_warning_lists_every_rule_the_bare_key_carries(caplog):
    warnings = warnings_from(
        {
            "customers": {
                "columns": {"mode": "exclude", "list": ["ssn"]},
                "require_predicate_on": ["tenant_id"],
                "mask": {"email": {"strategy": "email"}},
            }
        },
        caplog,
        allowed_schemas=["public", "reporting"],
    )
    assert "(columns, require_predicate_on, mask)" in warnings


def test_a_wildcard_schema_list_makes_a_bare_key_ambiguous_too(caplog):
    """`allowed_schemas: ["*"]` is one entry but matches every schema there is."""
    warnings = warnings_from(
        {"customers": {"mask": {"email": {"strategy": "email"}}}},
        caplog,
        allowed_schemas=["*"],
    )
    assert "table key 'customers'" in warnings
    # The suggested fix cannot be "*.customers"; it names a real schema.
    assert "Qualify the key as 'public.customers'" in warnings


def test_a_schema_qualified_key_is_unambiguous_and_silent(caplog):
    warnings = warnings_from(
        {"public.customers": {"columns": {"mode": "exclude", "list": ["ssn"]}}},
        caplog,
        allowed_schemas=["public", "reporting"],
    )
    assert warnings == ""


def test_a_bare_key_with_no_rules_is_silent(caplog):
    """A plain grant carries nothing that could be misapplied to another schema."""
    warnings = warnings_from({"customers": {}, "*": {}}, caplog, allowed_schemas=["public", "reporting"])
    assert warnings == ""


def test_a_single_allowed_schema_makes_a_bare_key_shorthand_not_a_risk(caplog):
    warnings = warnings_from(
        {"customers": {"columns": {"mode": "exclude", "list": ["ssn"]}}},
        caplog,
        allowed_schemas=["public"],
    )
    assert warnings == ""


# --- credentials never reach an operator-facing message -------------------
#
# `connection_url` and `mask_salt` are SecretStr, and the loader builds its own
# summary from ValidationError.errors() with the input dropped. Both halves are
# needed: pydantic's own message quotes the offending input, and for any
# `@model_validator(mode="after")` on DatabasePolicy that input is the entire
# database mapping - the password with it. Only pydantic's ~50 character
# truncation of that repr hid it before, which is an accident of the value's
# position in the dict, not a decision.

PASSWORD = "hunter2-do-not-print-me"
DSN = f"postgresql://alice:{PASSWORD}@db.internal:5432/main"
SALT = "unit-test-salt-0123456789"


def test_a_cross_field_validation_error_does_not_echo_the_connection_url():
    with pytest.raises(PolicyConfigError) as exc_info:
        parse_policy_config(
            {
                "databases": {
                    "main": {
                        "connection_url": DSN,
                        "default_row_limit": 9,
                        "max_row_limit": 5,
                        "tables": {"users": {}},
                    }
                }
            }
        )

    message = str(exc_info.value)
    assert PASSWORD not in message
    assert "alice" not in message
    assert "db.internal" not in message
    assert "input_value" not in message
    # The part an operator needs is still all there.
    assert "databases.main: " in message
    assert "must not exceed max_row_limit" in message


def test_a_field_level_validation_error_does_not_echo_the_connection_url():
    with pytest.raises(PolicyConfigError) as exc_info:
        parse_policy_config({"databases": {"main": {"connection_url": DSN, "typoed_key": 1}}})

    message = str(exc_info.value)
    assert PASSWORD not in message
    assert "databases.main.typoed_key: Extra inputs are not permitted" in message


def test_the_chained_cause_cannot_leak_the_input_either():
    """`raise ... from None`: a printed traceback must not reintroduce it."""
    with pytest.raises(PolicyConfigError) as exc_info:
        parse_policy_config({"databases": {"main": {"connection_url": DSN, "default_row_limit": 9, "max_row_limit": 5}}})

    assert exc_info.value.__cause__ is None
    assert PASSWORD not in str(exc_info.value.__context__ or "")


def test_a_nested_error_location_is_still_precise():
    with pytest.raises(PolicyConfigError) as exc_info:
        parse_policy_config(
            {
                "databases": {
                    "main": {
                        "connection_url": DSN,
                        "tables": {"users": {"mask": {"email": {"strategy": "nonsense"}}}},
                    }
                }
            }
        )

    message = str(exc_info.value)
    assert "databases.main.tables.users.mask.email.strategy: " in message
    assert "unknown masking strategy 'nonsense'" in message


def test_repr_of_a_database_policy_hides_the_url_and_the_salt():
    policy = DatabasePolicy(connection_url=DSN, mask_salt=SALT, tables={"users": TablePolicy()})

    for text in (repr(policy), str(policy)):
        assert PASSWORD not in text
        assert SALT not in text
        assert "db.internal" not in text


def test_repr_of_a_mask_rule_hides_an_inline_or_nested_salt():
    inline = MaskRule(strategy="hash", salt=SALT)
    nested = MaskRule(strategy="hash", params={"salt": SALT, "length": 8})

    assert SALT not in repr(inline)
    assert SALT not in repr(nested)
    # Redacting the salt must not swallow the rest of the rule.
    assert "length" in repr(nested)
    assert "hash" in repr(inline)


def test_the_secrets_are_still_readable_through_their_accessors():
    policy = DatabasePolicy(connection_url=DSN, mask_salt=SALT)

    assert policy.connection_dsn() == DSN
    assert policy.mask_salt_value() == SALT
    assert DatabasePolicy(connection_url=DSN).mask_salt_value() is None


def test_an_empty_connection_url_is_still_rejected():
    with pytest.raises(PolicyConfigError, match="connection_url must not be empty"):
        parse_policy_config({"databases": {"main": {"connection_url": "   "}}})


def test_the_fallback_config_still_carries_a_usable_dsn():
    config = build_default_policy_config(DSN)
    assert config.databases["default"].connection_dsn() == DSN
