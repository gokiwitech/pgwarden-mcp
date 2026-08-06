"""Four holes in the policy layer, and the checks that close them.

1. ``pg_stats`` value columns (``most_common_vals`` and friends) hand back
   sampled rows from application tables, straight past column exclusion and
   masking.
2. A masked column used in a predicate is a filtering oracle: the mask is never
   defeated, but the real value falls out of which rows come back.
3. ``DECLARE CURSOR`` has no LIMIT to clamp, so the row guardrail never applied
   to the rows a later ``FETCH`` returns.
4. The table allowlist rejected the server's own sequence health check, because
   a sequence is never written under ``tables:``.
"""

from __future__ import annotations

from typing import Any

import pglast
import pytest
from pydantic import ValidationError

from pgwarden_mcp.policy import ColumnPolicy
from pgwarden_mcp.policy import DatabasePolicy
from pgwarden_mcp.policy import MaskRule
from pgwarden_mcp.policy import PolicyConfigError
from pgwarden_mcp.policy import PolicyEngine
from pgwarden_mcp.policy import PolicyViolation
from pgwarden_mcp.policy import TablePolicy

SALT = "unit-test-salt-0123456789"


def make_engine(**overrides: Any) -> PolicyEngine:
    """users excludes ``password_hash`` and masks ``email``; orders is open."""
    kwargs: dict[str, Any] = {
        "connection_url": "postgresql://user@localhost/db",
        "allowed_schemas": ["public"],
        "tables": {
            "users": TablePolicy(
                columns=ColumnPolicy(mode="exclude", list=["password_hash"]),
                mask={"email": MaskRule(strategy="email")},
            ),
            "orders": TablePolicy(),
        },
        "mask_salt": SALT,
    }
    kwargs.update(overrides)
    return PolicyEngine(DatabasePolicy(**kwargs), alias="main")


def open_engine(**overrides: Any) -> PolicyEngine:
    """No table restricts columns and none masks anything."""
    kwargs: dict[str, Any] = {
        "connection_url": "postgresql://user@localhost/db",
        "allowed_schemas": ["public"],
        "tables": {"users": TablePolicy(), "orders": TablePolicy()},
    }
    kwargs.update(overrides)
    return PolicyEngine(DatabasePolicy(**kwargs), alias="main")


def masking_engine(**overrides: Any) -> PolicyEngine:
    """users masks ``email`` and ``ssn``; accounts masks ``email``."""
    kwargs: dict[str, Any] = {
        "connection_url": "postgresql://user@localhost/db",
        "allowed_schemas": ["public"],
        "tables": {
            "users": TablePolicy(mask={"email": MaskRule(strategy="email"), "ssn": MaskRule(strategy="redact")}),
            "accounts": TablePolicy(mask={"email": MaskRule(strategy="redact")}),
            "orders": TablePolicy(),
        },
        "mask_salt": SALT,
    }
    kwargs.update(overrides)
    return PolicyEngine(DatabasePolicy(**kwargs), alias="main")


def check(engine: PolicyEngine, sql: str) -> None:
    """Run every parsed statement of `sql` through the engine's checks."""
    for stmt in pglast.parse_sql(sql):
        engine.check_statement(stmt)


def rejects(engine: PolicyEngine, sql: str) -> str:
    """Assert `sql` is refused and return the violation message."""
    with pytest.raises(PolicyViolation) as exc_info:
        check(engine, sql)
    return str(exc_info.value)


# --- 1. pg_stats leaks sampled values -------------------------------------


VALUE_COLUMNS = ["most_common_vals", "histogram_bounds", "most_common_elems", "elem_count_histogram"]


@pytest.mark.parametrize("column", VALUE_COLUMNS)
def test_a_value_bearing_statistics_column_is_refused(column):
    message = rejects(make_engine(), f"SELECT {column} FROM pg_stats WHERE tablename = 'users'")

    assert column in message
    assert "sample values" in message
    assert "n_distinct" in message


def test_the_original_report_is_refused():
    """The exact query the audit confirmed working."""
    sql = "SELECT most_common_vals FROM pg_stats WHERE tablename='users' AND attname='password_hash'"

    assert "most_common_vals" in rejects(make_engine(), sql)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT s.most_common_vals FROM pg_stats s",
        "SELECT pg_stats.most_common_vals FROM pg_stats",
        "SELECT pg_catalog.pg_stats.most_common_vals FROM pg_catalog.pg_stats",
        "SELECT most_common_vals FROM pg_catalog.pg_stats",
        "SELECT * FROM pg_stats",
        "SELECT s.* FROM pg_stats s",
        "SELECT * FROM pg_stats s JOIN pg_class c ON c.relname = s.tablename",
        "SELECT x FROM (SELECT most_common_vals AS x FROM pg_stats) inner_stats",
        "WITH s AS (SELECT most_common_vals FROM pg_stats) SELECT * FROM s",
        "SELECT count(*) FROM users WHERE 1 = (SELECT 1 FROM pg_stats WHERE most_common_vals IS NOT NULL)",
        "SELECT most_common_vals FROM pg_stats UNION ALL SELECT most_common_vals FROM pg_stats",
    ],
)
def test_every_way_of_reaching_the_value_columns_is_refused(sql):
    assert "pg_stats" in rejects(make_engine(), sql) or "statistics" in rejects(make_engine(), sql)


def test_the_tablename_predicate_is_not_trusted():
    """An unrestricted tablename in the WHERE clause does not unlock the columns.

    The predicate is agent-controlled and cannot be checked statically, so it is
    deliberately not consulted at all.
    """
    assert rejects(make_engine(), "SELECT most_common_vals FROM pg_stats WHERE tablename = 'orders'")
    assert rejects(make_engine(), "SELECT most_common_vals FROM pg_stats WHERE tablename <> 'users'")
    assert rejects(make_engine(), "SELECT most_common_vals FROM pg_stats WHERE tablename = 'orders' OR true")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT n_distinct, null_frac, avg_width, correlation FROM pg_stats",
        "SELECT tablename, attname, avg_width FROM pg_stats WHERE schemaname = 'public'",
        "SELECT sum(avg_width) FROM pg_stats",
        "SELECT COALESCE(SUM(avg_width), 0) AS total_width, COALESCE(SUM(n_distinct), 0) AS total_distinct FROM pg_stats",
        "SELECT count(*) FROM pg_stats",
    ],
)
def test_the_summary_columns_the_health_checks_use_stay_readable(sql):
    check(make_engine(), sql)


def test_index_health_style_join_over_pg_stats_still_works():
    """The shape ``database_health/index_health_calc`` actually runs."""
    sql = """
        SELECT sum((1 - coalesce(s.null_frac, 0)) * coalesce(s.avg_width, 2048)) AS nulldatawidth
        FROM pg_attribute a
        JOIN pg_stats s ON s.attname = a.attname
    """

    check(make_engine(), sql)


def test_a_policy_that_hides_nothing_leaves_pg_stats_alone():
    """With no column or mask rules there is nothing for the statistics to leak."""
    check(open_engine(), "SELECT most_common_vals, histogram_bounds FROM pg_stats")
    check(open_engine(), "SELECT * FROM pg_stats")


def test_an_include_mode_column_policy_also_triggers_the_check():
    engine = open_engine(tables={"users": TablePolicy(columns=ColumnPolicy(mode="include", list=["id"])), "orders": TablePolicy()})

    assert "most_common_vals" in rejects(engine, "SELECT most_common_vals FROM pg_stats")


def test_a_same_named_column_on_an_ordinary_table_is_not_affected():
    """`orders.histogram_bounds` is application data, not planner statistics."""
    check(make_engine(), "SELECT o.histogram_bounds FROM orders o")


def test_the_extended_statistics_views_are_covered_too():
    engine = make_engine(allowed_system_catalogs=["pg_stats_ext", "pg_stats_ext_exprs"])

    assert "most_common_vals" in rejects(engine, "SELECT most_common_vals FROM pg_stats_ext")
    assert "histogram_bounds" in rejects(engine, "SELECT histogram_bounds FROM pg_stats_ext_exprs")


# --- 2. masked columns are a filtering oracle -----------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id FROM users WHERE email = 'ceo@acme.com'",
        "SELECT id FROM users WHERE email LIKE 'a%'",
        "SELECT id FROM users u WHERE u.email > 'm'",
        "SELECT id FROM users WHERE lower(email) = 'x'",
        "SELECT id FROM users ORDER BY email",
        "SELECT id FROM users u ORDER BY u.email DESC",
        "SELECT id FROM users GROUP BY email",
        "SELECT count(*) FROM users GROUP BY id HAVING max(email) > 'm'",
        "SELECT o.id FROM orders o JOIN users u ON u.email = 'ceo@acme.com'",
        "SELECT o.id FROM orders o LEFT JOIN users u ON u.email = 'ceo@acme.com'",
        "SELECT DISTINCT ON (u.email) u.id FROM users u",
        "SELECT id, row_number() OVER (ORDER BY email) FROM users",
        "SELECT id, count(*) OVER (PARTITION BY email) FROM users",
        "SELECT id FROM orders WHERE user_id IN (SELECT email FROM users)",
    ],
)
def test_a_masked_column_may_not_be_used_as_a_predicate(sql):
    message = rejects(masking_engine(), sql)

    assert "masked by the policy" in message or "masks" in message


def test_ordering_by_a_masked_output_alias_is_refused():
    """`ORDER BY contact` sorts by the real value; the mask runs afterwards."""
    message = rejects(masking_engine(), "SELECT email AS contact FROM users ORDER BY contact")

    assert "ORDER BY contact" in message


def test_ordering_by_a_masked_target_list_position_is_refused():
    message = rejects(masking_engine(), "SELECT email, id FROM users ORDER BY 1")

    assert "position 1" in message


def test_grouping_by_a_masked_target_list_position_is_refused():
    assert "position 1" in rejects(masking_engine(), "SELECT email, count(*) FROM users GROUP BY 1")


def test_ordering_by_an_unmasked_position_is_fine():
    check(masking_engine(), "SELECT email, id FROM users ORDER BY 2")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT email FROM users",
        "SELECT u.email FROM users u",
        "SELECT email AS contact FROM users",
        "SELECT * FROM users",
        "SELECT email, id FROM users WHERE id = 1",
        "SELECT email FROM users ORDER BY id",
        "SELECT email, count(*) FROM users GROUP BY email, id HAVING count(*) > 1",
        "SELECT o.id, u.email FROM orders o JOIN users u ON u.id = o.user_id",
        "SELECT email FROM users LIMIT 10",
    ],
)
def test_selecting_a_masked_column_is_still_allowed(sql):
    """Returning the masked value is the entire point of masking."""
    if "GROUP BY email" in sql:
        # ... except when the same statement also groups by it.
        assert rejects(masking_engine(), sql)
        return
    check(masking_engine(), sql)


def test_an_unmasked_column_of_a_masked_table_can_still_be_filtered_on():
    check(masking_engine(), "SELECT email FROM users WHERE id = 1 AND name = 'Ajay'")


def test_an_unqualified_masked_predicate_is_refused_even_when_ambiguous():
    """Two FROM items, so the name cannot be attributed - it must still fail closed."""
    message = rejects(masking_engine(), "SELECT u.id FROM users u, orders o WHERE email = 'x'")

    assert "more than one FROM item" in message


@pytest.mark.parametrize(
    "sql",
    [
        "WITH c AS (SELECT email FROM users) SELECT * FROM c WHERE c.email = 'ceo@acme.com'",
        "WITH c AS (SELECT email FROM users) SELECT * FROM c WHERE email = 'ceo@acme.com'",
        "SELECT s.email FROM (SELECT email FROM users) s WHERE s.email = 'ceo@acme.com'",
        "SELECT s.id FROM (SELECT id, email FROM users) s ORDER BY s.email",
        "WITH c AS (SELECT email AS email FROM users) SELECT count(*) FROM c GROUP BY c.email",
    ],
)
def test_a_masked_column_cannot_be_laundered_through_a_cte_or_subquery(sql):
    """Selecting into a derived relation must not shed the predicate ban."""
    message = rejects(masking_engine(), sql)

    assert "CTE or a subquery" in message


def test_selecting_a_masked_column_through_a_cte_is_still_allowed():
    check(masking_engine(), "WITH c AS (SELECT email, id FROM users) SELECT * FROM c WHERE c.id = 1")


def test_a_same_named_column_is_only_restricted_inside_a_statement_that_reads_the_masked_table():
    """`orders.email` is ordinary data - unless `users` is in the same statement."""
    check(masking_engine(), "SELECT s.email FROM (SELECT email FROM orders) s WHERE s.email = 'x'")


def test_a_table_without_mask_rules_is_unaffected():
    check(masking_engine(), "SELECT id FROM orders WHERE note = 'x' ORDER BY note")


def test_a_masked_whole_row_reference_in_a_predicate_is_refused():
    assert rejects(masking_engine(), "SELECT id FROM users u WHERE u.* IS NOT NULL")


def test_masking_and_require_predicate_on_the_same_column_is_a_config_error():
    """The policy demands a predicate on a column masking forbids one on."""
    with pytest.raises((PolicyConfigError, ValidationError)) as exc_info:
        PolicyEngine(
            DatabasePolicy(
                connection_url="postgresql://user@localhost/db",
                allowed_schemas=["public"],
                tables={"users": TablePolicy(require_predicate_on=["email"], mask={"email": MaskRule(strategy="email")})},
                mask_salt=SALT,
            ),
            alias="main",
        )

    message = str(exc_info.value)
    assert "email" in message
    assert "require_predicate_on" in message
    assert "mask" in message


def test_the_engine_catches_the_contradiction_even_if_validation_is_bypassed():
    """Defence in depth: a policy built in code still cannot produce a live engine."""
    policy = DatabasePolicy.model_construct(
        connection_url="postgresql://user@localhost/db",
        allowed_schemas=["public"],
        tables={"users": TablePolicy(require_predicate_on=["email"], mask={"email": MaskRule(strategy="email")})},
        allowed_system_catalogs=[],
        mask_salt=SALT,
    )

    with pytest.raises(PolicyConfigError) as exc_info:
        PolicyEngine(policy, alias="main")

    message = str(exc_info.value)
    assert "'email'" in message
    assert "require_predicate_on" in message


def test_masking_a_different_column_than_the_required_predicate_is_fine():
    engine = PolicyEngine(
        DatabasePolicy(
            connection_url="postgresql://user@localhost/db",
            allowed_schemas=["public"],
            tables={"users": TablePolicy(require_predicate_on=["tenant_id"], mask={"email": MaskRule(strategy="email")})},
            mask_salt=SALT,
        ),
        alias="main",
    )

    check(engine, "SELECT email FROM users WHERE tenant_id = 1")


# --- 3. cursors bypass row limits -----------------------------------------


def cursor_limit_error(engine: PolicyEngine, sql: str) -> str:
    with pytest.raises(PolicyViolation) as exc_info:
        for stmt in pglast.parse_sql(sql):
            engine.apply_row_limit(stmt)
    return str(exc_info.value)


def test_declaring_a_cursor_is_refused_when_row_limits_are_enforced():
    message = cursor_limit_error(open_engine(), "DECLARE c CURSOR FOR SELECT * FROM orders")

    assert "Declaring a cursor is not allowed" in message
    assert "FETCH" in message
    assert "Run the SELECT directly" in message


def test_a_cursor_over_an_unmasked_table_is_refused_too():
    """The masking layer only refused cursors over *masked* data; this closes the rest."""
    assert cursor_limit_error(open_engine(), "DECLARE c CURSOR WITH HOLD FOR SELECT * FROM orders")


def test_a_cursor_is_allowed_again_when_row_limits_are_switched_off():
    engine = open_engine(enforce_row_limits=False)

    assert engine.apply_row_limit(pglast.parse_sql("DECLARE c CURSOR FOR SELECT * FROM orders")[0]) is False


def test_a_plain_select_is_unaffected():
    stmt = pglast.parse_sql("SELECT * FROM orders")[0]

    assert open_engine().apply_row_limit(stmt) is True


# --- 4. sequences owned by an allowlisted table ---------------------------


@pytest.mark.parametrize(
    "sequence",
    ["users_id_seq", "orders_id_seq", "users_user_id_seq"],
)
def test_a_serial_sequence_of_an_allowlisted_table_is_permitted(sequence):
    assert make_engine().is_table_allowed("public", sequence) is True


def test_the_sequence_health_check_query_passes():
    """The exact shape ``SequenceHealthCalc._get_sequence_metrics`` runs."""
    sql = """
        SELECT has_sequence_privilege('public.users_id_seq', 'SELECT') AS readable, last_value
        FROM "public"."users_id_seq"
    """

    check(make_engine(), sql)


def test_a_multi_word_table_name_still_resolves():
    engine = open_engine(tables={"user_accounts": TablePolicy()})

    assert engine.is_table_allowed("public", "user_accounts_id_seq") is True
    assert engine.is_table_allowed("public", "user_accounts_external_id_seq") is True


@pytest.mark.parametrize(
    "sequence",
    [
        "internal_audit_id_seq",  # the owning table is not allowlisted
        "order_numbers",  # not a sequence-shaped name at all
        "users_seq",  # no column part: not the serial convention
        "_seq",
    ],
)
def test_a_sequence_of_a_non_allowlisted_table_is_still_refused(sequence):
    assert make_engine().is_table_allowed("public", sequence) is False


def test_the_sequence_exemption_respects_the_schema_allowlist():
    engine = open_engine(allowed_schemas=["public"], tables={"users": TablePolicy()})

    assert engine.is_table_allowed("private", "users_id_seq") is False


def test_the_sequence_exemption_does_not_apply_to_system_schemas():
    assert make_engine().is_table_allowed("pg_catalog", "pg_users_id_seq") is False


def test_a_non_allowlisted_table_is_still_refused_by_check_statement():
    assert "internal_audit" in rejects(make_engine(), "SELECT * FROM internal_audit")
