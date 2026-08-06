"""Eight ways a masked or hidden column got out, and the checks that close them.

Every case here was confirmed working against the real engine before the fix,
and most of them defeat *every* masking strategy - including ``hash`` - because
they never look at the masked output column at all. They read the value out of
which rows come back, out of a count, or out of an output column the mask plan
was keyed by the wrong name for.

The eight, in the order the sections below cover them:

1. a ``SELECT *`` arm that is not the leftmost one in a set operation: the plan
   was keyed by the wildcard's source column names, but Postgres names the
   result after the left arm, so the mask never matched;
2. a ``VALUES`` list, which is a ``SelectStmt`` with an empty target list and so
   shaped as "nothing masked" - plus the missing assertion that a statement over
   a masked table resolved its output columns at all;
3. ``count(...) FILTER (WHERE masked = 'guess')`` and its ``CASE`` equivalent:
   an exact oracle wrapped in a function the mask layer treats as a pure count;
4. a set operation that unions a masked column with a caller-written constant,
   which masks a chosen plaintext;
5. renaming a masked column through a CTE or a subquery, which shed both the
   predicate ban and the ORDER BY ban;
6. a quoted, mixed-case relation name, which is a *different* relation from the
   lower-case one but borrowed its rules;
7. ``JOIN ... USING (masked)`` and ``NATURAL JOIN``, whose join columns are not
   ``ColumnRef``s (or are not written at all) and so were never checked;
8. ``ORDER BY <position>`` over a set operation, which has no target list of its
   own for the positional check to resolve against - and the same position
   hidden behind a ``*``, whose width and column order no catalog-less layer
   can know.

Two smaller ones ride along: ``GROUP BY GROUPING SETS ((1))`` reached the
positional check as an opaque node, and ``check_statement`` silently passed any
statement kind the engine does not model.
"""

from __future__ import annotations

from typing import Any

import pglast
import pytest

from pgwarden_mcp.policy import ColumnPolicy
from pgwarden_mcp.policy import DatabasePolicy
from pgwarden_mcp.policy import MaskRule
from pgwarden_mcp.policy import PolicyEngine
from pgwarden_mcp.policy import PolicyViolation
from pgwarden_mcp.policy import TablePolicy

SALT = "unit-test-salt-0123456789"


def make_engine(**overrides: Any) -> PolicyEngine:
    """users and contacts mask ``email``; secrets excludes ``ssn``; plain is open."""
    kwargs: dict[str, Any] = {
        "connection_url": "postgresql://user@localhost/db",
        "allowed_schemas": ["public"],
        "tables": {
            "users": TablePolicy(mask={"email": MaskRule(strategy="email")}),
            "contacts": TablePolicy(mask={"email": MaskRule(strategy="email")}),
            "secrets": TablePolicy(columns=ColumnPolicy(mode="exclude", list=["ssn"])),
            "orders": TablePolicy(require_predicate_on=["tenant_id"]),
            "plain": TablePolicy(),
        },
        "mask_salt": SALT,
    }
    kwargs.update(overrides)
    return PolicyEngine(DatabasePolicy(**kwargs), alias="main")


def check(sql: str, engine: PolicyEngine | None = None) -> None:
    """Run `sql` through both halves of enforcement, as the driver does."""
    engine = engine or make_engine()
    for stmt in pglast.parse_sql(sql):
        engine.check_statement(stmt)
        engine.build_mask_plan(stmt)


def plan(sql: str, engine: PolicyEngine | None = None) -> list[str]:
    """The output columns `sql` would have masked, sorted."""
    engine = engine or make_engine()
    merged: dict[str, Any] = {}
    for stmt in pglast.parse_sql(sql):
        engine.check_statement(stmt)
        merged.update(engine.build_mask_plan(stmt))
    return sorted(merged)


def rejects(sql: str, engine: PolicyEngine | None = None) -> str:
    """Assert `sql` is refused by either half, and return the message."""
    with pytest.raises(PolicyViolation) as exc_info:
        check(sql, engine)
    return str(exc_info.value)


# --- 1. a wildcard arm that is not the leftmost one -----------------------


SET_OPERATORS = ["UNION", "UNION ALL", "INTERSECT", "EXCEPT"]


def test_the_original_report_is_refused():
    """The exact query the audit ran: `y` came back holding a real address."""
    sql = "SELECT 1 AS x, 'a'::text AS y UNION ALL SELECT * FROM users"

    message = rejects(sql)
    assert "selects '*'" in message
    assert "email" in message


@pytest.mark.parametrize(
    "sql",
    [
        # right arm of two
        "SELECT 1 AS x, 'a'::text AS y UNION ALL SELECT * FROM users",
        # middle arm of three
        "SELECT 1 AS a UNION ALL SELECT * FROM users UNION ALL SELECT 2",
        # right arm of three
        "SELECT 1 AS a UNION ALL SELECT 2 UNION ALL SELECT * FROM users",
        # right arm, parenthesised so the wildcard arm is the deeper one
        "SELECT 1 AS a UNION ALL (SELECT 2 UNION ALL SELECT * FROM users)",
        # ... and leftmost too: the ambiguity is symmetric, so is the refusal
        "SELECT * FROM users UNION ALL SELECT 1 AS x, 'a'::text AS y",
    ],
)
def test_a_wildcard_arm_beside_a_named_arm_is_refused(sql):
    """`columns` is positional and `wildcard` is name-keyed; they cannot line up."""
    assert "selects '*'" in rejects(sql)


@pytest.mark.parametrize("operator", SET_OPERATORS)
def test_every_set_operator_refuses_the_mixed_arms(operator):
    assert "selects '*'" in rejects(f"SELECT 1 AS x, 'a'::text AS y {operator} SELECT * FROM users")


def test_a_wildcard_in_every_arm_still_lines_up():
    """Nothing is positional, so the source column names really are the output names."""
    assert plan("SELECT * FROM users UNION ALL SELECT * FROM users") == ["email"]


def test_a_wildcard_over_an_unmasked_table_beside_a_named_arm_is_fine():
    """The refusal only applies when the wildcard actually carries a mask."""
    assert plan("SELECT * FROM plain UNION ALL SELECT 1, 2") == []


def test_the_refusal_reuses_the_wording_of_the_column_alias_refusal():
    """`WITH c(x, y) AS (SELECT * FROM users)` has the same cause and same advice."""
    assert "Name the columns explicitly" in rejects("SELECT 1 AS x, 'a'::text AS y UNION ALL SELECT * FROM users")


# --- 2. VALUES lists, and the missing "did we resolve anything" assertion ---


def test_a_values_list_in_from_cannot_launder_a_masked_column():
    """`VALUES` is a SelectStmt with no targetList, so it shaped as "nothing masked"."""
    assert "email" in rejects("SELECT * FROM (VALUES ((SELECT email FROM users))) v")


def test_a_values_list_in_a_cte_cannot_launder_a_masked_column():
    assert "email" in rejects("WITH c AS (VALUES ((SELECT email FROM users))) SELECT * FROM c")


def test_a_top_level_values_list_cannot_launder_a_masked_column():
    assert "email" in rejects("VALUES ((SELECT email FROM users))")


def test_a_values_arm_of_a_set_operation_cannot_launder_a_masked_column():
    assert "email" in rejects("SELECT 1 UNION ALL VALUES ((SELECT email FROM users))")


def test_a_values_list_in_a_sublink_cannot_launder_a_masked_column():
    assert "email" in rejects("SELECT id FROM plain WHERE id IN (VALUES ((SELECT email FROM users)))")


def test_a_values_list_carries_a_column_reference_masked():
    """A bare column reference in a VALUES row masks positionally, like a target entry."""
    assert plan("SELECT v.column1 FROM users u, LATERAL (VALUES (u.email)) v") == ["column1"]


def test_a_values_column_alias_list_renames_the_masked_column():
    assert plan("SELECT v.e FROM users u, LATERAL (VALUES (u.email)) v(e)") == ["e"]


def test_a_values_list_of_plain_constants_is_untouched():
    assert plan("SELECT * FROM (VALUES (1), (2)) v") == []
    assert plan("VALUES (1, 'a')") == []
    assert plan("SELECT a FROM (VALUES (1), (2)) v(a)") == []


def test_an_expression_over_a_masked_column_inside_values_is_refused():
    assert "email" in rejects("SELECT v.column1 FROM users u, LATERAL (VALUES (upper(u.email))) v")


def test_an_unresolvable_shape_over_a_masked_table_is_refused(monkeypatch):
    """The catch-all: an empty shape is refused, not read as "nothing masked".

    The module promises that "where provenance cannot be established the
    statement is rejected", but every unresolvable path returned an empty
    ``_QueryShape`` instead - which reads downstream as "nothing here needs
    masking". Findings 1 and 2 were both instances of that one missing
    assertion, so it is asserted directly rather than left to each branch of
    the shape walk to remember. No SQL reaches it today, which is the point:
    it is the net under the next unmodelled node type.
    """
    from pgwarden_mcp.policy import engine as engine_module

    engine = make_engine()
    monkeypatch.setattr(
        engine_module.PolicyEngine,
        "_shape_of",
        lambda self, node, scopes, ctes: engine_module._QueryShape((), {}),
    )

    with pytest.raises(PolicyViolation) as exc_info:
        for stmt in pglast.parse_sql("SELECT email FROM users"):
            engine.build_mask_plan(stmt)

    assert "cannot work out what this query's output columns are" in str(exc_info.value)

    # A statement that reads no masking table has nothing to fail closed about.
    for stmt in pglast.parse_sql("SELECT id FROM plain"):
        assert engine.build_mask_plan(stmt) == {}


def test_a_shorthand_table_statement_still_resolves():
    """`TABLE users` is `SELECT * FROM users`, and must resolve to the wildcard."""
    assert plan("TABLE users") == ["email"]
    assert plan("TABLE plain") == []


# --- 3. count(...) FILTER and CASE: an exact oracle inside a "pure count" ---


COUNT_ORACLES = [
    # Equality: the count answers the guess directly.
    "SELECT count(*) FILTER (WHERE email = 'ceo@acme.com') FROM users",
    # Prefix enumeration, one character at a time.
    "SELECT count(CASE WHEN email LIKE 'a%' THEN 1 END) FROM users",
    # Binary search: about thirty queries recover an address exactly.
    "SELECT count(*) FILTER (WHERE email < 'm') FROM users",
    # The same, behind a window frame.
    "SELECT count(*) FILTER (WHERE email = 'x') OVER () FROM users",
    # `CASE <expr> WHEN` hides the comparison in the operand.
    "SELECT count(CASE email WHEN 'ceo@acme.com' THEN 1 END) FROM users",
    # NULLIF is an equality test written as a value.
    "SELECT count(nullif(email, 'ceo@acme.com')) FROM users",
    # A condition nested deeper inside the counted argument.
    "SELECT count(coalesce(CASE WHEN email > 'm' THEN 1 END, 0)) FROM users",
    # DISTINCT does not change what the FILTER answers.
    "SELECT count(DISTINCT id) FILTER (WHERE email = 'x') FROM users",
]


@pytest.mark.parametrize("sql", COUNT_ORACLES)
def test_a_predicate_over_a_masked_column_inside_count_is_refused(sql):
    """count() absorbs the value, but never a comparison that decides the count."""
    assert "email" in rejects(sql)


def test_the_filter_clause_is_a_predicate_slot_of_its_own():
    """`FILTER` hangs off a target entry, so _PREDICATE_SLOTS never saw it.

    check_statement alone has to refuse this - not just the mask planner - so
    that the ban does not depend on which half of enforcement runs.
    """
    with pytest.raises(PolicyViolation) as exc_info:
        for stmt in pglast.parse_sql("SELECT count(*) FILTER (WHERE email = 'ceo@acme.com') FROM users"):
            make_engine().check_statement(stmt)

    assert "is masked by the policy" in str(exc_info.value)


def test_an_excluded_column_in_a_filter_clause_is_refused_too():
    assert "ssn" in rejects("SELECT count(*) FILTER (WHERE ssn = 'x') FROM secrets")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT count(email) FROM users",
        "SELECT count(DISTINCT email) FROM users",
        "SELECT count(*) FROM users",
        "SELECT count(upper(email)) FROM users",
        "SELECT count(email) OVER () FROM users",
        "SELECT count(*) FILTER (WHERE id > 5) FROM users",
        "SELECT count(CASE WHEN id > 5 THEN 1 END) FROM users",
    ],
)
def test_a_count_that_does_not_filter_on_the_masked_value_stays_allowed(sql):
    assert plan(sql) == []


# --- 4. unioning a masked column with a chosen plaintext -------------------


def test_the_hash_oracle_report_is_refused():
    """The exact query: an HMAC of a value the caller picked, under the real salt."""
    sql = "SELECT email FROM users WHERE false UNION ALL SELECT g FROM (VALUES ('ceo@acme.com')) t(g)"

    message = rejects(sql)
    assert "chosen-plaintext oracle" in message
    assert "position 1" in message


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT email FROM users UNION ALL SELECT 'ceo@acme.com'",
        "SELECT 'ceo@acme.com' UNION ALL SELECT email FROM users",
        "SELECT email FROM users UNION ALL VALUES ('ceo@acme.com')",
        "SELECT email FROM users WHERE false UNION ALL SELECT g FROM (VALUES ('x')) t(g)",
        "SELECT id, email FROM users UNION ALL SELECT 1, 'x'",
    ],
)
def test_a_masked_arm_beside_a_constant_arm_is_refused(sql):
    assert "chosen-plaintext" in rejects(sql)


@pytest.mark.parametrize("operator", SET_OPERATORS)
def test_every_set_operator_refuses_the_chosen_plaintext(operator):
    assert "chosen-plaintext" in rejects(f"SELECT email FROM users {operator} SELECT 'x'")


def test_a_constant_arm_beside_an_unmasked_column_is_untouched():
    assert plan("SELECT note FROM plain UNION ALL SELECT 'x'") == []


def test_two_masked_arms_still_merge():
    assert plan("SELECT email FROM users UNION ALL SELECT email FROM contacts") == ["email"]


def test_a_masked_arm_beside_a_real_column_still_merges():
    """Only a *constant* arm is a chosen plaintext; another table's column is not."""
    assert plan("SELECT email FROM users UNION ALL SELECT note FROM plain") == ["email"]


# --- 5. renaming a masked column through a CTE or a subquery ---------------


RENAME_ORACLES = [
    # The predicate ban, through a FROM-subquery.
    "SELECT count(*) FROM (SELECT email AS e FROM users) s WHERE s.e LIKE 'a%'",
    # ... and through a CTE.
    "WITH c AS (SELECT email AS e FROM users) SELECT count(*) FROM c WHERE c.e < 'm'",
    # ... reached by a bare name rather than a qualified one.
    "SELECT count(*) FROM (SELECT email AS e FROM users) s WHERE e = 'x'",
    # ... through two levels of renaming.
    "SELECT count(*) FROM (SELECT e AS f FROM (SELECT email AS e FROM users) s) t WHERE t.f = 'x'",
    # ... as a join key.
    "WITH c AS (SELECT email AS e FROM users) SELECT count(*) FROM c JOIN plain p ON p.x = c.e",
    # ... as a grouping key.
    "WITH c AS (SELECT email AS e FROM users) SELECT e, count(*) FROM c GROUP BY e",
    # ... as a window partition.
    "SELECT count(*) OVER (PARTITION BY s.e) FROM (SELECT email AS e FROM users) s",
    # The ORDER BY ban: an ordering oracle that walks the table one row at a time.
    "SELECT e FROM (SELECT email AS e FROM users) s ORDER BY e LIMIT 1 OFFSET 5",
    # ... by position rather than by name.
    "SELECT e FROM (SELECT email AS e FROM users) s ORDER BY 1",
    # ... and a whole-row reference over the derived relation.
    "SELECT count(*) FROM (SELECT email AS e FROM users) s WHERE s IS NOT NULL",
]


@pytest.mark.parametrize("sql", RENAME_ORACLES)
def test_a_renamed_masked_column_keeps_both_bans(sql):
    """The mask plan already resolved `s.e` back to public.users.email.

    check_columns and the mask planner used to be two independent traversals
    with different notions of what a derived relation exports, and this is
    exactly where they diverged: the plan said `['e']` while the predicate ban
    looked only at base-table mask keys and saw nothing.
    """
    rejects(sql)


def test_the_rename_is_still_selectable():
    """Selecting a masked column through a rename is the whole point of masking."""
    assert plan("WITH c AS (SELECT email AS e FROM users) SELECT e FROM c") == ["e"]
    assert plan("SELECT s.e FROM (SELECT email AS e FROM users) s") == ["e"]


def test_a_derived_column_that_is_not_the_masked_one_stays_filterable():
    """The provenance is exact, so an unrelated name of the same shape is fine."""
    assert plan("WITH c AS (SELECT id AS email FROM plain) SELECT count(*) FROM c WHERE c.email = 1") == []


def test_the_predicate_ban_message_names_the_derived_reference():
    message = rejects("SELECT count(*) FROM (SELECT email AS e FROM users) s WHERE s.e LIKE 'a%'")
    assert "s.e" in message


# --- 6. a quoted, mixed-case relation name --------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        'SELECT id FROM "USERS"',
        'SELECT id FROM "Users"',
        'SELECT id FROM "uSers"',
        'SELECT id FROM public."USERS"',
        'SELECT id FROM "Public".users',
        'SELECT u.id FROM plain p JOIN "USERS" u ON u.id = p.id',
        'WITH c AS (SELECT id FROM "USERS") SELECT * FROM c',
    ],
)
def test_a_mixed_case_relation_name_is_refused(sql):
    """`"USERS"` is a different relation from `users` but borrowed its rules.

    pglast hands the policy layer the de-quoted identifier with no flag saying
    whether quotes were written, so the two are indistinguishable - and the
    allowlist is matched case-insensitively. With only `users` allowlisted,
    `SELECT id FROM "USERS"` was allowed, the rewritten SQL kept the quoting,
    and `users`' exclude and mask lists were applied to an entirely different
    table.
    """
    message = rejects(sql)
    assert "upper-case" in message


def test_the_message_names_the_exact_identifier_and_its_lower_case_form():
    message = rejects('SELECT id FROM "USERS"')
    assert "'USERS'" in message
    assert "'users'" in message


def test_an_unquoted_mixed_case_name_is_unaffected():
    """Postgres folds it, and so does pglast, so nothing reaches the check."""
    assert plan("SELECT id FROM Users") == []
    assert plan("SELECT U.EMAIL FROM USERS U") == ["email"]


def test_a_mixed_case_column_name_still_folds_safely():
    """Folding a column name only ever widens the match, which is fail-closed."""
    assert "ssn" in rejects('SELECT "SSN" FROM secrets')
    assert "ssn" in rejects('SELECT "Ssn" FROM secrets')
    # A column that no rule mentions stays readable under any spelling.
    assert plan('SELECT "PassWord_Hash" FROM users') == []


def test_a_mixed_case_alias_is_not_a_relation_name():
    assert plan('SELECT "U".id FROM users "U"') == []


# --- 7. JOIN ... USING and NATURAL JOIN -----------------------------------


def test_join_using_a_masked_column_is_refused():
    """`usingClause` holds String nodes, so no ColumnRef was ever checked."""
    assert "email" in rejects("SELECT u.id FROM users u JOIN contacts c USING (email)")


def test_join_using_an_excluded_column_is_refused():
    """This one walked around column *exclusion*, which nothing else allows."""
    assert "ssn" in rejects("SELECT s.id FROM secrets s JOIN contacts c USING (ssn)")


@pytest.mark.parametrize("join", ["JOIN", "LEFT JOIN", "RIGHT JOIN", "FULL JOIN"])
def test_every_join_kind_checks_its_using_clause(join):
    assert "email" in rejects(f"SELECT u.id FROM users u {join} contacts c USING (email)")


def test_a_multi_column_using_clause_checks_every_name():
    assert "ssn" in rejects("SELECT s.id FROM secrets s JOIN contacts c USING (id, ssn)")


def test_using_an_unrestricted_column_is_still_allowed():
    assert plan("SELECT p.id FROM plain p JOIN plain p2 USING (id)") == []


def test_using_propagates_a_required_predicate_like_an_on_clause():
    """`a JOIN b USING (x)` is exactly `ON a.x = b.x`, transitivity included."""
    check("SELECT o.id FROM orders o JOIN plain p USING (tenant_id) WHERE p.tenant_id = 5")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT u.id FROM users u NATURAL JOIN contacts c",
        "SELECT u.id FROM users u NATURAL LEFT JOIN contacts c",
        "SELECT s.id FROM secrets s NATURAL JOIN contacts c",
        "SELECT u.id FROM plain p NATURAL JOIN users u",
        "SELECT u.id FROM plain p JOIN (plain p2 NATURAL JOIN users u) ON p.id = u.id",
    ],
)
def test_natural_join_over_a_restricted_table_is_refused(sql):
    """The join columns are whichever names the relations share - only the catalog knows."""
    assert "NATURAL JOIN" in rejects(sql)


def test_natural_join_over_unrestricted_tables_is_still_allowed():
    assert plan("SELECT p.id FROM plain p NATURAL JOIN plain p2") == []


# --- GROUP BY GROUPING SETS / CUBE / ROLLUP -------------------------------


@pytest.mark.parametrize(
    "group_by",
    [
        "GROUPING SETS ((1))",
        "GROUPING SETS ((1), (2))",
        "GROUPING SETS ((email))",
        "CUBE (1)",
        "CUBE (email)",
        "ROLLUP (1)",
        "ROLLUP (email)",
        "GROUPING SETS ((), (1))",
    ],
)
def test_grouping_a_masked_column_through_a_grouping_set_is_refused(group_by):
    """The positional check saw a GroupingSet node rather than an integer."""
    assert "GROUP BY" in rejects(f"SELECT email, id FROM users GROUP BY {group_by}")


def test_a_grouping_set_over_an_unmasked_column_is_allowed():
    assert plan("SELECT id, count(*) FROM users GROUP BY GROUPING SETS ((1))") == []


# --- TABLESAMPLE ----------------------------------------------------------


def test_a_masked_column_is_still_masked_through_tablesample():
    assert plan("SELECT email FROM users TABLESAMPLE SYSTEM (10)") == ["email"]
    assert plan("SELECT u.email FROM users u TABLESAMPLE BERNOULLI (10)") == ["email"]


def test_the_predicate_ban_survives_tablesample():
    assert "email" in rejects("SELECT id FROM users TABLESAMPLE SYSTEM (10) WHERE email = 'x'")


def test_column_exclusion_survives_tablesample():
    assert "ssn" in rejects("SELECT ssn FROM secrets TABLESAMPLE SYSTEM (10)")


def test_a_wildcard_over_a_sampled_masked_table_is_masked():
    assert plan("SELECT * FROM users TABLESAMPLE SYSTEM (10)") == ["email"]


# --- statement kinds the engine does not model ----------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO users (email) VALUES ('x')",
        "INSERT INTO users (email) VALUES ('x') RETURNING email",
        "UPDATE users SET email = 'x'",
        "DELETE FROM users",
        "COPY users TO STDOUT",
        "COPY (SELECT email FROM users) TO STDOUT",
        "PREPARE p AS SELECT email FROM users",
        "CREATE TABLE t (a int)",
        "DROP TABLE users",
        "SET work_mem = '1GB'",
        "BEGIN",
    ],
)
def test_an_unmodeled_statement_kind_is_refused(sql):
    """These are unreachable only because SafeSqlDriver's allowlist rejects them.

    Nothing documented that the policy layer *depends* on that allowlist, and
    the engine silently no-ops on every one of them: apply_row_limit and
    build_mask_plan both only handle a SelectStmt.
    """
    message = rejects(sql)
    assert "not allowed by the policy" in message
    assert "only models read-only queries" in message


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id FROM users",
        "EXPLAIN SELECT id FROM users",
        "SHOW work_mem",
        "VACUUM users",
        "ANALYZE users",
        "CREATE EXTENSION hypopg",
        "DECLARE c CURSOR FOR SELECT id FROM users",
        "FETCH ALL FROM c",
        "CLOSE c",
        "DEALLOCATE p",
    ],
)
def test_a_modeled_statement_kind_is_still_accepted(sql):
    check(sql)


# --- 8. ORDER BY <position> over a set operation ---------------------------
#
# An eighth, found the same way: a set operation has no target list of its own,
# so `_masked_output_columns` came back empty and `ORDER BY 2` had nothing to
# resolve against. The sort still ran on the real address, and LIMIT/OFFSET
# against a known order is a binary search for it - the same oracle
# `ORDER BY email` and `ORDER BY 2` are already refused for on a plain SELECT.
# The output columns of a set operation are now resolved through the very
# `_shape_of` / `_merge_set_operation` merge the mask plan is built from, so
# the ordering ban and the plan agree on which position carries a mask.


def test_ordering_by_position_over_a_union_is_refused():
    """The reported query: `email` is position 2 of the merged output."""
    sql = "SELECT id, email FROM users UNION ALL SELECT id, email FROM contacts ORDER BY 2"

    message = rejects(sql)
    assert "ORDER BY position 2" in message
    assert "masks" in message


@pytest.mark.parametrize("operator", SET_OPERATORS)
def test_every_set_operator_refuses_a_masked_position(operator):
    sql = f"SELECT id, email FROM users {operator} SELECT id, email FROM contacts ORDER BY 2"
    assert "ORDER BY position 2" in rejects(sql)


@pytest.mark.parametrize(
    "sql",
    [
        # the masked arm is the deeper one on the right
        "SELECT id, email FROM users UNION ALL (SELECT id, email FROM contacts UNION ALL SELECT id, note FROM plain) ORDER BY 2",
        # ... and on the left
        "(SELECT id, email FROM users UNION ALL SELECT id, email FROM contacts) UNION ALL SELECT id, note FROM plain ORDER BY 2",
        # three flat arms, masked one last
        "SELECT id, note FROM plain UNION ALL SELECT id, note FROM plain UNION ALL SELECT id, email FROM users ORDER BY 2",
    ],
)
def test_a_nested_set_operation_merges_before_the_position_is_resolved(sql):
    """`_shape_of` recurses, so the arms are merged bottom-up before the check."""
    assert "ORDER BY position 2" in rejects(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id, email FROM users UNION ALL SELECT id, note FROM plain ORDER BY 2",
        "SELECT id, note FROM plain UNION ALL SELECT id, email FROM users ORDER BY 2",
    ],
)
def test_a_position_masked_in_only_one_arm_is_still_refused(sql):
    """`_merge_set_operation` masks a merged column if *either* arm masks it."""
    assert "ORDER BY position 2" in rejects(sql)


@pytest.mark.parametrize(
    ("sql", "position"),
    [
        ("SELECT email, id FROM users UNION ALL SELECT email, id FROM contacts ORDER BY 1", 1),
        ("SELECT id, email FROM users UNION ALL SELECT id, email FROM contacts ORDER BY 2", 2),
        ("SELECT id, id, email FROM users UNION ALL SELECT id, id, email FROM contacts ORDER BY 3", 3),
    ],
)
def test_the_masked_column_is_found_at_whatever_position_it_sits_at(sql, position):
    assert f"ORDER BY position {position}" in rejects(sql)


def test_an_unmasked_position_over_a_set_operation_is_still_allowed():
    """The ban is per-position, not per-query: position 1 is `id` in both arms."""
    check("SELECT id, email FROM users UNION ALL SELECT id, email FROM contacts ORDER BY 1")


def test_ordering_a_wholly_unmasked_set_operation_by_position_is_allowed():
    check("SELECT id, note FROM plain UNION ALL SELECT id, note FROM plain ORDER BY 2")


def test_a_masked_position_is_refused_with_limit_and_offset():
    """The oracle is the sort order plus a window over it, which is the point."""
    sql = "SELECT id, email FROM users UNION ALL SELECT id, email FROM contacts ORDER BY 2 LIMIT 1 OFFSET 42"
    assert "ORDER BY position 2" in rejects(sql)


def test_an_arm_of_a_set_operation_still_checks_its_own_positions():
    """The arms are query levels too, so `ORDER BY 2` inside one is refused."""
    assert "ORDER BY position 2" in rejects("(SELECT id, email FROM users ORDER BY 2) UNION ALL SELECT id, email FROM contacts")


def test_a_set_operation_in_a_from_subquery_is_checked():
    sql = "SELECT s.id FROM (SELECT id, email FROM users UNION ALL SELECT id, email FROM contacts ORDER BY 2) s"
    assert "ORDER BY position 2" in rejects(sql)


def test_a_set_operation_in_a_cte_is_checked():
    sql = "WITH u AS (SELECT id, email FROM users UNION ALL SELECT id, email FROM contacts ORDER BY 2) SELECT id FROM u"
    assert "ORDER BY position 2" in rejects(sql)


def test_a_safe_position_inside_a_from_subquery_set_operation_stays_allowed():
    """The enclosing subquery's own alias must not make its arms ambiguous."""
    check("SELECT s.id FROM (SELECT id, email FROM users UNION ALL SELECT id, email FROM contacts ORDER BY 1) s")


def test_a_cte_over_a_set_operation_resolves_the_outer_position():
    """The CTE exports the merged shape, so `ORDER BY 2` on the outer level lands on it."""
    sql = "WITH u AS (SELECT id, email AS e FROM users UNION ALL SELECT id, email FROM contacts) SELECT id, e FROM u ORDER BY 2"
    assert "ORDER BY position 2" in rejects(sql)


# --- 8b. an output *alias* over a set operation ----------------------------


def test_ordering_by_an_output_alias_of_a_set_operation_is_refused():
    """Postgres names the result after the leftmost arm, so `e` is the masked column."""
    sql = "SELECT id, email AS e FROM users UNION ALL SELECT id, email FROM contacts ORDER BY e"
    assert "ORDER BY e" in rejects(sql)


def test_an_alias_masked_only_in_the_leftmost_arm_is_refused():
    sql = "SELECT id, email AS e FROM users UNION ALL SELECT id, note FROM plain ORDER BY e"
    assert "ORDER BY e" in rejects(sql)


def test_an_alias_over_a_set_operation_masked_only_in_the_right_arm_is_refused():
    """The name comes from the left arm; the mask comes from either."""
    sql = "SELECT id, note AS e FROM plain UNION ALL SELECT id, email FROM users ORDER BY e"
    assert "ORDER BY e" in rejects(sql)


def test_an_unmasked_alias_over_a_set_operation_is_still_allowed():
    check("SELECT id, note AS e FROM plain UNION ALL SELECT id, note FROM plain ORDER BY e")


# --- 8c. the same blind spot behind a wildcard -----------------------------
#
# The positional check needs to know which output column a position *is*. A `*`
# over a masking table hides that: the policy layer has no catalog, so it can
# say the wildcard carries a mask but not where in the row it lands. That was
# the same hole one level further out - `SELECT * FROM users ORDER BY 2` sorted
# on the real address too - and it is now refused rather than guessed.


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM users ORDER BY 2",
        # position 1 is `id` in practice, but only the catalog knows that
        "SELECT * FROM users ORDER BY 1",
        "SELECT * FROM users GROUP BY 2",
        # through a subquery, a renaming alias list, and a CTE
        "SELECT * FROM (SELECT id, email FROM users) s ORDER BY 2",
        "SELECT * FROM (SELECT id, email FROM users) s(a, b) ORDER BY 2",
        "WITH u AS (SELECT id, email FROM users) SELECT * FROM u ORDER BY 2",
        # ... and over a set operation, where both halves of the gap meet
        "SELECT * FROM (SELECT id, email FROM users UNION ALL SELECT id, email FROM contacts) s ORDER BY 2",
        # `TABLE users` is a wildcard select, so a set operation of two is all wildcard
        "TABLE users UNION ALL TABLE contacts ORDER BY 2",
    ],
)
def test_a_position_behind_a_masking_wildcard_is_refused(sql):
    assert "points at a column of a '*'" in rejects(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM plain ORDER BY 2",
        "SELECT * FROM plain GROUP BY 2",
        "TABLE plain UNION ALL TABLE plain ORDER BY 2",
        "SELECT * FROM (SELECT id, note FROM plain UNION ALL SELECT id, note FROM plain) s ORDER BY 2",
    ],
)
def test_a_position_behind_an_unmasked_wildcard_is_allowed(sql):
    """The refusal only applies when the wildcard actually carries a mask."""
    check(sql)


# --- 8d. what did *not* have the blind spot --------------------------------


def test_the_non_set_operation_positional_path_still_works():
    assert "ORDER BY position 2" in rejects("SELECT id, email FROM users ORDER BY 2")
    assert "GROUP BY position 2" in rejects("SELECT id, email FROM users GROUP BY 2")


def test_an_unmasked_position_on_a_plain_select_is_still_allowed():
    check("SELECT id, email FROM users ORDER BY 1")
    check("SELECT id, note FROM plain ORDER BY 2")


def test_group_by_cannot_attach_to_a_set_operation_node():
    """Postgres' grammar puts GROUP BY on the leaf SELECT, so there is no gap to close.

    `... UNION ALL SELECT ... GROUP BY 2` groups the right *arm*, which the
    per-level check already covers, and parenthesising the arms to force the
    clause onto the set operation itself does not parse at all.
    """
    assert "GROUP BY position 2" in rejects("SELECT id, note FROM plain UNION ALL SELECT id, email FROM users GROUP BY 2")
    with pytest.raises(pglast.parser.ParseError):
        pglast.parse_sql("(SELECT id FROM plain) UNION ALL (SELECT id FROM plain) GROUP BY 1")


def test_distinct_on_cannot_attach_to_a_set_operation_node():
    """DISTINCT is a leaf-SELECT clause too, and it takes expressions, not positions."""
    parsed = pglast.parse_sql("SELECT DISTINCT id FROM plain UNION ALL SELECT id FROM plain")[0].stmt
    assert parsed.distinctClause is None
    assert parsed.larg.distinctClause is not None


def test_distinct_on_over_a_derived_set_operation_is_already_refused():
    """It arrives as a ColumnRef in a predicate slot, which the laundered-mask check owns."""
    sql = "SELECT DISTINCT ON (s.e) s.id FROM (SELECT id, email AS e FROM users UNION ALL SELECT id, email FROM contacts) s"
    assert "cannot be used as a filter, join key, grouping or ordering key" in rejects(sql)


# --- 8e. the scope shadowing the shared shape needed ------------------------
#
# Resolving a set operation through `_shape_of` means shaping its arms from
# inside the column walk, whose scope stack already holds the FROM-subquery
# that *contains* them. `SELECT ... FROM (a UNION ALL b) s` would then see `s`
# beside the arm's own `users` and call `email` ambiguous - refusing a query
# with nothing wrong with it. A bare name binds to the innermost level that
# owns it, so the source search now stops at the first level that matches.


def test_a_bare_name_binds_to_the_innermost_level_that_owns_it():
    """The subquery's own alias no longer shadows-by-ambiguity into its arms."""
    check("SELECT s.id FROM (SELECT id, email FROM users UNION ALL SELECT id, email FROM contacts ORDER BY 1) s")
    assert plan("SELECT s.email FROM (SELECT id, email FROM users) s") == ["email"]


def test_ambiguity_within_one_level_is_still_refused():
    """Two masked relations in the *same* FROM list is a real ambiguity."""
    assert "more than one masked source" in rejects("SELECT email FROM contacts c, users u")


def test_a_correlated_reference_still_resolves_to_the_outer_relation():
    """Stopping at the first *matching* level is not the same as stopping at the first level."""
    assert plan("SELECT v.column1 FROM users u, LATERAL (VALUES (u.email)) v") == ["column1"]
    assert "email" in rejects("SELECT id FROM plain WHERE id IN (SELECT email FROM users)")
