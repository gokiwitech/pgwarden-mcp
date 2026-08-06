"""Unit tests for SequenceHealthCalc: name parsing, and skipping unreadable sequences."""

from __future__ import annotations

import asyncio
import re
from typing import Any
from typing import Dict
from typing import List

import psycopg
import pytest

from pgwarden_mcp.database_health.sequence_health_calc import SequenceHealthCalc
from pgwarden_mcp.sql import SqlDriver


class TestParseSequenceName:
    """Tests for _parse_sequence_name method."""

    @pytest.fixture
    def calc(self):
        """Create a SequenceHealthCalc instance with a mock driver."""
        # We only need the instance for calling _parse_sequence_name
        # which doesn't use the sql_driver
        return SequenceHealthCalc(sql_driver=None)  # type: ignore[arg-type]

    def test_simple_sequence(self, calc):
        """Parse simple unquoted sequence name."""
        schema, name = calc._parse_sequence_name("nextval('my_seq'::regclass)")
        assert schema == "public"
        assert name == "my_seq"

    def test_sequence_with_schema(self, calc):
        """Parse sequence with explicit schema."""
        schema, name = calc._parse_sequence_name("nextval('myschema.my_seq'::regclass)")
        assert schema == "myschema"
        assert name == "my_seq"

    def test_uppercase_sequence(self, calc):
        """Parse uppercase sequence name (quoted in PostgreSQL)."""
        schema, name = calc._parse_sequence_name("nextval('\"UpperCaseSeq\"'::regclass)")
        assert schema == "public"
        assert name == "UpperCaseSeq"

    def test_uppercase_with_schema(self, calc):
        """Parse uppercase sequence with schema."""
        schema, name = calc._parse_sequence_name('nextval(\'"MySchema"."MySeq"\'::regclass)')
        assert schema == "MySchema"
        assert name == "MySeq"

    def test_text_cast_format(self, calc):
        """Parse sequence with text cast format."""
        schema, name = calc._parse_sequence_name("nextval(('my_seq'::text)::regclass)")
        assert schema == "public"
        assert name == "my_seq"

    def test_serial_sequence_naming(self, calc):
        """Parse auto-generated SERIAL sequence name."""
        schema, name = calc._parse_sequence_name("nextval('users_id_seq'::regclass)")
        assert schema == "public"
        assert name == "users_id_seq"

    def test_uppercase_table_serial(self, calc):
        """Parse sequence from uppercase table with SERIAL column."""
        # PostgreSQL generates: "TableName_column_seq"
        schema, name = calc._parse_sequence_name("nextval('\"UpperCaseOrders_id_seq\"'::regclass)")
        assert schema == "public"
        assert name == "UpperCaseOrders_id_seq"

    # Known limitation: sequence names containing dots
    # This test documents the current behavior (which is incorrect for this edge case)
    @pytest.mark.xfail(reason="Known limitation: dots in sequence names not supported")
    def test_sequence_name_with_dot(self, calc):
        """Sequence names containing dots are not correctly parsed.

        This is a known limitation. In PostgreSQL, you can have a sequence
        named "my.seq" (with a literal dot), which would be stored as:
        nextval('"my.seq"'::regclass)

        The current parser incorrectly splits this as schema="my", name="seq".
        """
        schema, name = calc._parse_sequence_name("nextval('\"my.seq\"'::regclass)")
        assert schema == "public"
        assert name == "my.seq"


# --- skipping sequences that cannot be read -------------------------------

SEQUENCE_NAME = re.compile(r'FROM\s+"([^"]+)"\."([^"]+)"')


def _default_row(table: str, sequence: str, column: str = "id", column_type: str = "integer") -> Dict[str, Any]:
    """One row of the catalog scan that opens ``_get_sequence_metrics``."""
    return {
        "table_schema": "public",
        "table": table,
        "column": column,
        "column_type": column_type,
        "default_value": f"nextval('{sequence}'::regclass)",
    }


class FakeDriver:
    """A SqlDriver stand-in whose per-sequence reads are scripted per sequence.

    ``outcomes`` maps a sequence name either to the ``last_value`` it reports or
    to an exception to raise, so a test can mix readable and unreadable
    sequences in a single scan the way a real allowlisted database does.
    """

    def __init__(self, defaults: List[Dict[str, Any]], outcomes: Dict[str, Any]):
        self.defaults = defaults
        self.outcomes = outcomes
        self.reads: List[str] = []

    async def execute_query(self, query, params=None, force_readonly=True, agent_sql=False):
        if "pg_attrdef" in query:
            return [SqlDriver.RowResult(cells=dict(row)) for row in self.defaults]

        match = SEQUENCE_NAME.search(query)
        assert match, f"unexpected query: {query}"
        sequence = match.group(2)
        self.reads.append(sequence)

        outcome = self.outcomes[sequence]
        if isinstance(outcome, BaseException):
            raise outcome
        return [SqlDriver.RowResult(cells={"readable": True, "last_value": outcome})]


def _refusal(message: str) -> ValueError:
    """A guardrail rejection: the policy layer's PolicyViolation subclasses ValueError."""
    return ValueError(message)


def _wrapped_infrastructure_failure() -> ValueError:
    """What the drivers raise when the pool is gone: a ValueError over the real cause."""
    error = ValueError("Connection attempt failed: server closed the connection")
    error.__cause__ = psycopg.OperationalError("server closed the connection unexpectedly")
    return error


def _calc(defaults, outcomes) -> tuple[SequenceHealthCalc, FakeDriver]:
    driver = FakeDriver(defaults, outcomes)
    return SequenceHealthCalc(sql_driver=driver), driver  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_a_refused_sequence_is_skipped_and_the_rest_are_reported():
    """One rejection must not abort the scan: the readable sequences still count."""
    calc, driver = _calc(
        [
            _default_row("users", "users_id_seq"),
            _default_row("internal_audit", "internal_audit_id_seq"),
            _default_row("orders", "orders_id_seq"),
        ],
        {
            "users_id_seq": 10,
            "internal_audit_id_seq": _refusal("relation 'public.internal_audit_id_seq' is not allowed by the policy"),
            "orders_id_seq": 20,
        },
    )

    result = await calc.sequence_danger_check()

    # The refusal did not stop the loop: the sequence after it was still read.
    assert driver.reads == ["users_id_seq", "internal_audit_id_seq", "orders_id_seq"]
    assert "All 2 readable sequences have healthy usage levels." in result
    assert "1 sequence could not be read and was skipped" in result
    assert "public.internal_audit_id_seq" in result


@pytest.mark.asyncio
async def test_the_skipped_count_is_reported_rather_than_claiming_every_sequence_is_healthy():
    """The headline must never read as a complete answer when it is a partial one."""
    calc, _driver = _calc(
        [_default_row("users", "users_id_seq")] + [_default_row(f"report_{i}", f"report_{i}_id_seq") for i in range(3)],
        {
            "users_id_seq": 1,
            **{f"report_{i}_id_seq": _refusal("not allowed by the policy") for i in range(3)},
        },
    )

    result = await calc.sequence_danger_check()

    assert "3 sequences could not be read and were skipped, so their usage is unknown:" in result
    assert result.count("public.report_") == 3
    # The old wording claimed completeness it did not have.
    assert "All sequences have healthy usage levels." not in result


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [
        psycopg.errors.InsufficientPrivilege("permission denied for sequence orders_id_seq"),
        psycopg.errors.UndefinedTable('relation "public.orders_id_seq" does not exist'),
        psycopg.errors.UndefinedObject("sequence orders_id_seq does not exist"),
    ],
    ids=["revoked-grant", "dropped-between-scan-and-read", "undefined-object"],
)
async def test_a_genuine_per_sequence_read_failure_is_skipped_too(error):
    calc, _driver = _calc(
        [_default_row("users", "users_id_seq"), _default_row("orders", "orders_id_seq")],
        {"users_id_seq": 5, "orders_id_seq": error},
    )

    result = await calc.sequence_danger_check()

    assert "All 1 readable sequences have healthy usage levels." in result
    assert "public.orders_id_seq" in result


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [
        psycopg.OperationalError("connection is closed"),
        _wrapped_infrastructure_failure(),
        asyncio.TimeoutError(),
    ],
    ids=["operational-error", "value-error-over-operational-error", "timeout"],
)
async def test_an_infrastructure_failure_still_aborts_the_whole_check(error):
    """Skipping must be narrow: a dead database is not one unreadable sequence."""
    calc, _driver = _calc(
        [_default_row("users", "users_id_seq"), _default_row("orders", "orders_id_seq")],
        {"users_id_seq": error, "orders_id_seq": 1},
    )

    with pytest.raises(type(error)):
        await calc.sequence_danger_check()


@pytest.mark.asyncio
async def test_when_nothing_can_be_read_the_report_says_so():
    calc, _driver = _calc(
        [_default_row("internal_audit", "internal_audit_id_seq")],
        {"internal_audit_id_seq": _refusal("not allowed by the policy")},
    )

    result = await calc.sequence_danger_check()

    assert result.startswith("No sequence could be read, so no usage level is known.")
    assert "public.internal_audit_id_seq" in result


@pytest.mark.asyncio
async def test_an_unhealthy_sequence_is_still_reported_alongside_the_skipped_ones():
    calc, _driver = _calc(
        [_default_row("users", "users_id_seq"), _default_row("internal_audit", "internal_audit_id_seq")],
        {
            "users_id_seq": 2_100_000_000,  # over 90% of a 32-bit sequence
            "internal_audit_id_seq": _refusal("not allowed by the policy"),
        },
    )

    result = await calc.sequence_danger_check()

    assert "Sequences approaching maximum value:" in result
    assert "Sequence 'public.users_id_seq' used for users.id" in result
    assert "1 sequence could not be read and was skipped" in result


@pytest.mark.asyncio
async def test_only_the_names_of_the_first_ten_skipped_sequences_are_listed():
    """A database with hundreds of denied sequences must not produce a wall of text."""
    count = 14
    calc, _driver = _calc(
        [_default_row(f"t{i:02d}", f"t{i:02d}_id_seq") for i in range(count)],
        {f"t{i:02d}_id_seq": _refusal("not allowed by the policy") for i in range(count)},
    )

    result = await calc.sequence_danger_check()

    assert f"{count} sequences could not be read" in result
    assert "public.t00_id_seq" in result
    assert "public.t13_id_seq" not in result
    assert "and 4 more" in result


@pytest.mark.asyncio
async def test_no_sequences_at_all_is_still_reported_the_old_way():
    calc, _driver = _calc([], {})

    assert await calc.sequence_danger_check() == "No sequences found in the database."
