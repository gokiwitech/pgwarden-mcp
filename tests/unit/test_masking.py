import datetime
import logging
import unicodedata
import uuid
from decimal import Decimal

import pytest

from pgwarden_mcp.policy.masking import ALLOWED_HASH_ALGORITHMS
from pgwarden_mcp.policy.masking import MASK_SALT_ENV_VAR
from pgwarden_mcp.policy.masking import MASK_STRATEGIES
from pgwarden_mcp.policy.masking import MASK_STRATEGY_NAMES
from pgwarden_mcp.policy.masking import REDACTED
from pgwarden_mcp.policy.masking import MaskConfigError
from pgwarden_mcp.policy.masking import apply_mask
from pgwarden_mcp.policy.masking import build_column_maskers
from pgwarden_mcp.policy.masking import get_mask_function
from pgwarden_mcp.policy.masking import mask_email
from pgwarden_mcp.policy.masking import mask_hash
from pgwarden_mcp.policy.masking import mask_null
from pgwarden_mcp.policy.masking import mask_partial
from pgwarden_mcp.policy.masking import mask_phone
from pgwarden_mcp.policy.masking import mask_redact
from pgwarden_mcp.policy.masking import mask_regex
from pgwarden_mcp.policy.masking import resolve_mask_salt
from pgwarden_mcp.policy.masking import validate_mask_rule
from pgwarden_mcp.policy.models import MaskRule

SALT = "unit-test-salt-0123456789"
OTHER_SALT = "a-different-salt-987654321"
NO_ENV: dict[str, str] = {}

# One minimal-but-valid rule per strategy, used by the cross-cutting tests.
RULES_BY_STRATEGY = {
    "redact": {"strategy": "redact"},
    "null": {"strategy": "null"},
    "hash": {"strategy": "hash", "params": {"salt": SALT}},
    "partial": {"strategy": "partial", "params": {"show_first": 1, "show_last": 1}},
    "email": {"strategy": "email"},
    "phone": {"strategy": "phone"},
    "regex": {"strategy": "regex", "params": {"pattern": r"\d"}},
}

ALL_RULES = list(RULES_BY_STRATEGY.values())
ALL_RULE_IDS = list(RULES_BY_STRATEGY)


def mask(rule, value):
    """Apply a rule with the test environment pinned (no ambient salt)."""
    return apply_mask(rule, value, env=NO_ENV)


# --- registry -------------------------------------------------------------


def test_registry_contains_the_documented_strategies():
    assert set(MASK_STRATEGIES) == {"redact", "null", "hash", "partial", "email", "phone", "regex"}
    assert MASK_STRATEGY_NAMES == tuple(sorted(MASK_STRATEGIES))


def test_every_strategy_has_a_rule_in_this_test_module():
    """A new strategy must arrive with cross-cutting test coverage."""
    assert set(RULES_BY_STRATEGY) == set(MASK_STRATEGIES)


# --- trap: NULL in, NULL out ----------------------------------------------


@pytest.mark.parametrize("rule", ALL_RULES, ids=ALL_RULE_IDS)
def test_none_is_never_masked_into_a_value(rule):
    """Masking a NULL would imply data exists where none does."""
    assert mask(rule, None) is None


def test_none_survives_direct_calls_too():
    assert mask_redact(None) is None
    assert mask_null(None) is None
    assert mask_hash(None, salt=SALT) is None
    assert mask_partial(None, show_last=2) is None
    assert mask_email(None) is None
    assert mask_phone(None) is None
    assert mask_regex(None, pattern=".") is None


# --- trap: the empty string is not NULL -----------------------------------


@pytest.mark.parametrize("rule", [RULES_BY_STRATEGY[name] for name in ("redact", "partial", "email", "phone", "regex")])
def test_empty_string_is_preserved(rule):
    """'' carries no PII; keeping it keeps '' distinct from NULL."""
    assert mask(rule, "") == ""


def test_empty_string_is_nulled_by_the_null_strategy():
    assert mask(RULES_BY_STRATEGY["null"], "") is None


def test_empty_string_still_hashes():
    """hash stays total so GROUP BY buckets stay consistent."""
    digest = mask(RULES_BY_STRATEGY["hash"], "")
    assert isinstance(digest, str) and digest != ""
    assert digest == mask(RULES_BY_STRATEGY["hash"], "")


# --- redact ---------------------------------------------------------------


def test_redact_replaces_everything():
    assert mask_redact("ajay@gokiwi.in") == REDACTED
    assert mask_redact(42) == REDACTED
    assert mask_redact({"ssn": "111-22-3333"}) == REDACTED
    assert mask_redact(b"\x00\x01") == REDACTED


def test_redact_placeholder_is_configurable():
    assert mask_redact("x", placeholder="<hidden>") == "<hidden>"


# --- null -----------------------------------------------------------------


@pytest.mark.parametrize("value", ["secret", 0, "", {"a": 1}, b"bytes", False])
def test_null_discards_every_value(value):
    assert mask_null(value) is None


# --- hash -----------------------------------------------------------------


def test_hash_is_stable_for_the_same_input_and_salt():
    assert mask_hash("ajay@gokiwi.in", salt=SALT) == mask_hash("ajay@gokiwi.in", salt=SALT)


def test_hash_distinguishes_different_inputs():
    assert mask_hash("a@x.io", salt=SALT) != mask_hash("b@x.io", salt=SALT)


def test_hash_changes_with_the_salt():
    """Two deployments with different salts must not be correlatable."""
    assert mask_hash("ajay@gokiwi.in", salt=SALT) != mask_hash("ajay@gokiwi.in", salt=OTHER_SALT)


def test_hash_never_echoes_the_input_or_the_salt():
    digest = mask_hash("ajay@gokiwi.in", salt=SALT)
    assert "ajay" not in digest
    assert SALT not in digest


def test_hash_output_is_truncated_hex_of_the_requested_length():
    digest = mask_hash("value", salt=SALT, length=12)
    assert len(digest) == 12
    assert all(ch in "0123456789abcdef" for ch in digest)
    assert mask_hash("value", salt=SALT, length=32).startswith(digest)


def test_hash_prefix_is_prepended():
    assert mask_hash("value", salt=SALT, prefix="usr_") == "usr_" + mask_hash("value", salt=SALT)


@pytest.mark.parametrize("algorithm", sorted(ALLOWED_HASH_ALGORITHMS))
def test_hash_supports_every_allowed_algorithm(algorithm):
    digest = mask_hash("value", salt=SALT, algorithm=algorithm)
    assert len(digest) == 12


def test_hash_rejects_an_unsupported_algorithm():
    with pytest.raises(MaskConfigError, match="algorithm"):
        mask_hash("value", salt=SALT, algorithm="md5")


@pytest.mark.parametrize("bad_salt", [None, "", "   ", 12345, "short"])
def test_hash_refuses_to_run_without_a_real_salt(bad_salt):
    """An unsalted hash of a low-cardinality column is brute-forceable."""
    with pytest.raises(MaskConfigError, match="salt"):
        mask_hash("+919876543210", salt=bad_salt)  # type: ignore[arg-type]


def test_hash_groups_equal_values_across_calls():
    """The GROUP BY property Phase 5b depends on."""
    rows = ["a@x.io", "b@x.io", "a@x.io", "c@x.io", "a@x.io"]
    masker = get_mask_function(RULES_BY_STRATEGY["hash"], env=NO_ENV)
    digests = [masker(row) for row in rows]
    assert len(set(digests)) == 3
    assert digests[0] == digests[2] == digests[4]


def test_hash_normalizes_unicode_so_equal_text_agrees():
    """The NFC and NFD spellings of the same text must hash alike."""
    composed = unicodedata.normalize("NFC", "caf\u00e9")
    decomposed = unicodedata.normalize("NFD", "caf\u00e9")
    assert composed != decomposed
    assert mask_hash(composed, salt=SALT) == mask_hash(decomposed, salt=SALT)


def test_hash_handles_non_string_types():
    for value in (42, Decimal("10.5"), uuid.UUID("12345678-1234-5678-1234-567812345678"), datetime.date(2026, 8, 5), b"\x00\xff", True):
        digest = mask_hash(value, salt=SALT)
        assert isinstance(digest, str) and len(digest) == 12


def test_hash_of_structured_values_is_key_order_independent():
    assert mask_hash({"a": 1, "b": 2}, salt=SALT) == mask_hash({"b": 2, "a": 1}, salt=SALT)
    assert mask_hash({"a": 1}, salt=SALT) != mask_hash({"a": 2}, salt=SALT)


def test_hash_of_a_list_is_order_sensitive():
    assert mask_hash([1, 2], salt=SALT) != mask_hash([2, 1], salt=SALT)


def test_hash_collapses_scalar_types_so_cross_type_joins_survive():
    """Documented behaviour: text '123' and integer 123 hash alike."""
    assert mask_hash(123, salt=SALT) == mask_hash("123", salt=SALT)


# --- partial --------------------------------------------------------------


@pytest.mark.parametrize(
    "value,kwargs,expected",
    [
        ("4111111111111111", {"show_last": 4}, "************1111"),
        ("ajay", {"show_first": 2, "show_last": 0}, "aj**"),
        ("ajay", {"show_first": 1, "show_last": 1}, "a**y"),
        ("ajay", {"show_first": 0, "show_last": 0}, "****"),
        ("ajay", {"show_first": 2, "show_last": 2, "mask_char": "#"}, "####"),
        ("abcdef", {"show_first": 1, "show_last": 1, "mask_char": "#"}, "a####f"),
        ("abcde", {"show_first": 2, "show_last": 2}, "ab*de"),
    ],
)
def test_partial_keeps_only_the_configured_edges(value, kwargs, expected):
    assert mask_partial(value, **kwargs) == expected


@pytest.mark.parametrize("value", ["abc", "ab", "a"])
def test_partial_degrades_to_fully_masked_on_short_values(value):
    """show_first=2/show_last=2 must never hand back the whole value."""
    result = mask_partial(value, show_first=2, show_last=2)
    assert result == "*" * len(value)
    assert value not in result


def test_partial_min_hidden_can_require_a_bigger_gap():
    assert mask_partial("abcde", show_first=2, show_last=2, min_hidden=2) == "*****"
    assert mask_partial("abcdef", show_first=2, show_last=2, min_hidden=2) == "ab**ef"


def test_partial_min_hidden_is_floored_at_one():
    """min_hidden=0 must not become 'reveal everything'."""
    assert mask_partial("abcd", show_first=2, show_last=2, min_hidden=0) == "****"


def test_partial_mask_length_hides_the_value_length():
    assert mask_partial("4111111111111111", show_last=4, mask_length=3) == "***1111"
    assert mask_partial("abc", show_first=2, show_last=2, mask_length=3) == "***"


def test_partial_stringifies_scalars():
    assert mask_partial(1234567, show_last=2) == "*****67"
    assert mask_partial(Decimal("10.50"), show_last=2) == "***50"
    assert mask_partial(datetime.date(2026, 8, 5), show_last=4) == "******8-05"


def test_partial_fully_redacts_structured_and_binary_values():
    """Slicing a JSON dump would leak keys and produce invalid JSON."""
    assert mask_partial({"ssn": "111-22-3333"}, show_last=4) == REDACTED
    assert mask_partial(["a", "b"], show_last=1) == REDACTED
    assert mask_partial(b"\x00\x01\x02", show_last=1) == REDACTED


def test_partial_negative_counts_are_clamped_not_crashed():
    assert mask_partial("abcdef", show_first=-3, show_last=-1) == "******"


# --- unicode traps --------------------------------------------------------


def test_partial_does_not_split_a_combining_sequence():
    """'cafe' + U+0301 is four characters, not five, and the mark never leaks alone."""
    decomposed = "cafe\u0301"
    assert len(decomposed) == 5
    assert mask_partial(decomposed, show_first=3) == "caf*"
    assert mask_partial(decomposed, show_first=4) == "****"
    assert mask_partial(decomposed, show_last=1) == "***e\u0301"
    assert "\u0301" not in mask_partial(decomposed, show_first=3)


def test_partial_does_not_split_an_emoji_zwj_sequence():
    family = "\U0001f468\u200d\U0001f469\u200d\U0001f467"
    assert mask_partial(f"a{family}b", show_first=1, show_last=1) == "a*b"
    assert mask_partial(family, show_first=1, show_last=1) == "*"


def test_partial_treats_a_flag_as_one_character():
    india = "\U0001f1ee\U0001f1f3"
    assert mask_partial(f"x{india}y", show_first=1, show_last=1) == "x*y"
    # Two flags are two characters, not four: the pairing does not run away.
    assert mask_partial(india + india, show_first=0, show_last=0) == "**"


def test_partial_counts_a_spacing_vowel_sign_with_its_base():
    """Devanagari 'va' + 'aa' matra is one character, so it is masked as one."""
    text = "\u0905\u091c\u092f\u0930\u0928\u0935\u093e"  # 7 code points, 6 clusters
    assert mask_partial(text, show_first=2, show_last=0) == "\u0905\u091c****"


# --- email ----------------------------------------------------------------


@pytest.mark.parametrize(
    "value,expected",
    [
        ("ajay@gokiwi.in", "aj**@gokiwi.in"),
        ("a.very.long.name@example.co.uk", "a." + "*" * 14 + "@example.co.uk"),
        ("ab@gokiwi.in", "**@gokiwi.in"),  # local part is never shown in full
        ("a@gokiwi.in", "*@gokiwi.in"),
        ("user@localhost", "us**@localhost"),
    ],
)
def test_email_keeps_the_domain_and_masks_the_local_part(value, expected):
    assert mask_email(value) == expected


def test_email_show_first_is_configurable():
    assert mask_email("ajay@gokiwi.in", show_first=0) == "****@gokiwi.in"
    assert mask_email("ajay@gokiwi.in", show_first=3) == "aja*@gokiwi.in"
    assert mask_email("ajay@gokiwi.in", show_first=99) == "****@gokiwi.in"


def test_email_uses_the_last_at_sign():
    assert mask_email('"weird@local"@gokiwi.in') == '"w' + "*" * 11 + "@gokiwi.in"


@pytest.mark.parametrize(
    "value",
    [
        "not-an-email",
        "@gokiwi.in",
        "ajay@",
        "ajay gupta@gokiwi.in",
        "ajay@gokiwi .in",
        "@",
    ],
)
def test_email_falls_back_to_full_redaction_on_malformed_input(value):
    """Partial masking of a non-address could echo it straight back out."""
    assert mask_email(value) == REDACTED


def test_email_redacts_non_text_values():
    assert mask_email(12345) == REDACTED
    assert mask_email({"email": "ajay@gokiwi.in"}) == REDACTED
    assert mask_email(b"ajay@gokiwi.in") == REDACTED


def test_email_mask_length_hides_the_local_part_length():
    assert mask_email("a.very.long.name@example.com", mask_length=3) == "a.***@example.com"


# --- phone ----------------------------------------------------------------


@pytest.mark.parametrize(
    "value,kwargs,expected",
    [
        ("+1 (555) 123-4567", {}, "*******4567"),
        ("9876543210", {}, "******3210"),
        ("9876543210", {"show_last": 2}, "********10"),
        ("9876543210", {"show_last": 0}, "**********"),
        ("+91-98765-43210", {"show_last": 4, "mask_char": "#"}, "########3210"),
    ],
)
def test_phone_keeps_only_the_last_digits(value, kwargs, expected):
    assert mask_phone(value, **kwargs) == expected


def test_phone_fully_masks_when_there_are_not_enough_digits():
    assert mask_phone("123", show_last=4) == "***"
    assert mask_phone("1234", show_last=4) == "****"


def test_phone_redacts_values_with_no_ascii_digits():
    """Free text in a phone column must not pass through unmasked."""
    assert mask_phone("call me") == REDACTED
    assert mask_phone("९८७६५४३२१०") == REDACTED


def test_phone_handles_non_string_types():
    assert mask_phone(9876543210) == "******3210"
    assert mask_phone({"number": "9876543210"}) == REDACTED
    assert mask_phone(b"9876543210") == REDACTED


# --- regex ----------------------------------------------------------------


def test_regex_replaces_every_match_by_default():
    assert mask_regex("id 12345 and 678", pattern=r"\d+") == "id *** and ***"


def test_regex_replacement_and_count_are_configurable():
    assert mask_regex("a1b2", pattern=r"\d", replacement="#", count=1) == "a#b2"


def test_regex_supports_backreferences_and_flags():
    assert mask_regex("ACC-1234", pattern=r"(acc-)\d+", replacement=r"\1****", flags="i") == "ACC-****"


def test_regex_leaves_non_matching_values_unchanged():
    assert mask_regex("nothing here", pattern=r"\d+") == "nothing here"


def test_regex_redacts_oversized_input_instead_of_matching_it():
    """No timeout exists for re; the length cap is the ReDoS guard."""
    long_value = "a" * 100
    assert mask_regex(long_value, pattern=r"(a+)+$", max_input_length=50) == REDACTED
    assert mask_regex("a" * 10, pattern=r"a+", max_input_length=50) == "***"


def test_regex_redacts_structured_and_binary_values():
    assert mask_regex({"a": "1"}, pattern=r"\d") == REDACTED
    assert mask_regex(b"123", pattern=r"\d") == REDACTED


def test_regex_masks_stringified_scalars():
    assert mask_regex(12345, pattern=r"\d", replacement="*") == "*****"


def test_regex_rejects_an_invalid_replacement_template():
    with pytest.raises(MaskConfigError, match="replacement"):
        mask_regex("abc", pattern=r"(a)", replacement=r"\9")


def test_regex_rejects_unknown_flags():
    with pytest.raises(MaskConfigError, match="flag"):
        mask_regex("abc", pattern=r"a", flags="z")


# --- determinism and purity ------------------------------------------------


@pytest.mark.parametrize("rule", ALL_RULES, ids=ALL_RULE_IDS)
def test_masking_is_deterministic_across_many_rows(rule):
    masker = get_mask_function(rule, env=NO_ENV)
    values = ["ajay@gokiwi.in", "9876543210", "", None, 42, {"a": 1}]
    first = [masker(value) for value in values]
    second = [masker(value) for value in values]
    assert first == second
    # A freshly bound masker must agree with the first one: no hidden state.
    assert [get_mask_function(rule, env=NO_ENV)(value) for value in values] == first


@pytest.mark.parametrize("rule", ALL_RULES, ids=ALL_RULE_IDS)
def test_masking_does_not_mutate_its_input(rule):
    value = {"email": "ajay@gokiwi.in", "digits": [1, 2, 3]}
    snapshot = {"email": "ajay@gokiwi.in", "digits": [1, 2, 3]}
    mask(rule, value)
    assert value == snapshot


def test_binding_a_rule_does_not_mutate_the_rule():
    """Resolving the salt must not write it back into the config object."""
    rule = MaskRule(strategy="hash", params={})
    get_mask_function(rule, salt=SALT)
    assert "salt" not in rule.params


# --- validation helper ----------------------------------------------------


@pytest.mark.parametrize("rule", ALL_RULES, ids=ALL_RULE_IDS)
def test_validate_accepts_the_minimal_rules(rule):
    validate_mask_rule(rule, env=NO_ENV)


def test_validate_rejects_an_unknown_strategy():
    with pytest.raises(MaskConfigError) as exc_info:
        validate_mask_rule({"strategy": "encrypt"}, env=NO_ENV)
    message = str(exc_info.value)
    assert "encrypt" in message
    assert "partial" in message  # names what IS available


@pytest.mark.parametrize("rule", [{}, {"strategy": ""}, {"strategy": None}, {"strategy": 7}])
def test_validate_rejects_a_missing_strategy(rule):
    with pytest.raises(MaskConfigError, match="strategy"):
        validate_mask_rule(rule, env=NO_ENV)


def test_validate_rejects_unknown_parameters():
    """A typo would otherwise silently fall back to the defaults."""
    with pytest.raises(MaskConfigError) as exc_info:
        validate_mask_rule({"strategy": "partial", "params": {"show_lastt": 4}}, env=NO_ENV)
    message = str(exc_info.value)
    assert "show_lastt" in message
    assert "show_last" in message  # lists the accepted names


@pytest.mark.parametrize(
    "rule,expected",
    [
        ({"strategy": "partial", "params": {"show_last": "4"}}, "integer"),
        ({"strategy": "partial", "params": {"show_last": True}}, "integer"),
        ({"strategy": "partial", "params": {"show_last": -1}}, ">= 0"),
        ({"strategy": "partial", "params": {"min_hidden": 0}}, ">= 1"),
        ({"strategy": "partial", "params": {"mask_char": ""}}, "empty"),
        ({"strategy": "partial", "params": {"mask_char": "**"}}, "single character"),
        ({"strategy": "partial", "params": {"mask_length": 0}}, ">= 1"),
        ({"strategy": "redact", "params": {"placeholder": 5}}, "string"),
        ({"strategy": "hash", "params": {"salt": SALT, "length": 4}}, ">= 8"),
        ({"strategy": "hash", "params": {"salt": SALT, "length": 999}}, "<= 64"),
        ({"strategy": "hash", "params": {"salt": SALT, "algorithm": "md5"}}, "algorithm"),
        ({"strategy": "regex", "params": {"pattern": "([a-z"}}, "valid regular expression"),
        ({"strategy": "regex", "params": {"pattern": "a", "flags": "q"}}, "unknown flag"),
        ({"strategy": "regex", "params": {"pattern": "a", "max_input_length": 0}}, ">= 1"),
        ({"strategy": "regex", "params": {"pattern": ""}}, "empty"),
    ],
)
def test_validate_rejects_bad_parameters(rule, expected):
    with pytest.raises(MaskConfigError, match=expected):
        validate_mask_rule(rule, env=NO_ENV)


def test_validate_rejects_a_regex_rule_without_a_pattern():
    with pytest.raises(MaskConfigError, match="pattern"):
        validate_mask_rule({"strategy": "regex"}, env=NO_ENV)


def test_validate_rejects_params_that_are_not_a_mapping():
    with pytest.raises(MaskConfigError, match="params"):
        validate_mask_rule({"strategy": "partial", "params": ["show_last"]}, env=NO_ENV)


def test_validate_is_a_policy_config_error():
    """Bad masking config must surface like any other bad policy config."""
    from pgwarden_mcp.policy.exceptions import PolicyConfigError

    with pytest.raises(PolicyConfigError):
        validate_mask_rule({"strategy": "nope"}, env=NO_ENV)
    with pytest.raises(ValueError):
        validate_mask_rule({"strategy": "nope"}, env=NO_ENV)


def test_strategy_name_is_normalized():
    assert mask({"strategy": " Partial ", "params": {"show_last": 2}}, "abcdef") == "****ef"


# --- salt resolution -------------------------------------------------------


def test_hash_rule_without_any_salt_fails_at_validation_time():
    with pytest.raises(MaskConfigError) as exc_info:
        validate_mask_rule({"strategy": "hash"}, env=NO_ENV)
    message = str(exc_info.value)
    assert "salt" in message
    assert MASK_SALT_ENV_VAR in message  # tells the operator how to fix it


def test_salt_comes_from_the_environment_when_the_rule_omits_it():
    env = {MASK_SALT_ENV_VAR: SALT}
    assert mask_hash("value", salt=SALT) == apply_mask({"strategy": "hash"}, "value", env=env)


def test_a_blank_environment_salt_does_not_count_as_a_salt():
    with pytest.raises(MaskConfigError, match="salt"):
        validate_mask_rule({"strategy": "hash"}, env={MASK_SALT_ENV_VAR: "   "})


def test_rule_salt_wins_over_the_caller_and_the_environment():
    rule = {"strategy": "hash", "params": {"salt": SALT}}
    digest = apply_mask(rule, "value", salt=OTHER_SALT, env={MASK_SALT_ENV_VAR: "yet-another-salt-1234"})
    assert digest == mask_hash("value", salt=SALT)


def test_caller_salt_wins_over_the_environment():
    digest = apply_mask({"strategy": "hash"}, "value", salt=SALT, env={MASK_SALT_ENV_VAR: OTHER_SALT})
    assert digest == mask_hash("value", salt=SALT)


def test_resolve_mask_salt_prefers_explicit_then_env_then_none():
    assert resolve_mask_salt(SALT, {MASK_SALT_ENV_VAR: OTHER_SALT}) == SALT
    assert resolve_mask_salt(None, {MASK_SALT_ENV_VAR: OTHER_SALT}) == OTHER_SALT
    assert resolve_mask_salt(None, NO_ENV) is None
    assert resolve_mask_salt("  ", {MASK_SALT_ENV_VAR: OTHER_SALT}) == OTHER_SALT


def test_a_short_salt_is_rejected_outright():
    with pytest.raises(MaskConfigError, match="at least"):
        validate_mask_rule({"strategy": "hash", "params": {"salt": "abc"}}, env=NO_ENV)


def test_a_weak_but_legal_salt_warns(caplog):
    with caplog.at_level(logging.WARNING, logger="pgwarden_mcp.policy.masking"):
        validate_mask_rule({"strategy": "hash", "params": {"salt": "12345678"}}, env=NO_ENV)
    assert any("salt" in record.message.lower() for record in caplog.records)


# --- entry points ----------------------------------------------------------


def test_get_mask_function_returns_a_reusable_single_argument_callable():
    masker = get_mask_function({"strategy": "phone", "params": {"show_last": 2}}, env=NO_ENV)
    assert [masker(v) for v in ("9876543210", None, "")] == ["********10", None, ""]


def test_get_mask_function_validates_eagerly():
    with pytest.raises(MaskConfigError):
        get_mask_function({"strategy": "partial", "params": {"show_last": "two"}}, env=NO_ENV)


def test_apply_mask_matches_the_bound_function():
    rule = {"strategy": "email"}
    assert apply_mask(rule, "ajay@gokiwi.in", env=NO_ENV) == get_mask_function(rule, env=NO_ENV)("ajay@gokiwi.in")


def test_rules_may_be_pydantic_models():
    rule = MaskRule(strategy="partial", params={"show_first": 2, "show_last": 2})
    assert apply_mask(rule, "abcdefgh", env=NO_ENV) == "ab****gh"


def test_flattened_parameters_are_accepted():
    """`{strategy: partial, show_last: 2}` is as valid as a nested params block."""
    assert mask({"strategy": "partial", "show_last": 2}, "abcdef") == "****ef"


def test_nested_params_win_over_flattened_ones():
    rule = {"strategy": "partial", "show_last": 1, "params": {"show_last": 2}}
    assert mask(rule, "abcdef") == "****ef"


def test_build_column_maskers_binds_a_whole_table():
    maskers = build_column_maskers(
        {
            "Email": MaskRule(strategy="email", params={}),
            "phone": MaskRule(strategy="phone", params={"show_last": 2}),
            "ssn": MaskRule(strategy="redact", params={}),
        },
        env=NO_ENV,
    )
    assert set(maskers) == {"email", "phone", "ssn"}  # lower-cased for matching
    assert maskers["email"]("ajay@gokiwi.in") == "aj**@gokiwi.in"
    assert maskers["phone"]("9876543210") == "********10"
    assert maskers["ssn"]("111-22-3333") == REDACTED


def test_build_column_maskers_names_the_offending_column():
    with pytest.raises(MaskConfigError) as exc_info:
        build_column_maskers({"email": {"strategy": "nope"}}, env=NO_ENV)
    assert "email" in str(exc_info.value)


def test_build_column_maskers_rejects_case_only_duplicates():
    with pytest.raises(MaskConfigError, match="duplicate"):
        build_column_maskers({"email": {"strategy": "redact"}, "Email": {"strategy": "null"}}, env=NO_ENV)


def test_build_column_maskers_of_an_empty_config():
    assert build_column_maskers({}, env=NO_ENV) == {}


# --- cross-cutting type safety ---------------------------------------------


@pytest.mark.parametrize("rule", ALL_RULES, ids=ALL_RULE_IDS)
@pytest.mark.parametrize(
    "value",
    [
        42,
        -1,
        3.14,
        Decimal("1234.5678"),
        True,
        uuid.UUID("12345678-1234-5678-1234-567812345678"),
        datetime.datetime(2026, 8, 5, 12, 30, 45),
        datetime.date(2026, 8, 5),
        datetime.time(12, 30),
        b"\x00\x01\xff",
        bytearray(b"abc"),
        memoryview(b"abc"),
        {"ssn": "111-22-3333"},
        ["a", "b"],
        ("a", "b"),
        {"a", "b"},
        "plain text",
        "ajay@gokiwi.in",
        "+91 98765 43210",
        "日本語のテキスト",
    ],
)
def test_no_strategy_crashes_on_any_postgres_value_type(rule, value):
    result = mask(rule, value)
    assert result is None or isinstance(result, str)


@pytest.mark.parametrize("rule", [RULES_BY_STRATEGY[name] for name in ("redact", "partial", "email", "phone")])
def test_structured_values_are_never_partially_leaked(rule):
    value = {"ssn": "111-22-3333", "name": "Ajay"}
    assert mask(rule, value) == REDACTED
