"""Pure PII masking functions for the policy layer.

Every strategy in :data:`MASK_STRATEGIES` is a pure, deterministic function of
the shape ``(value, **params) -> masked_value``. There is no global mutable
state, so a rule can be bound once per column (:func:`get_mask_function`) and
the resulting masker called once per cell across many rows.

Cross-cutting rules that hold for *every* strategy:

* ``None`` in, ``None`` out. A SQL NULL is never turned into a mask token:
  doing so would corrupt aggregates and imply that a value exists where none
  does. ``null`` is the only strategy that *produces* ``None``.
* The empty string is not NULL. ``""`` is returned unchanged (except by
  ``null``, which nulls everything, and ``hash``, which must stay total so that
  GROUP BY buckets remain consistent). An empty string carries no PII, and
  preserving it keeps ``''`` distinguishable from NULL and from a real value.
* Non-text values are handled deliberately, never by crashing:
  - scalars (``int``, ``float``, ``Decimal``, ``UUID``, ``datetime``, ``date``,
    ``bool``) are stringified with ``str()`` and masked as text, so a masked
    int comes back as a ``str``;
  - binary (``bytes``, ``bytearray``, ``memoryview``) and structured values
    (``dict``/JSONB, ``list``/array, ``set``, ``tuple``) are *fully redacted* by
    the text strategies. Masking a substring of a JSON dump would leak keys and
    can produce invalid JSON, so it is never attempted. ``hash`` handles both
    kinds natively.
* Text is sliced by grapheme cluster, not by code point, so a combining
  accent, a variation selector or an emoji ZWJ sequence is never cut in half
  and a "show 2 characters" rule never reveals a third.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import inspect
import json
import logging
import re
import unicodedata
from typing import Any
from typing import Callable
from typing import Mapping
from typing import Optional
from typing import Protocol

from ..env_compat import get_env_with_legacy_fallback
from .exceptions import PolicyConfigError

logger = logging.getLogger(__name__)

# --- tunables -------------------------------------------------------------

#: Default stand-in for a fully hidden value.
REDACTED = "***REDACTED***"

#: Default character repeated to hide the parts of a value that are not shown.
DEFAULT_MASK_CHAR = "*"

#: Environment variable consulted for the hash salt when a rule does not carry
#: one. Config files can also reference it via the loader's ``${VAR}`` syntax.
#: Read through :func:`~pgwarden_mcp.env_compat.get_env_with_legacy_fallback`,
#: so the pre-rename ``POSTGRES_MCP_MASK_SALT`` still works (with a warning).
MASK_SALT_ENV_VAR = "PGWARDEN_MASK_SALT"

#: Shorter salts than this are rejected outright.
MIN_SALT_LENGTH = 8

#: Shorter salts than this log a warning: a guessable salt is barely a salt.
RECOMMENDED_SALT_LENGTH = 16

DEFAULT_HASH_LENGTH = 12
MIN_HASH_LENGTH = 8
MAX_HASH_LENGTH = 64

#: Fixed-output algorithms only; no shake_* (variable length) and no md5/sha1.
#: Intersected with what the interpreter actually offers, since a hardened or
#: FIPS build can omit some of them.
_SUPPORTED_HASH_ALGORITHMS = frozenset({"blake2b", "blake2s", "sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512"})
ALLOWED_HASH_ALGORITHMS = frozenset(name for name in _SUPPORTED_HASH_ALGORITHMS if name in hashlib.algorithms_available)

#: Inputs longer than this are fully redacted instead of being run through a
#: user-supplied regex. See :func:`mask_regex` for the reasoning.
DEFAULT_MAX_REGEX_INPUT = 4096

_ASCII_DIGITS = frozenset("0123456789")

_ZWJ = "\u200d"  # zero width joiner
_COMBINING_CATEGORIES = frozenset({"Mn", "Mc", "Me"})

_REGEX_FLAG_CHARS = {
    "a": re.ASCII,
    "i": re.IGNORECASE,
    "m": re.MULTILINE,
    "s": re.DOTALL,
    "u": re.UNICODE,
    "x": re.VERBOSE,
}


class MaskConfigError(PolicyConfigError):
    """Raised when a masking rule names an unknown strategy or bad parameters.

    Subclasses :class:`~pgwarden_mcp.policy.exceptions.PolicyConfigError` (and
    therefore ``ValueError``) so that bad masking config is reported through the
    same path as the rest of the policy file.
    """


class MaskRuleLike(Protocol):
    """Structural type for anything that describes a masking rule.

    Satisfied by :class:`~pgwarden_mcp.policy.models.MaskRule`. Declared as a
    protocol so this module does not depend on the pydantic model's exact
    shape; a plain mapping is accepted by the public entry points too.
    """

    @property
    def strategy(self) -> str: ...

    @property
    def params(self) -> Mapping[str, Any]: ...


# --- value coercion -------------------------------------------------------


def _is_binary(value: Any) -> bool:
    return isinstance(value, (bytes, bytearray, memoryview))


def _is_structured(value: Any) -> bool:
    return isinstance(value, (dict, list, tuple, set, frozenset))


def _coerce_text(value: Any) -> Optional[str]:  # noqa: UP007
    """Return the text form of ``value``, or None if it must be fully redacted.

    ``None`` is returned for binary and structured values: partially masking a
    JSON document or a byte string would leak structure while giving a false
    impression of safety.
    """
    if isinstance(value, str):
        return value
    if _is_binary(value) or _is_structured(value):
        return None
    return str(value)


def _grapheme_clusters(text: str) -> list[str]:
    """Split ``text`` into user-perceived characters.

    Python slices strings by code point, which happily separates ``e`` from its
    combining acute accent or splits an emoji ZWJ sequence into its parts. Both
    would corrupt the output and can reveal more than the configured number of
    characters. This is a deliberately small approximation of UAX #29 using
    only the stdlib: combining marks, variation selectors, skin-tone modifiers,
    ZWJ sequences and regional indicator (flag) pairs stay with their base.
    """
    clusters: list[str] = []
    join_next = False
    for ch in text:
        code = ord(ch)
        attaches = (
            join_next
            or ch == _ZWJ
            or unicodedata.category(ch) in _COMBINING_CATEGORIES
            or 0xFE00 <= code <= 0xFE0F  # variation selectors
            or 0x1F3FB <= code <= 0x1F3FF  # skin tone modifiers
            or 0xE0100 <= code <= 0xE01EF  # variation selectors supplement
        )
        if clusters and attaches:
            clusters[-1] += ch
        elif clusters and _is_regional_indicator(code) and len(clusters[-1]) == 1 and _is_regional_indicator(ord(clusters[-1])):
            clusters[-1] += ch  # a pair of regional indicators is one flag
        else:
            clusters.append(ch)
        join_next = ch == _ZWJ
    return clusters


def _is_regional_indicator(code: int) -> bool:
    return 0x1F1E6 <= code <= 0x1F1FF


def _repeat(mask_char: str, count: int, mask_length: Optional[int]) -> str:  # noqa: UP007
    """Render the hidden run: ``mask_length`` chars if set, else one per unit.

    ``mask_length`` exists because the default one-star-per-character output
    leaks the exact length of the hidden text.
    """
    return mask_char * (count if mask_length is None else mask_length)


# --- strategies -----------------------------------------------------------


def mask_redact(value: Any, *, placeholder: str = REDACTED) -> Any:
    """Replace the value entirely with a constant.

    Args:
        value: The cell value.
        placeholder: Text substituted for any non-empty value.

    Returns:
        ``None`` for ``None``, ``""`` for ``""``, otherwise ``placeholder`` -
        for every type, including JSONB and bytes.
    """
    if value is None:
        return None
    if value == "":
        return ""
    return placeholder


def mask_null(value: Any) -> None:
    """Discard the value: always returns ``None``, whatever came in.

    Unlike the other strategies this one erases the difference between NULL,
    ``''`` and a real value, which is the point - use it when even the
    *presence* of data is sensitive.
    """
    return None


def mask_hash(value: Any, *, salt: str, length: int = DEFAULT_HASH_LENGTH, algorithm: str = "sha256", prefix: str = "") -> Any:
    """Replace the value with a stable, salted HMAC digest.

    Equal inputs under the same salt always produce the same output, so agents
    can still GROUP BY, JOIN and count distinct without seeing raw values.

    Security:
        The salt is mandatory and there is no default. An unsalted (or
        default-salted) digest of a low-cardinality column - a phone number, a
        national ID, a date of birth - is trivially reversed by hashing the
        whole keyspace, so silently falling back to ``""`` would turn this
        strategy into a no-op that merely looks safe. HMAC rather than a plain
        digest keeps the salt out of reach of length-extension tricks.

        The digest is truncated to ``length`` hex chars for readability; 12
        chars is 48 bits, where a collision becomes likely around ~16M distinct
        values. Raise ``length`` for very large or very sensitive domains.

    Types:
        ``bytes`` are hashed as-is; ``str`` is NFC-normalized first so that the
        two Unicode spellings of the same text agree; ``dict``/``list`` are
        canonicalized to sorted-key JSON; everything else goes through
        ``str()``. Scalars are deliberately *not* type-tagged, so integer
        ``123`` and text ``'123'`` hash alike and cross-type joins survive.
        ``Decimal('1.0')`` and ``Decimal('1.00')`` do not, since their text
        forms differ.

    Raises:
        MaskConfigError: If the salt is missing, blank or too short.
    """
    if value is None:
        return None
    checked_salt = _check_salt(salt)
    if algorithm not in ALLOWED_HASH_ALGORITHMS:
        raise MaskConfigError(
            f"mask strategy 'hash' got unsupported algorithm '{algorithm}'. Supported: {', '.join(sorted(ALLOWED_HASH_ALGORITHMS))}."
        )
    digest = hmac.new(checked_salt.encode("utf-8"), _hash_payload(value), digestmod=algorithm).hexdigest()
    return f"{prefix}{digest[:length]}"


def mask_partial(
    value: Any,
    *,
    show_first: int = 0,
    show_last: int = 0,
    mask_char: str = DEFAULT_MASK_CHAR,
    min_hidden: int = 1,
    mask_length: Optional[int] = None,  # noqa: UP007
    placeholder: str = REDACTED,
) -> Any:
    """Keep a prefix and/or a suffix, hide the middle.

    Short values degrade to *fully* masked rather than leaking: if fewer than
    ``min_hidden`` grapheme clusters would remain hidden, nothing is shown. So
    ``show_first=2, show_last=2`` on ``"abc"`` yields ``"***"``, never
    ``"abc"``.

    Args:
        value: The cell value.
        show_first: Leading characters to keep.
        show_last: Trailing characters to keep.
        mask_char: Character repeated in place of the hidden middle.
        min_hidden: Minimum hidden characters required before anything is
            shown. Floored at 1.
        mask_length: Emit exactly this many mask characters instead of one per
            hidden character, hiding the value's length as well.
        placeholder: Used for binary and structured values.
    """
    if value is None:
        return None
    text = _coerce_text(value)
    if text is None:
        return placeholder
    if text == "":
        return ""

    clusters = _grapheme_clusters(text)
    keep_first = max(0, show_first)
    keep_last = max(0, show_last)
    hidden = len(clusters) - keep_first - keep_last
    if hidden < max(1, min_hidden):
        return _repeat(mask_char, len(clusters), mask_length)

    head = "".join(clusters[:keep_first])
    tail = "".join(clusters[len(clusters) - keep_last :]) if keep_last else ""
    return f"{head}{_repeat(mask_char, hidden, mask_length)}{tail}"


def mask_email(
    value: Any,
    *,
    show_first: int = 2,
    mask_char: str = DEFAULT_MASK_CHAR,
    mask_length: Optional[int] = None,  # noqa: UP007
    placeholder: str = REDACTED,
) -> Any:
    """Mask the local part of an address, keep the domain (``aj**@gokiwi.in``).

    The domain is usually not itself sensitive and is useful for analysis
    (per-tenant, per-provider breakdowns), so it is preserved verbatim. Note
    that a rare domain can still identify an individual; use ``redact`` or
    ``hash`` for columns where that matters.

    Anything that is not a well-formed address - no ``@``, an empty local part,
    an empty domain, embedded whitespace, or a non-text value - falls back to
    full redaction. Falling back to *partial* masking there could echo the raw
    value straight back out.

    The local part is never shown in full: if it is no longer than
    ``show_first``, the whole of it is masked.
    """
    if value is None:
        return None
    text = _coerce_text(value)
    if text is None:
        return placeholder
    if text == "":
        return ""

    local, at_sign, domain = text.rpartition("@")
    if not at_sign or not local or not domain or any(ch.isspace() for ch in text):
        return placeholder

    clusters = _grapheme_clusters(local)
    keep = max(0, show_first) if len(clusters) - max(0, show_first) >= 1 else 0
    head = "".join(clusters[:keep])
    return f"{head}{_repeat(mask_char, len(clusters) - keep, mask_length)}@{domain}"


def mask_phone(value: Any, *, show_last: int = 4, mask_char: str = DEFAULT_MASK_CHAR, placeholder: str = REDACTED) -> Any:
    """Keep only the last ``show_last`` digits of a phone number.

    Separators and country-code punctuation are dropped rather than preserved:
    the exact formatting of a number is itself a weak identifier, and dropping
    it makes the output uniform (``"+1 (555) 123-4567"`` -> ``"*******4567"``).

    Only ASCII digits count. A value with no ASCII digits is not a phone number
    - it may be free text - so it is fully redacted instead of passed through.
    Numbers with no more digits than ``show_last`` are fully masked.
    """
    if value is None:
        return None
    text = _coerce_text(value)
    if text is None:
        return placeholder
    if text == "":
        return ""

    digits = [ch for ch in text if ch in _ASCII_DIGITS]
    if not digits:
        return placeholder
    keep = max(0, show_last)
    if keep == 0 or len(digits) <= keep:
        return mask_char * len(digits)
    return f"{mask_char * (len(digits) - keep)}{''.join(digits[-keep:])}"


def mask_regex(
    value: Any,
    *,
    pattern: str,
    replacement: str = "***",
    flags: str = "",
    count: int = 0,
    max_input_length: int = DEFAULT_MAX_REGEX_INPUT,
    placeholder: str = REDACTED,
) -> Any:
    """Substitute every match of ``pattern`` with ``replacement``.

    The escape hatch for formats the built-in strategies do not cover (account
    numbers, IBANs, internal ID schemes).

    Security:
        Patterns come from the operator's policy file, not from the agent, but
        a pattern with nested quantifiers (``(a+)+$``) can still take
        exponential time on an unlucky value - one hostile row would then stall
        the server for every subsequent row. ``re`` has no timeout, so inputs
        longer than ``max_input_length`` are fully redacted instead of matched;
        keep that cap low if the pattern is not provably linear.

        ``replacement`` supports backreferences, so ``\\1`` can put a captured
        group back into the output. Do not capture the part you meant to hide.

    Non-matching values are returned unchanged: a pattern that does not match
    hides nothing. Prefer an anchored pattern with a catch-all alternative when
    the column must never be emitted raw.
    """
    if value is None:
        return None
    text = _coerce_text(value)
    if text is None:
        return placeholder
    if text == "":
        return ""
    if len(text) > max_input_length:
        logger.debug("mask strategy 'regex' redacted a %d character value exceeding max_input_length=%d", len(text), max_input_length)
        return placeholder

    compiled = _compile_pattern(pattern, _parse_regex_flags(flags))
    try:
        return compiled.sub(replacement, text, count=max(0, count))
    except re.error as e:  # bad backreference in the replacement template
        raise MaskConfigError(f"mask strategy 'regex' has an invalid replacement template '{replacement}' for pattern '{pattern}': {e}") from e


#: Strategy name -> masking function. The single source of truth: the accepted
#: parameters of each strategy are read back off these signatures.
MASK_STRATEGIES: dict[str, Callable[..., Any]] = {
    "redact": mask_redact,
    "null": mask_null,
    "hash": mask_hash,
    "partial": mask_partial,
    "email": mask_email,
    "phone": mask_phone,
    "regex": mask_regex,
}

#: Sorted strategy names, for building a ``Literal`` in the config model and
#: for error messages.
MASK_STRATEGY_NAMES: tuple[str, ...] = tuple(sorted(MASK_STRATEGIES))

#: Parameters that must be supplied by the config (``hash.salt`` may instead
#: come from the environment - see :func:`resolve_mask_salt`).
_REQUIRED_PARAMS: dict[str, frozenset[str]] = {
    "hash": frozenset({"salt"}),
    "regex": frozenset({"pattern"}),
}


# --- hashing internals ----------------------------------------------------


def _hash_payload(value: Any) -> bytes:
    """Canonical byte encoding of ``value`` for hashing."""
    if _is_binary(value):
        return bytes(value)
    if _is_structured(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_json_default).encode("utf-8")
    text = value if isinstance(value, str) else str(value)
    return unicodedata.normalize("NFC", text).encode("utf-8")


def _json_default(value: Any) -> Any:
    if isinstance(value, (set, frozenset)):
        return sorted(str(item) for item in value)
    return str(value)


def _check_salt(salt: Any) -> str:
    if not isinstance(salt, str) or not salt.strip():
        raise MaskConfigError(
            "mask strategy 'hash' requires a non-empty salt. Set it as a rule parameter "
            f"(mask.<column>.params.salt) or in the {MASK_SALT_ENV_VAR} environment variable. "
            "An unsalted hash of a low-cardinality column is reversible by brute force, so there is no default."
        )
    if len(salt) < MIN_SALT_LENGTH:
        raise MaskConfigError(
            f"mask strategy 'hash' got a {len(salt)} character salt; at least {MIN_SALT_LENGTH} are required "
            f"({RECOMMENDED_SALT_LENGTH}+ recommended). A guessable salt does not stop a brute-force reversal."
        )
    return salt


def resolve_mask_salt(explicit: Optional[str] = None, env: Optional[Mapping[str, str]] = None) -> Optional[str]:  # noqa: UP007
    """Return the salt to use, or None if none is configured.

    Looks at ``explicit`` first, then :data:`MASK_SALT_ENV_VAR` (falling back
    to its pre-rename alias). Blank values are treated as absent so that
    ``PGWARDEN_MASK_SALT=""`` cannot silently disable salting.
    """
    if explicit is not None and explicit.strip():
        return explicit
    from_env = get_env_with_legacy_fallback(MASK_SALT_ENV_VAR, env)
    if from_env is not None and from_env.strip():
        return from_env
    return None


# --- regex internals ------------------------------------------------------


@functools.lru_cache(maxsize=256)
def _compile_pattern(pattern: str, flags: int) -> re.Pattern[str]:
    """Compile and memoize a pattern. A pure cache: same inputs, same object."""
    return re.compile(pattern, flags)


def _parse_regex_flags(flags: str) -> int:
    result = 0
    for ch in flags:
        if ch.isspace() or ch in "|":
            continue
        flag = _REGEX_FLAG_CHARS.get(ch.lower())
        if flag is None:
            raise MaskConfigError(
                f"mask strategy 'regex' got unknown flag '{ch}' in flags='{flags}'. Supported flags: {', '.join(sorted(_REGEX_FLAG_CHARS))}."
            )
        result |= flag
    return result


# --- parameter validation -------------------------------------------------


def _accepted_params(strategy: str) -> frozenset[str]:
    """Keyword-only parameter names of a strategy, read off its signature."""
    signature = inspect.signature(MASK_STRATEGIES[strategy])
    return frozenset(name for name, param in signature.parameters.items() if param.kind is inspect.Parameter.KEYWORD_ONLY)


def _require_int(strategy: str, name: str, value: Any, *, minimum: int, maximum: Optional[int] = None) -> None:  # noqa: UP007
    # bool is an int subclass; `show_last: true` is a config mistake, not a 1.
    if isinstance(value, bool) or not isinstance(value, int):
        raise MaskConfigError(f"mask strategy '{strategy}' parameter '{name}' must be an integer, got {type(value).__name__} ({value!r}).")
    if value < minimum:
        raise MaskConfigError(f"mask strategy '{strategy}' parameter '{name}' must be >= {minimum}, got {value}.")
    if maximum is not None and value > maximum:
        raise MaskConfigError(f"mask strategy '{strategy}' parameter '{name}' must be <= {maximum}, got {value}.")


def _require_str(strategy: str, name: str, value: Any, *, allow_empty: bool = True) -> None:
    if not isinstance(value, str):
        raise MaskConfigError(f"mask strategy '{strategy}' parameter '{name}' must be a string, got {type(value).__name__} ({value!r}).")
    if not allow_empty and not value:
        raise MaskConfigError(f"mask strategy '{strategy}' parameter '{name}' must not be empty.")


def _validate_param(strategy: str, name: str, value: Any) -> None:
    """Type- and range-check one parameter.

    Parameter names mean the same thing in every strategy that accepts them,
    so one table covers all of them.
    """
    if name in ("show_first", "show_last", "count"):
        _require_int(strategy, name, value, minimum=0)
    elif name == "min_hidden":
        _require_int(strategy, name, value, minimum=1)
    elif name == "max_input_length":
        _require_int(strategy, name, value, minimum=1)
    elif name == "length":
        _require_int(strategy, name, value, minimum=MIN_HASH_LENGTH, maximum=MAX_HASH_LENGTH)
    elif name == "mask_length":
        if value is not None:
            _require_int(strategy, name, value, minimum=1)
    elif name == "mask_char":
        _require_str(strategy, name, value, allow_empty=False)
        if len(_grapheme_clusters(value)) != 1:
            raise MaskConfigError(f"mask strategy '{strategy}' parameter 'mask_char' must be a single character, got {value!r}.")
    elif name == "algorithm":
        _require_str(strategy, name, value, allow_empty=False)
        if value not in ALLOWED_HASH_ALGORITHMS:
            raise MaskConfigError(
                f"mask strategy '{strategy}' parameter 'algorithm' must be one of: {', '.join(sorted(ALLOWED_HASH_ALGORITHMS))}, got '{value}'."
            )
    elif name == "salt":
        _check_salt(value)
    elif name == "pattern":
        _require_str(strategy, name, value, allow_empty=False)
        try:
            re.compile(value)
        except re.error as e:
            raise MaskConfigError(f"mask strategy '{strategy}' parameter 'pattern' is not a valid regular expression: {e}") from e
    elif name == "flags":
        _require_str(strategy, name, value)
        _parse_regex_flags(value)
    else:  # placeholder, replacement, prefix
        _require_str(strategy, name, value)


def _rule_parts(rule: MaskRuleLike | Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """Pull ``(strategy, params)`` out of a rule model or a plain mapping.

    Both ``{"strategy": "partial", "params": {"show_last": 2}}`` and the
    flattened ``{"strategy": "partial", "show_last": 2}`` are accepted; the
    nested form wins on conflict. Pydantic models with ``extra="allow"`` expose
    the flattened keys through ``model_extra``.
    """
    if isinstance(rule, Mapping):
        strategy = rule.get("strategy")
        flattened = {key: item for key, item in rule.items() if key not in ("strategy", "params")}
        nested = rule.get("params") or {}
    else:
        strategy = getattr(rule, "strategy", None)
        extra = getattr(rule, "model_extra", None) or {}
        flattened = {key: item for key, item in extra.items() if key not in ("strategy", "params")}
        nested = getattr(rule, "params", None) or {}

    if not isinstance(strategy, str) or not strategy.strip():
        raise MaskConfigError(f"masking rule is missing a 'strategy'. Expected one of: {', '.join(MASK_STRATEGY_NAMES)}.")
    if not isinstance(nested, Mapping):
        raise MaskConfigError(f"masking rule for strategy '{strategy}' has a 'params' that is not a mapping (got {type(nested).__name__}).")

    return strategy.strip().lower(), {**flattened, **dict(nested)}


def _resolve(
    rule: MaskRuleLike | Mapping[str, Any],
    *,
    salt: Optional[str] = None,  # noqa: UP007
    env: Optional[Mapping[str, str]] = None,  # noqa: UP007
) -> tuple[str, dict[str, Any]]:
    """Validate a rule and return the strategy plus its ready-to-call params."""
    strategy, params = _rule_parts(rule)

    if strategy not in MASK_STRATEGIES:
        raise MaskConfigError(f"unknown mask strategy '{strategy}'. Available strategies: {', '.join(MASK_STRATEGY_NAMES)}.")

    accepted = _accepted_params(strategy)
    unknown = sorted(set(params) - accepted)
    if unknown:
        # Silently ignoring a typo would leave the column masked by defaults
        # (or not at all) with nothing in the logs to explain why.
        allowed = ", ".join(sorted(accepted)) or "(none)"
        raise MaskConfigError(f"mask strategy '{strategy}' got unknown parameter(s): {', '.join(unknown)}. Accepted parameters: {allowed}.")

    if strategy == "hash" and "salt" not in params:
        resolved_salt = resolve_mask_salt(salt, env)
        if resolved_salt is None:
            raise MaskConfigError(
                "mask strategy 'hash' requires a salt and none was configured. Set params.salt on the rule or export "
                f"{MASK_SALT_ENV_VAR}. There is no default salt: an unsalted hash of a low-cardinality column "
                "(a phone number, a date of birth) can be reversed by hashing the whole keyspace."
            )
        params["salt"] = resolved_salt

    for name, value in params.items():
        _validate_param(strategy, name, value)

    if strategy == "hash" and len(params["salt"]) < RECOMMENDED_SALT_LENGTH:
        logger.warning(
            "Mask salt is only %d characters; %d or more is recommended so that hashed values cannot be brute forced.",
            len(params["salt"]),
            RECOMMENDED_SALT_LENGTH,
        )

    for name in sorted(_REQUIRED_PARAMS.get(strategy, frozenset()) - set(params)):
        raise MaskConfigError(f"mask strategy '{strategy}' requires the '{name}' parameter.")

    return strategy, params


# --- public entry points --------------------------------------------------


def validate_mask_rule(
    rule: MaskRuleLike | Mapping[str, Any],
    *,
    salt: Optional[str] = None,  # noqa: UP007
    env: Optional[Mapping[str, str]] = None,  # noqa: UP007
) -> None:
    """Check a rule's strategy and parameters, raising if it is unusable.

    Call this at config load time so a typo fails the server start rather than
    surfacing mid-query, when the safe response would already be to abort.

    Raises:
        MaskConfigError: If the strategy is unknown, a parameter is unknown or
            of the wrong type/range, or a required parameter (``regex.pattern``,
            ``hash.salt``) cannot be resolved.
    """
    _resolve(rule, salt=salt, env=env)


def get_mask_function(
    rule: MaskRuleLike | Mapping[str, Any],
    *,
    salt: Optional[str] = None,  # noqa: UP007
    env: Optional[Mapping[str, str]] = None,  # noqa: UP007
) -> Callable[[Any], Any]:
    """Validate ``rule`` once and return a single-argument masker for it.

    This is the entry point the engine uses to build a mask plan: bind once per
    column, then call the result per cell. The returned callable holds no
    mutable state and is safe to reuse across rows.
    """
    strategy, params = _resolve(rule, salt=salt, env=env)
    func = MASK_STRATEGIES[strategy]

    def _masker(value: Any) -> Any:
        return func(value, **params)

    _masker.__name__ = f"mask_{strategy}_bound"
    return _masker


def apply_mask(
    rule: MaskRuleLike | Mapping[str, Any],
    value: Any,
    *,
    salt: Optional[str] = None,  # noqa: UP007
    env: Optional[Mapping[str, str]] = None,  # noqa: UP007
) -> Any:
    """Mask a single value according to ``rule``.

    Convenience wrapper around :func:`get_mask_function`; it re-validates on
    every call, so prefer :func:`get_mask_function` in a per-row loop.
    """
    return get_mask_function(rule, salt=salt, env=env)(value)


def build_column_maskers(
    rules: Mapping[str, MaskRuleLike | Mapping[str, Any]],
    *,
    salt: Optional[str] = None,  # noqa: UP007
    env: Optional[Mapping[str, str]] = None,  # noqa: UP007
) -> dict[str, Callable[[Any], Any]]:
    """Bind a whole table's ``mask`` config into per-column masker callables.

    Column names are lower-cased, matching how the policy engine compares
    identifiers and how Postgres folds unquoted names.

    Raises:
        MaskConfigError: If two column keys differ only by case, or if any rule
            fails validation. The offending column is named in the message.
    """
    maskers: dict[str, Callable[[Any], Any]] = {}
    for column, rule in rules.items():
        key = column.lower()
        if key in maskers:
            raise MaskConfigError(f"duplicate mask rule for column '{key}': column names are matched case-insensitively.")
        try:
            maskers[key] = get_mask_function(rule, salt=salt, env=env)
        except MaskConfigError as e:
            raise MaskConfigError(f"invalid mask rule for column '{column}': {e}") from e
    return maskers
