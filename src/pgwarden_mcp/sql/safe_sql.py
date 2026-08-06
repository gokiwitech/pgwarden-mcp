from __future__ import annotations

import asyncio
import logging
import re
from typing import Any
from typing import ClassVar
from typing import Optional
from typing import cast

import pglast
from pglast.ast import A_ArrayExpr
from pglast.ast import A_Const
from pglast.ast import A_Expr
from pglast.ast import A_Indices
from pglast.ast import A_Indirection
from pglast.ast import A_Star
from pglast.ast import Alias
from pglast.ast import BitString
from pglast.ast import Boolean
from pglast.ast import BooleanTest
from pglast.ast import BoolExpr
from pglast.ast import CaseExpr
from pglast.ast import CaseWhen
from pglast.ast import ClosePortalStmt
from pglast.ast import CoalesceExpr
from pglast.ast import CollateClause
from pglast.ast import ColumnRef
from pglast.ast import CommonTableExpr
from pglast.ast import CreateExtensionStmt
from pglast.ast import DeallocateStmt
from pglast.ast import DeclareCursorStmt
from pglast.ast import DefElem
from pglast.ast import ExplainStmt
from pglast.ast import FetchStmt
from pglast.ast import Float
from pglast.ast import FromExpr
from pglast.ast import FuncCall
from pglast.ast import GroupingFunc
from pglast.ast import GroupingSet
from pglast.ast import Integer
from pglast.ast import JoinExpr
from pglast.ast import MinMaxExpr
from pglast.ast import NamedArgExpr
from pglast.ast import Node
from pglast.ast import NotifyStmt
from pglast.ast import NullTest
from pglast.ast import ParamRef
from pglast.ast import PrepareStmt
from pglast.ast import RangeFunction
from pglast.ast import RangeSubselect
from pglast.ast import RangeTableFunc
from pglast.ast import RangeTableFuncCol
from pglast.ast import RangeTableSample
from pglast.ast import RangeVar
from pglast.ast import RawStmt
from pglast.ast import ResTarget
from pglast.ast import RowCompareExpr
from pglast.ast import RowExpr
from pglast.ast import ScalarArrayOpExpr
from pglast.ast import SelectStmt
from pglast.ast import SortBy
from pglast.ast import SortGroupClause
from pglast.ast import SQLValueFunction
from pglast.ast import String
from pglast.ast import SubLink
from pglast.ast import TableFunc
from pglast.ast import TableSampleClause
from pglast.ast import TargetEntry
from pglast.ast import TypeCast
from pglast.ast import TypeName
from pglast.ast import VacuumStmt
from pglast.ast import VariableShowStmt
from pglast.ast import WindowClause
from pglast.ast import WindowDef
from pglast.ast import WindowFunc
from pglast.ast import WithClause
from pglast.enums import A_Expr_Kind
from pglast.stream import RawStream
from psycopg.sql import SQL
from psycopg.sql import Composable
from psycopg.sql import Literal
from typing_extensions import LiteralString

from ..policy.engine import MaskPlan
from ..policy.engine import PolicyEngine
from ..policy.exceptions import PolicyViolation
from .sql_driver import SqlDriver

logger = logging.getLogger(__name__)

# Prepended to every statement this driver sends so that an operator watching
# pg_stat_activity / pg_stat_statements can tell which queries came from here.
# Purely an observability marker: nothing reads it back, and no persistent
# state is keyed on it, so it is safe to change. (It said "crystaldba" before
# the rename, which is why it is a named constant now rather than a literal.)
QUERY_TAG = "/* pgwarden */"

# Functions a server-authored *prologue* may call ahead of an agent's statement.
# See _is_hypothetical_index_prologue() for why the exception exists at all.
_PROLOGUE_FUNCTIONS = frozenset({"hypopg_reset", "hypopg_create_index"})


def parse_single_statement(sql: str) -> RawStmt:
    """Parse agent-supplied SQL and return the one statement it must contain.

    Agent text must never be concatenated into a larger SQL string: psycopg
    executes every statement in the string and returns the *last* one's rows, so
    a single ``;`` turns any tool that pastes the text into a query into a
    general-purpose SELECT channel. Parsing first, and re-attaching the result as
    an AST *node*, removes the concatenation entirely; this function is the
    boundary where that guarantee is established.

    Args:
        sql: The SQL an agent supplied.

    Returns:
        The parsed ``RawStmt``.

    Raises:
        ValueError: If ``sql`` does not parse, or does not hold exactly one
            statement.
    """
    try:
        parsed = pglast.parse_sql(sql)
    except pglast.parser.ParseError as e:
        raise ValueError(f"Failed to parse SQL statement: {e}") from e

    if not parsed:
        raise ValueError("Expected one SQL statement, but the SQL is empty (or contains nothing but comments).")

    if len(parsed) != 1:
        raise ValueError(
            f"Expected exactly one SQL statement, got {len(parsed)}. Only a single statement can be analyzed, "
            "and running several in one request would return only the last one's rows. Remove the ';' separators "
            "and submit one statement at a time."
        )

    return parsed[0]


def _is_hypothetical_index_prologue(stmt: Any) -> bool:
    """True for a ``SELECT hypopg_reset()`` / ``hypopg_create_index('...')`` call.

    HypoPG's indexes are session state and this server's pool hands out a fresh
    connection per :meth:`SqlDriver.execute_query`, so the hypothetical-index
    EXPLAIN has to reach the database as one multi-statement call:
    ``SELECT hypopg_reset(); SELECT hypopg_create_index(...); EXPLAIN ...``.
    That is the *only* legitimate multi-statement agent-provenance query in this
    codebase, so rather than weaken the one-statement rule with an opt-out flag
    (which a future caller could reach for), the prologue is recognised
    structurally: a FROM-less SELECT whose targets are nothing but calls to the
    two hypopg functions with constant arguments. Agent text can never take this
    shape, because it is always wrapped in an ``ExplainStmt`` before it is
    appended - and it is always appended last.
    """
    body = stmt.stmt if isinstance(stmt, RawStmt) else stmt
    if not isinstance(body, SelectStmt):
        return False

    # Anything beyond a bare target list would let the statement read a table.
    for slot in body.__slots__:
        if slot.startswith("_") or slot in ("targetList", "op", "all", "groupDistinct", "limitOption"):
            continue
        if getattr(body, slot, None) is not None:
            return False

    targets = body.targetList or ()
    if not targets:
        return False

    for target in targets:
        if not isinstance(target, ResTarget) or not isinstance(target.val, FuncCall):
            return False
        call = target.val
        name = ".".join(str(n.sval) for n in call.funcname or () if isinstance(n, String)).lower()
        if name not in _PROLOGUE_FUNCTIONS:
            return False
        if any(not isinstance(arg, A_Const) for arg in call.args or ()):
            return False

    return True


def apply_mask_plan(plan: MaskPlan, rows: Optional[list[SqlDriver.RowResult]]) -> Optional[list[SqlDriver.RowResult]]:  # noqa: UP007
    """Run a mask plan over a result set, in place.

    The plan is keyed by lower-cased output column name; the cell keys come
    back from psycopg spelled the way the query named them, so the two are
    matched case-insensitively. Every row of a result set has the same keys, so
    the match is resolved once against the first row and then reused - a large
    result set costs one dict assignment per masked cell and nothing else.

    Args:
        plan: Output column name (lower-cased) -> masker.
        rows: The rows to mask, or None when the statement returned no rows.

    Returns:
        ``rows``, with the masked cells replaced.
    """
    if not plan or not rows:
        return rows

    matched = [(key, plan[key.lower()]) for key in rows[0].cells if key.lower() in plan]
    if not matched:
        return rows

    logger.debug("Policy masking %d output column(s) across %d row(s)", len(matched), len(rows))
    for row in rows:
        cells = row.cells
        for key, masker in matched:
            if key in cells:
                cells[key] = masker(cells[key])
    return rows


class SafeSqlDriver(SqlDriver):
    """A wrapper around any SqlDriver that only allows SELECT, ANALYZE, VACUUM, EXPLAIN SELECT, and
    SHOW queries.

    Uses pglast to parse and validate SQL statements before execution.
    All other statement types (DDL, DML etc) are rejected.
    Performs deep validation of the query tree to prevent unsafe operations.
    """

    # Pattern to match pg_catalog schema qualification
    PG_CATALOG_PATTERN = re.compile(r"^pg_catalog\.(.+)$")
    # Pattern to validate LIKE expressions - must either start with % or end with %, but not both
    LIKE_PATTERN = re.compile(r"^[^%]+%$")

    # !! SECURITY-CRITICAL ALLOWLIST - READ BEFORE ADDING AN ENTRY !!
    #
    # This set is the *only* thing keeping DML, COPY and EXECUTE away from the
    # policy engine, and the engine silently no-ops on all three:
    #
    #   * PolicyEngine.apply_row_limit() only rewrites a SelectStmt, so an
    #     `INSERT ... RETURNING`, an `UPDATE ... RETURNING` or a `COPY (SELECT
    #     ...) TO STDOUT` would return unbounded rows;
    #   * PolicyEngine.build_mask_plan() only plans for a SelectStmt, so the
    #     same statements would return PII the policy believes it masks;
    #   * ExecuteStmt carries no query tree at all - the SQL lives in a
    #     server-side prepared statement - so check_statement() cannot see which
    #     tables it touches, and re-enabling it would let `PREPARE p AS SELECT
    #     ssn FROM users; EXECUTE p` walk around every table, column and mask
    #     rule in one round trip.
    #
    # Adding DML or `CopyStmt`, or un-commenting `ExecuteStmt`, therefore
    # disables masking and row limits for those statements rather than merely
    # widening what is allowed. Any such change needs matching support in
    # pgwarden_mcp/policy/engine.py first.
    ALLOWED_STMT_TYPES: ClassVar[set[type]] = {
        SelectStmt,  # Regular SELECT
        ExplainStmt,  # EXPLAIN SELECT
        CreateExtensionStmt,  # CREATE EXTENSION
        VariableShowStmt,  # SHOW statements
        VacuumStmt,  # VACUUM and ANALYZE statements
        PrepareStmt,  # PREPARE statement (for prepared queries)
        # ExecuteStmt,  # EXECUTE statement (for prepared queries)
        DeallocateStmt,  # DEALLOCATE statement (for prepared queries)
        # CopyStmt,  # COPY TO (for exporting query results - will be validated to ensure COPY FROM is not allowed)
        # DiscardStmt,  # DISCARD (for discarding client-side caches)
        DeclareCursorStmt,  # DECLARE CURSOR (for cursor operations)
        ClosePortalStmt,  # CLOSE (for closing cursors)
        FetchStmt,  # FETCH (for retrieving cursor results)
        # CheckPointStmt,  # CHECKPOINT (read-only administrative command)
        # ListenStmt,  # LISTEN (notification system)
        # UnlistenStmt,  # UNLISTEN (notification system)
        # VariableSetStmt,  # SET (for session variables - will be validated)
    }

    ALLOWED_FUNCTIONS: ClassVar[set[str]] = {
        # Aggregate functions
        "array_agg",
        "avg",
        "bit_and",
        "bit_or",
        "bool_and",
        "bool_or",
        "count",
        "every",
        "json_agg",
        "jsonb_agg",
        "json_object_agg",
        "jsonb_object_agg",
        "max",
        "min",
        "string_agg",
        "sum",
        "xmlagg",
        # Mathematical functions
        "abs",
        "cbrt",
        "ceil",
        "ceiling",
        "degrees",
        "div",
        "erf",
        "erfc",
        "exp",
        "factorial",
        "floor",
        "gcd",
        "lcm",
        "ln",
        "log",
        "log10",
        "min_scale",
        "mod",
        "pi",
        "power",
        "radians",
        "random",
        "random_normal",
        "round",
        "scale",
        "setseed",
        "sign",
        "sqrt",
        "trim_scale",
        "trunc",
        "width_bucket",
        "percentile_cont",
        "percentile_disc",
        "mode",
        # Trigonometric functions
        "acos",
        "acosd",
        "asin",
        "asind",
        "atan",
        "atand",
        "atan2",
        "atan2d",
        "cos",
        "cosd",
        "cot",
        "cotd",
        "sin",
        "sind",
        "tan",
        "tand",
        # Hyperbolic functions
        "sinh",
        "cosh",
        "tanh",
        "asinh",
        "acosh",
        "atanh",
        # Array functions and operators
        "array",
        "array_append",
        "array_cat",
        "array_dims",
        "array_fill",
        "array_length",
        "array_lower",
        "array_ndims",
        "array_position",
        "array_positions",
        "array_prepend",
        "array_remove",
        "array_replace",
        "array_sample",
        "array_shuffle",
        "array_to_string",
        "array_upper",
        "cardinality",
        "string_to_array",
        "trim_array",
        "unnest",
        "any",
        # String functions
        "ascii",
        "bit_length",
        "btrim",
        "char_length",
        "character_length",
        "chr",
        "concat",
        "concat_ws",
        "convert",
        "convert_from",
        "convert_to",
        "decode",
        "encode",
        "format",
        "initcap",
        "left",
        "length",
        "lower",
        "lpad",
        "ltrim",
        "md5",
        "normalize",
        "octet_length",
        "overlay",
        "parse_ident",
        "position",
        "quote_ident",
        "quote_literal",
        "quote_nullable",
        "repeat",
        "replace",
        "reverse",
        "right",
        "rpad",
        "rtrim",
        "split_part",
        "starts_with",
        "string_to_table",
        "strpos",
        "substr",
        "substring",
        "to_ascii",
        "to_bin",
        "to_hex",
        "to_oct",
        "translate",
        "trim",
        "upper",
        "unistr",
        "unicode_assigned",
        # Pattern matching functions
        "regexp_match",
        "regexp_matches",
        "regexp_replace",
        "regexp_split_to_array",
        "regexp_split_to_table",
        "regexp_substr",
        "regexp_count",
        "regexp_instr",
        "regexp_like",
        # Type casting functions
        "regclass",
        "to_char",
        "to_date",
        "to_number",
        "to_timestamp",
        # Information functions
        "current_catalog",
        "current_database",
        "current_query",
        "current_role",
        "current_schema",
        "current_schemas",
        "current_setting",
        "current_user",
        "pg_backend_pid",
        "pg_blocking_pids",
        "pg_conf_load_time",
        "pg_current_logfile",
        "pg_jit_available",
        "pg_safe_snapshot_blocking_pids",
        "pg_trigger_depth",
        "session_user",
        "system_user",
        "user",
        "version",
        "unicode_version",
        "icu_unicode_version",
        # Database object information functions
        "pg_column_size",
        "pg_column_compression",
        "pg_column_toast_chunk_id",
        "pg_database_size",
        "pg_indexes_size",
        "pg_get_indexdef",
        "pg_relation_filenode",
        "pg_relation_size",
        "pg_size_bytes",
        "pg_size_pretty",
        "pg_table_size",
        "pg_tablespace_size",
        "pg_total_relation_size",
        # Security privilege check functions
        "has_any_column_privilege",
        "has_column_privilege",
        "has_database_privilege",
        "has_foreign_data_wrapper_privilege",
        "has_function_privilege",
        "has_language_privilege",
        "has_parameter_privilege",
        "has_schema_privilege",
        "has_sequence_privilege",
        "has_server_privilege",
        "has_table_privilege",
        "has_tablespace_privilege",
        "has_type_privilege",
        "pg_has_role",
        "row_security_active",
        # JSON functions
        "json",
        "json_array_length",
        "jsonb_array_length",
        "json_each",
        "jsonb_each",
        "json_each_text",
        "jsonb_each_text",
        "json_extract_path",
        "jsonb_extract_path",
        "json_extract_path_text",
        "jsonb_extract_path_text",
        "json_object_keys",
        "jsonb_object_keys",
        "json_array_elements",
        "jsonb_array_elements",
        "json_array_elements_text",
        "jsonb_array_elements_text",
        "json_typeof",
        "jsonb_typeof",
        "json_strip_nulls",
        "jsonb_strip_nulls",
        "jsonb_set",
        "jsonb_set_path",
        "jsonb_set_lax",
        "jsonb_pretty",
        "json_build_array",
        "jsonb_build_array",
        "json_build_object",
        "jsonb_build_object",
        "json_object",
        "jsonb_object",
        "json_scalar",
        "json_serialize",
        "json_populate_record",
        "jsonb_populate_record",
        "jsonb_populate_record_valid",
        "json_populate_recordset",
        "jsonb_populate_recordset",
        "json_to_record",
        "jsonb_to_record",
        "json_to_recordset",
        "jsonb_to_recordset",
        "jsonb_insert",
        "jsonb_path_exists",
        "jsonb_path_match",
        "jsonb_path_query",
        "jsonb_path_query_array",
        "jsonb_path_query_first",
        "jsonb_path_exists_tz",
        "jsonb_path_match_tz",
        "jsonb_path_query_tz",
        "jsonb_path_query_array_tz",
        "jsonb_path_query_first_tz",
        "jsonbv_typeof",
        "to_json",
        "to_jsonb",
        "array_to_json",
        "row_to_json",
        # Object Info
        "pg_get_expr",
        "pg_get_functiondef",
        "pg_get_function_arguments",
        "pg_get_function_identity_arguments",
        "pg_get_function_result",
        "pg_get_catalog_foreign_keys",
        "pg_get_constraintdef",
        "pg_get_userbyid",
        "pg_get_keywords",
        "pg_get_partkeydef",
        # Encoding Functions
        "pg_basetype",
        "pg_client_encoding",
        "pg_encoding_to_char",
        "pg_char_to_encoding",
        # Validity Checking
        "pg_input_is_valid",
        "pg_input_error_info",
        # Object Definition/Information Functions
        "pg_get_serial_sequence",
        "pg_get_viewdef",
        "pg_get_ruledef",
        "pg_get_triggerdef",
        "pg_get_statisticsobjdef",
        # Type Information and Conversion
        "pg_typeof",
        "format_type",
        "to_regtype",
        "to_regtypemod",
        # Object Name/OID Translation
        "to_regclass",
        "to_regcollation",
        "to_regnamespace",
        "to_regoper",
        "to_regoperator",
        "to_regproc",
        "to_regprocedure",
        "to_regrole",
        # Index Property Functions
        "pg_index_column_has_property",
        "pg_index_has_property",
        "pg_indexam_has_property",
        # Schema Visibility Functions
        "pg_collation_is_visible",
        "pg_conversion_is_visible",
        "pg_function_is_visible",
        "pg_opclass_is_visible",
        "pg_operator_is_visible",
        "pg_opfamily_is_visible",
        "pg_statistics_obj_is_visible",
        "pg_table_is_visible",
        "pg_ts_config_is_visible",
        "pg_ts_dict_is_visible",
        "pg_ts_parser_is_visible",
        "pg_ts_template_is_visible",
        "pg_type_is_visible",
        # Date/Time Functions
        "age",  # When used with timestamp arguments (not transaction IDs)
        "clock_timestamp",
        "current_date",
        "current_time",
        "current_timestamp",
        "date_part",
        "date_trunc",
        "extract",
        "isfinite",
        "justify_days",
        "justify_hours",
        "justify_interval",
        "localtime",
        "localtimestamp",
        "make_date",
        "make_interval",
        "make_time",
        "make_timestamp",
        "make_timestamptz",
        "now",
        "statement_timestamp",
        "timeofday",
        "transaction_timestamp",
        # Additional Type Conversion
        "cast",
        "text",
        "bool",
        "int2",
        "int4",
        "int8",
        "float4",
        "float8",
        "numeric",
        "date",
        "time",
        "timetz",
        "timestamp",
        "timestamptz",
        "interval",
        # ACL functions
        "acldefault",
        "aclexplode",
        "makeaclitem",
        # System/Configuration Information
        "pg_tablespace_location",  # Exposes filesystem paths
        "pg_tablespace_databases",  # Exposes system-wide information
        "pg_settings_get_flags",  # Exposes configuration details
        "pg_options_to_table",  # Exposes internal storage options
        # Transaction/WAL Information
        "pg_current_xact_id",  # Exposes transaction details
        "pg_current_snapshot",  # Exposes transaction snapshots
        "pg_snapshot_xip",  # Exposes in-progress transactions
        "pg_xact_commit_timestamp",  # Transaction timestamp details
        # Control Data Functions
        "pg_control_checkpoint",  # Internal checkpoint state
        "pg_control_system",  # Control file state
        "pg_control_init",  # Cluster initialization state
        "pg_control_recovery",  # Recovery state
        # WAL Functions
        "pg_available_wal_summaries",  # WAL summary information
        "pg_wal_summary_contents",  # WAL contents
        "pg_get_wal_summarizer_state",  # WAL summarizer state
        # Network Information
        "inet_client_addr",  # Client network details
        "inet_client_port",  # Client port information
        "inet_server_addr",  # Server network details
        "inet_server_port",  # Server port information
        # Temporary Schema Information
        "pg_my_temp_schema",  # Exposes temp schema OIDs
        "pg_is_other_temp_schema",  # Shows other sessions' temp schemas
        # Notification/Channel Information
        "pg_listening_channels",  # Shows active notification channels
        "pg_notification_queue_usage",  # Exposes notification queue state
        # Server State Information
        "pg_postmaster_start_time",  # Shows server start time
        # Recovery Information Functions (safe ones)
        "pg_is_in_recovery",
        # Hypopg functions
        "hypopg_create_index",
        "hypopg_reset",
        "hypopg_relation_size",
        "hypopg_list_indexes",
        "hypopg_get_indexdef",
        "hypopg_hide_index",
        "hypopg_unhide_index",
        # XML Functions (read-only)
        "xml",
        "xmlcomment",
        "xmlconcat",
        "xmlelement",
        "xmlforest",
        "xmlpi",
        "xmlroot",
        "xmlexists",
        "xml_is_well_formed",
        "xml_is_well_formed_document",
        "xml_is_well_formed_content",
        "xpath",
        "xpath_exists",
        "xmltable",
        "xmlnamespaces",
        # Network/IP Address Functions
        "abbrev",
        "broadcast",
        "cidr_split",
        "family",
        "host",
        "hostmask",
        "inet_merge",
        "inet_same_family",
        "macaddr8_set7bit",
        "masklen",
        "netmask",
        "network",
        "set_bit",
        "set_masklen",
        # Full-Text Search Functions
        "array_to_tsvector",
        "get_current_ts_config",
        "numnode",
        "plainto_tsquery",
        "phraseto_tsquery",
        "querytree",
        "setweight",
        "strip",
        "to_tsquery",
        "to_tsvector",
        "ts_debug",
        "ts_delete",
        "ts_filter",
        "ts_headline",
        "ts_lexize",
        "ts_parse",
        "ts_rank",
        "ts_rank_cd",
        "ts_rewrite",
        "ts_stat",
        "ts_token_type",
        "tsvector_to_array",
        "websearch_to_tsquery",
        # Range Functions
        "isempty",
        "lower_inc",
        "upper_inc",
        "lower_inf",
        "upper_inf",
        "range_merge",
        # Geometry Functions
        "area",
        "center",
        "diameter",
        "height",
        "isclosed",
        "isopen",
        "npoints",
        "pclose",
        "popen",
        "radius",
        "width",
        # UUID Functions
        "gen_random_uuid",
        # Enum Functions
        "enum_first",
        "enum_last",
        "enum_range",
        # Sequence Functions (read-only)
        "currval",
        "lastval",
        # pg_trgm Functions
        "similarity",
        "show_trgm",
        "show_limit",
        "word_similarity",
        "strict_word_similarity",
        # pg_crypto Functions (read-only)
        "digest",
        "hmac",
        "encrypt",
        "gen_salt",
        "crypt",
        # earthdistance/cube Functions
        "earth_distance",
        "earth_box",
        "ll_to_earth",
        "earth_to_ll",
        "cube_distance",
        # fuzzystrmatch Functions
        "soundex",
        "difference",
        "levenshtein",
        "metaphone",
        "dmetaphone",
        # Window functions
        "row_number",
        "rank",
        "dense_rank",
        "percent_rank",
        "cume_dist",
        "ntile",
        "lag",
        "lead",
        "first_value",
        "last_value",
        "nth_value",
    }

    ALLOWED_NODE_TYPES: ClassVar[set[type]] = ALLOWED_STMT_TYPES | {
        # Basic SELECT components
        ResTarget,
        ColumnRef,
        A_Star,
        A_Const,
        A_Expr,
        BoolExpr,
        BooleanTest,
        NullTest,
        RangeVar,
        JoinExpr,
        FromExpr,
        WithClause,
        CommonTableExpr,
        # Basic operators
        A_Expr,
        BoolExpr,
        SubLink,
        MinMaxExpr,
        RowExpr,
        # EXPLAIN components
        ExplainStmt,
        DefElem,
        # SHOW components
        VariableShowStmt,
        # VACUUM and ANALYZE components
        VacuumStmt,
        # Sorting/grouping
        SortBy,
        SortGroupClause,
        # Constants and basic types
        Integer,
        Float,
        String,
        BitString,
        Boolean,
        RawStmt,
        ParamRef,
        SQLValueFunction,
        # Function calls and type casting
        FuncCall,
        TypeCast,
        DefElem,
        TypeName,
        Alias,
        CaseExpr,
        CaseWhen,
        RangeSubselect,
        CoalesceExpr,
        NamedArgExpr,
        RangeFunction,
        A_ArrayExpr,
        # Window functions
        WindowFunc,
        WindowDef,
        WindowClause,
        # Table functions
        TableFunc,
        RangeTableFunc,
        RangeTableFuncCol,
        # Array access
        A_Indirection,
        A_Indices,
        # GROUPING SETS, CUBE, ROLLUP
        GroupingSet,
        GroupingFunc,
        # Table sampling
        RangeTableSample,
        TableSampleClause,
        # Row comparison
        RowCompareExpr,
        # Collation
        CollateClause,
        # Others
        TargetEntry,
        # Additional expression types
        ScalarArrayOpExpr,  # ARRAY[...] @> or <@ operators
        NotifyStmt,  # NOTIFY command
    }

    ALLOWED_EXTENSIONS: ClassVar[set[str]] = {
        # Core PostgreSQL extensions
        "hypopg",
        "pg_stat_statements",
        "pg_trgm",
        "btree_gin",
        "btree_gist",
        "earthdistance",
        "cube",
        "fuzzystrmatch",
        "intarray",
        "pgcrypto",
        "hstore",
        "ltree",
        "xml2",
        "tablefunc",
        "tsm_system_rows",
        "tsm_system_time",
        "unaccent",
        "uuid-ossp",
        # Common extensions
        "adminpack",
        "amcheck",
        "bloom",
        "citext",
        "dict_int",
        "dict_xsyn",
        "file_fdw",
        "intagg",
        "isn",
        "lo",
        "pg_buffercache",
        "pg_freespacemap",
        "pg_prewarm",
        "pg_visibility",
        "pgrowlocks",
        "pgstattuple",
        "plpgsql",
        "seg",
        "spi",
        "sslinfo",
        # Foreign data wrappers
        "postgres_fdw",
        "dblink",
        "mysql_fdw",
        "mongo_fdw",
        "tds_fdw",
        "oracle_fdw",
        # Popular extensions
        "postgis",
        "pgrouting",
        "timescaledb",
        "pg_partman",
        "orafce",
        "pgaudit",
        "pgtap",
        "pgsphere",
        "pg_qualstats",
        "pg_hint_plan",
        "auto_explain",
        "pg_wait_sampling",
        "plv8",
        "pg_stat_monitor",
        "pg_cron",
        "pglogical",
        "pgq",
        "pgpool_adm",
        "pg_fuzzystrmatch",
        "pg_bigm",
        "pgvector",
        "rum",
        "zhparser",
        "ip4r",
        "chkpass",
        "tsvector2",
        "pg_stat_kcache",
        "wal2json",
        "pg_repack",
        # Programming languages
        "plperl",
        "plperlu",
        "plpython3u",
        "plpython",
        "pltcl",
        "pltclu",
        "pljava",
        "plrust",
        # AWS RDS extensions
        "aws_commons",
        "aws_s3",
        # Supabase extensions
        "h3",
        "pg_graphql",
        "pg_net",
        "pgjwt",
        "moddatetime",
        # Additional data types
        "age",
        "semver",
        "rdkit",
        "vector",
        # Distributed PostgreSQL
        "citus",
        # Other validated extensions
        "pg_tle",
        "pg_roaringbitmap",
        "pg_ivm",
        "pg_rational",
        "pg_partman_bgw",
        "q3c",
        "pg_track_settings",
        "pg_variables",
        "pg_walinspect",
        "pgmq",
        "address_standardizer",
        "address_standardizer_data_us",
        "postgis_raster",
        "postgis_sfcgal",
        "postgis_tiger_geocoder",
        "postgis_topology",
    }

    def __init__(
        self,
        sql_driver: SqlDriver,
        timeout: float | None = None,
        policy_engine: PolicyEngine | None = None,
    ):
        """Initialize with an underlying SQL driver and optional timeout.

        Args:
            sql_driver: The underlying SQL driver to wrap
            timeout: Optional timeout in seconds for query execution
            policy_engine: Optional policy engine restricting which schemas,
                tables and system catalogs may be referenced. When None, no
                policy is applied and validation behaves exactly as before.
        """
        self.sql_driver = sql_driver
        self.timeout = timeout
        self.policy_engine = policy_engine

    def _validate_node(self, node: Node) -> None:
        """Recursively validate a node and all its children"""
        # Check if node type is allowed
        if not isinstance(node, tuple(self.ALLOWED_NODE_TYPES)):
            raise ValueError(f"Node type {type(node)} is not allowed")

        # Validate LIKE patterns
        if isinstance(node, A_Expr) and node.kind in (
            A_Expr_Kind.AEXPR_LIKE,
            A_Expr_Kind.AEXPR_ILIKE,
        ):
            # Get the right-hand side of the LIKE expression (the pattern)
            if isinstance(node.rexpr, A_Const) and node.rexpr.val is not None and hasattr(node.rexpr.val, "sval") and node.rexpr.val.sval is not None:
                # Nothing to do for now
                pass
            else:
                raise ValueError("LIKE pattern must be a constant string")

        # Validate function calls
        if isinstance(node, FuncCall):
            func_name = ".".join([str(n.sval) for n in node.funcname]).lower() if node.funcname else ""
            # Strip pg_catalog schema if present
            match = self.PG_CATALOG_PATTERN.match(func_name)
            unqualified_name = match.group(1) if match else func_name
            if unqualified_name not in self.ALLOWED_FUNCTIONS:
                raise ValueError(f"Function {func_name} is not allowed")

        # Reject SELECT statements with locking clauses
        if isinstance(node, SelectStmt) and getattr(node, "lockingClause", None):
            raise ValueError("Locking clause on select is prohibited")

        # Reject EXPLAIN ANALYZE statements
        if isinstance(node, ExplainStmt):
            for option in node.options or []:
                if isinstance(option, DefElem) and option.defname == "analyze":
                    raise ValueError("EXPLAIN ANALYZE is not supported")

        # Reject CREATE EXTENSION statements
        if isinstance(node, CreateExtensionStmt):
            if node.extname not in self.ALLOWED_EXTENSIONS:
                raise ValueError(f"CREATE EXTENSION {node.extname} is not supported")

        # Recursively validate all attributes that might be nodes
        for attr_name in node.__slots__:
            # Skip private attributes and methods
            if attr_name.startswith("_"):
                continue

            try:
                attr = getattr(node, attr_name)
            except AttributeError:
                # Skip attributes that don't exist (this is normal in pglast)
                continue

            # Handle lists of nodes
            if isinstance(attr, list):
                for item in attr:
                    if isinstance(item, Node):
                        self._validate_node(item)

            # Handle tuples of nodes
            elif isinstance(attr, tuple):
                for item in attr:
                    if isinstance(item, Node):
                        self._validate_node(item)

            # Handle single nodes
            elif isinstance(attr, Node):
                self._validate_node(attr)

    def _validate(self, query: str) -> tuple[Any, ...]:
        """Validate query is safe to execute and return the parsed statements."""
        try:
            # Parse the SQL using pglast
            parsed = pglast.parse_sql(query)
            # Pretty print the parsed SQL for debugging
            # print("Parsed SQL:")
            # import pprint
            # pprint.pprint(parsed)

            # Validate each statement
            try:
                for stmt in parsed:
                    if isinstance(stmt, RawStmt):
                        # Check if the inner statement type is allowed
                        if not isinstance(stmt.stmt, tuple(self.ALLOWED_STMT_TYPES)):
                            raise ValueError(
                                "Only SELECT, ANALYZE, VACUUM, EXPLAIN, SHOW and other read-only statements are allowed. Received raw statement: "
                                + str(stmt.stmt)
                            )
                    else:
                        if not isinstance(stmt, tuple(self.ALLOWED_STMT_TYPES)):
                            raise ValueError(
                                "Only SELECT, ANALYZE, VACUUM, EXPLAIN, SHOW and other read-only statements are allowed. Received: " + str(stmt)
                            )
                    self._validate_node(stmt)
            except PolicyViolation:
                # Policy messages are actionable on their own; do not bury them
                # under the generic "Error validating query" wrapper.
                raise
            except Exception as e:
                raise ValueError(f"Error validating query: {query}") from e

            # Policy enforcement runs after structural validation so that the
            # statement is known to be a read-only shape before we reason about
            # which tables it touches.
            if self.policy_engine is not None:
                for stmt in parsed:
                    self.policy_engine.check_statement(stmt)

            return tuple(parsed)

        except pglast.parser.ParseError as e:
            raise ValueError("Failed to parse SQL statement") from e

    def _prepare_query(self, query: str, agent_sql: bool = False) -> tuple[str, MaskPlan]:
        """Validate ``query`` and return the SQL to run plus its mask plan.

        This is the single place where the policy is allowed to *rewrite* a
        statement. It validates once, hands the parsed tree to each rewriting
        rule in turn, and deparses only if some rule mutated the tree - so a
        query the policy leaves alone is still sent verbatim, comments and all.

        Column include/exclude enforcement is *not* here: it only ever rejects,
        never rewrites, so it runs inside ``_validate`` with the other checks.

        Row limits and masking apply to ``agent_sql`` only. The same driver
        serves the server's own analysis tools (index tuning, health checks,
        top queries), whose queries are server-authored: injecting a LIMIT into
        them would silently truncate a statistics scan, and masking their
        catalog output would corrupt it.

        ``agent_sql`` describes the SQL's *provenance*, not the call site: any
        query that embeds text an agent supplied is agent SQL, wherever it is
        assembled. ``explain_query`` counts, and so does the DTA advisor
        replaying the queries handed to ``analyze_query_indexes``.

        Agent SQL is additionally held to one statement - see
        :func:`parse_single_statement` for why, and
        :func:`_is_hypothetical_index_prologue` for the single exception.

        Args:
            query: The SQL to validate.
            agent_sql: True when ``query`` embeds agent-supplied text.

        Returns:
            The SQL that must actually be executed, and the mask plan to apply
            to the rows it returns (empty when nothing needs masking).

        Raises:
            ValueError: If agent SQL holds more than one statement.
        """
        parsed = self._validate(query)
        if agent_sql:
            self._reject_extra_agent_statements(parsed)
        if self.policy_engine is None or not agent_sql:
            return query, {}

        # Masking is planned per statement and merged. psycopg returns only the
        # last statement's rows, but the policy cannot be sure which statement
        # that is, and a merged plan can only ever mask more, never less.
        mask_plan: MaskPlan = {}
        rewritten = False
        for stmt in parsed:
            if _is_hypothetical_index_prologue(stmt):
                # `SELECT hypopg_reset() LIMIT 500` is a pointless rewrite that
                # would force the whole statement list - the agent's EXPLAIN
                # included - through a deparse for no benefit.
                continue
            if self.policy_engine.apply_row_limit(stmt):
                rewritten = True
            mask_plan.update(self.policy_engine.build_mask_plan(stmt))

        if not rewritten:
            return query, mask_plan

        rewritten_query = RawStream()(parsed)
        logger.debug("Policy rewrote query %r as %r", query, rewritten_query)
        return rewritten_query, mask_plan

    @staticmethod
    def _reject_extra_agent_statements(parsed: tuple[Any, ...]) -> None:
        """Hold agent-provenance SQL to a single statement.

        psycopg runs every statement in the string and returns only the last
        one's rows, so a smuggled second statement is both an extra execution
        and the one whose result the caller reads back. Callers that embed agent
        text are expected to have parsed it already (see
        :func:`parse_single_statement`); this is the backstop for the ones that
        have not, and for any call site added later.

        Only the server-authored hypopg prologue may precede the agent's
        statement, and the agent's statement must come last.
        """
        agent_statements = [index for index, stmt in enumerate(parsed) if not _is_hypothetical_index_prologue(stmt)]
        if len(agent_statements) <= 1 and (not agent_statements or agent_statements[0] == len(parsed) - 1):
            return

        raise ValueError(
            f"Agent-supplied SQL must be exactly one statement, but {len(agent_statements)} were found. "
            "Running several statements in one request executes all of them and returns only the last one's "
            "rows, which is not something the policy can present honestly. Submit one statement at a time."
        )

    async def execute_query(
        self,
        query: LiteralString,
        params: list[Any] | None = None,
        force_readonly: bool = True,  # do not use value passed in
        # !! FAIL-OPEN DEFAULT !!
        # `agent_sql=False` means "skip row limits and masking". A call site
        # that embeds agent-supplied text and forgets the flag therefore serves
        # that text unmasked and unbounded - which is exactly how explain_query
        # became a second, unguarded SQL door. Inverting the default (making
        # callers declare `server_authored=True`) would be the fail-safe shape,
        # but the parameter is declared on SqlDriver.execute_query as well and
        # both drivers are held behind a `SqlDriver | SafeSqlDriver` union, so
        # the rename cannot be done in this file alone.
        # Until then the invariant is pinned from the outside:
        # tests/unit/test_agent_sql_invariant.py enumerates *every*
        # execute_query / execute_param_query call site in src/ and fails on any
        # new one that has not been classified as agent- or server-provenance.
        agent_sql: bool = False,
    ) -> Optional[list[SqlDriver.RowResult]]:  # noqa: UP007
        """Execute a query after validating it is safe.

        Args:
            query: The SQL to run.
            params: Query parameters.
            force_readonly: Ignored; this driver always forces read-only.
            agent_sql: True when ``query`` embeds text an agent supplied -
                through ``execute_sql``, ``explain_query`` or the queries handed
                to ``analyze_query_indexes``. Only then are the policy's row
                limits and PII masks applied, and only then is the SQL held to a
                single statement - see :meth:`_prepare_query`.
        """
        # The policy may return a rewritten statement (for example carrying an
        # injected LIMIT); that is what must reach the database.
        prepared, mask_plan = self._prepare_query(query, agent_sql=agent_sql)
        effective_query = cast(LiteralString, prepared)

        # NOTE: Always force readonly=True in SafeSqlDriver regardless of what was passed
        if self.timeout:
            try:
                async with asyncio.timeout(self.timeout):
                    rows = await self.sql_driver.execute_query(
                        f"{QUERY_TAG} {effective_query}",
                        params=params,
                        force_readonly=True,
                    )
            except asyncio.TimeoutError as e:
                logger.warning(f"Query execution timed out after {self.timeout} seconds: {effective_query[:100]}...")
                raise ValueError(
                    f"Query execution timed out after {self.timeout} seconds in restricted mode. "
                    "Consider simplifying your query or increasing the timeout."
                ) from e
            except Exception as e:
                logger.error(f"Error executing query: {e}")
                raise
        else:
            rows = await self.sql_driver.execute_query(
                f"{QUERY_TAG} {effective_query}",
                params=params,
                force_readonly=True,
            )

        return apply_mask_plan(mask_plan, rows)

    @staticmethod
    def sql_to_query(sql: Composable) -> str:
        """Convert a SQL string to a query string."""
        return sql.as_string()

    @staticmethod
    def param_sql_to_query(query: str, params: list[Any]) -> str:
        """Convert a SQL string to a query string."""
        # Convert each parameter to a Literal only if it's not already a Composable
        sql_params = [p if isinstance(p, Composable) else Literal(p) for p in params]

        return SafeSqlDriver.sql_to_query(
            SQL(query).format(*sql_params)  # type: ignore
        )

    @staticmethod
    async def execute_param_query(sql_driver: SqlDriver, query: LiteralString, params: list[Any] | None = None) -> list[SqlDriver.RowResult] | None:
        """Execute a query after validating it is safe"""
        if params:
            query_params = SafeSqlDriver.param_sql_to_query(query, params)
            return await sql_driver.execute_query(query_params)  # type: ignore
        else:
            return await sql_driver.execute_query(query)
