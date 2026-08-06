"""System catalog knowledge used by the policy layer.

Postgres exposes a large amount of cross-user and cross-session information
through ``pg_catalog``. A policy that only allowlists application tables would
still leak that information, so the policy layer keeps an explicit view of
which catalogs are sensitive and which ones the server's own tools need.
"""

from __future__ import annotations

from typing import Final

# Schemas that hold Postgres-managed objects rather than application data.
SYSTEM_SCHEMAS: Final[frozenset[str]] = frozenset(
    {
        "pg_catalog",
        "information_schema",
        "pg_toast",
    }
)

# Catalogs that leak credentials, other users' session state, or raw statistics.
# Blocked whenever ``system_catalog_access`` is ``"deny"``, unless the operator
# explicitly re-adds them to ``allowed_system_catalogs``.
DENIED_SYSTEM_CATALOGS: Final[frozenset[str]] = frozenset(
    {
        # Session / activity visibility across users.
        "pg_stat_activity",
        "pg_stat_ssl",
        "pg_stat_gssapi",
        "pg_locks",
        "pg_prepared_statements",
        "pg_prepared_xacts",
        "pg_cursors",
        # Roles, passwords and role membership.
        "pg_authid",
        "pg_shadow",
        "pg_user",
        "pg_roles",
        "pg_group",
        "pg_auth_members",
        "pg_db_role_setting",
        # Foreign server credentials.
        "pg_user_mapping",
        "pg_user_mappings",
        "pg_foreign_server",
        # Raw statistics: histogram bounds and MCVs contain real row values from
        # tables the caller may not be allowed to read. ``pg_stats`` is the
        # permission-filtered view and stays allowed.
        "pg_statistic",
        "pg_statistic_ext_data",
        # Server configuration / host based auth details.
        "pg_file_settings",
        "pg_hba_file_rules",
        "pg_ident_file_mappings",
    }
)

# Catalogs the server's own tools rely on. Keep this in sync with the queries in
# ``database_health/``, ``top_queries/``, ``index/`` and ``sql/extension_utils.py``;
# removing an entry disables the corresponding tool under a deny policy.
DEFAULT_ALLOWED_SYSTEM_CATALOGS: Final[tuple[str, ...]] = (
    # Whole-schema wildcard: information_schema is already permission-filtered
    # by Postgres and backs list_objects / get_object_details.
    "information_schema.*",
    # top_queries + index tuning
    "pg_stat_statements",
    "pg_stat_statements_info",
    # database_health: index / vacuum / buffer checks
    "pg_stat_user_tables",
    "pg_stat_user_indexes",
    "pg_statio_user_tables",
    "pg_statio_user_indexes",
    "pg_stats",
    "pg_indexes",
    # database_health: replication checks
    "pg_stat_replication",
    "pg_replication_slots",
    # Structural catalogs used by constraint / sequence / index health checks
    "pg_class",
    "pg_namespace",
    "pg_index",
    "pg_attribute",
    "pg_attrdef",
    "pg_constraint",
    "pg_am",
    "pg_type",
    "pg_tables",
    "pg_views",
    "pg_matviews",
    "pg_sequences",
    "pg_settings",
    # Extension discovery (hypopg / pg_stat_statements probes)
    "pg_extension",
    "pg_available_extensions",
)

# Planner-statistics views that expose *sampled values* copied verbatim out of
# the tables they describe. ``pg_statistic`` itself is denied outright (see
# DENIED_SYSTEM_CATALOGS); these are the permission-filtered views over it,
# which the health checks and the index advisor genuinely need - but only for
# their summary columns.
STATS_VALUE_VIEWS: Final[frozenset[str]] = frozenset(
    {
        "pg_stats",
        "pg_stats_ext",
        "pg_stats_ext_exprs",
    }
)

# The columns of those views whose contents are real row values. Reading them
# bypasses column exclusion and masking entirely: a most-common-values array
# for ``users.password_hash`` is the hashes themselves. Every other column of
# the views is a scalar summary (a fraction, a width, a count) and stays
# readable.
STATS_VALUE_COLUMNS: Final[frozenset[str]] = frozenset(
    {
        "most_common_vals",
        "most_common_elems",
        "histogram_bounds",
        "elem_count_histogram",
    }
)

# Suggested in the violation message: the summary columns that ``database_health/``
# (index bloat, vacuum) and ``index/`` (the DTA advisor) actually read.
STATS_SUMMARY_COLUMNS: Final[tuple[str, ...]] = (
    "schemaname",
    "tablename",
    "attname",
    "null_frac",
    "avg_width",
    "n_distinct",
    "correlation",
)
