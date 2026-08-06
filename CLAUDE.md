# CLAUDE.md — pgwarden-mcp

Policy-guarded Postgres MCP server. A hard fork of crystaldba/postgres-mcp that adds a
guardrails layer (`src/pgwarden_mcp/policy/`) so an LLM agent can query production
Postgres without reading PII or pulling whole tables. Python 3.12, `uv`, `pglast` AST
parsing, `psycopg` async, FastMCP, pydantic v2.

`README.md` documents what the tool does and how to operate it — read it, don't
duplicate it. This file is about what an agent working *on* this repo gets wrong.

**This code is the only thing between an LLM and production PII.** A recent review found
15 real issues, one a confirmed exfiltration path. Anything that looks odd in
`policy/engine.py` or `sql/safe_sql.py` is odd on purpose.

## Security invariants — do not break these

### 1. `agent_sql` provenance

Row limits and PII masking apply **only** to agent-supplied SQL. Every other query
(health checks, index advisor, top-queries, catalog listings) is server-authored:
injecting a `LIMIT` would truncate a statistics scan and masking would corrupt catalog
output. All statements, both kinds, still go through the *checks* (allowlists, column
rules, `require_predicate_on`, statement kind).

Exactly three call sites carry agent provenance:

- `server.py::execute_sql`
- `explain/explain_plan.py::ExplainPlanTool._run_explain_query`
- `explain/explain_plan.py::ExplainPlanTool.generate_explain_plan_with_hypothetical_indexes`

`SafeSqlDriver.execute_query(..., agent_sql: bool = False)` is a **fail-open default**:
a new call site that embeds agent text and forgets the flag silently skips masking and
row limits. That is exactly how `explain_query` became a second unguarded SQL door.
Inverting the default is blocked because the parameter is also declared on
`SqlDriver.execute_query` and both are held behind a `SqlDriver | SafeSqlDriver` union.

Until then, `tests/unit/test_agent_sql_invariant.py` AST-scans `src/` for every
`execute_query` / `execute_param_query` call and fails on any unclassified one. If you
add a call site, classify it in `AGENT_PROVENANCE_CALL_SITES` or
`SERVER_AUTHORED_CALL_SITES`. Do not delete the entry to make the test pass.

### 2. Never string-concatenate agent SQL into an executable statement

psycopg runs every statement in a string and returns only the **last** one's rows, so a
single `;` used to smuggle a whole second query past the row limit and the mask plan
(`SELECT 1; SELECT json_build_array(json_agg(email)) AS "QUERY PLAN" FROM users`).

Parse with `safe_sql.parse_single_statement()`, then re-attach the result as an AST
node and deparse. `SafeSqlDriver._reject_extra_agent_statements` is the backstop.
The one legal multi-statement agent query is the HypoPG prologue, recognised
*structurally* by `_is_hypothetical_index_prologue` (FROM-less SELECT, targets are only
`hypopg_reset` / `hypopg_create_index` with constant args) — never by a flag.

### 3. Fail closed

Where provenance or a reference cannot be resolved, reject. Never pass through, never
return an empty result:

- `PolicyEngine._plan_for` raises `_unresolved_shape_violation()` when the shape walk
  produced no resolved output columns *and* the statement demonstrably reads a masking
  table. An empty shape would read downstream as "nothing is masked".
- `apply_row_limit` refuses a non-literal `LIMIT`, `FETCH ... WITH TIES`, and
  `DECLARE CURSOR` rather than guessing a bound.
- `check_columns` refuses a wildcard over a restricted table rather than expanding it
  (no catalog is available in this synchronous path; a stale expansion fails open).
- `_check_statement_kind` refuses any statement shape `_MODELED_STATEMENTS` does not
  cover, *independently* of `SafeSqlDriver.ALLOWED_STMT_TYPES`.

### 4. Load-bearing code that looks redundant

A code-simplifier pass deliberately left all of these. Do not "simplify" them.

- **`SafeSqlDriver.ALLOWED_STMT_TYPES`** (`safe_sql.py:244`) is load-bearing for the
  whole policy. Adding DML or `CopyStmt`, or uncommenting `ExecuteStmt`, disables
  masking and row limits for those statements — the mask planner and the row-limit
  rewrite only model `SelectStmt` bodies. The commented-out entries are decisions.
- **`_statement_masked_names` / `ctx.masked_anywhere`** (`engine.py:886`) is a
  documented last-resort backstop behind `_MaskScope` provenance, for FROM items this
  layer cannot shape (set-returning functions, record variables). It is not duplicate
  work with the scope walk.
- **The mask / `require_predicate_on` contradiction is checked twice on purpose**: in
  the pydantic validator (`models.py`, ~line 409) and again in
  `PolicyEngine._reject_mask_filter_contradictions`. The second catches engines built
  from `DatabasePolicy.model_construct`, which skips validation — pinned by
  `test_the_engine_catches_the_contradiction_even_if_validation_is_bypassed`.
- **`_column_rule` uses `if key in self._column_rules`, not `.get() is not None`**,
  because it caches `None` for "this table has no column rule". `.get()` would re-run
  the lookup on every reference. (`_masked_column_names` next to it *does* use `.get()`
  — it caches `frozenset()`, never `None`. The asymmetry is correct.)
- **`NON_LEAKING_FUNCTIONS = {"count"}`** — every addition is a promise that the
  function is a pure cardinality measure. `max`, `string_agg`, `upper` all leak.

## Architecture

Query flow:

```
server.py tool -> get_sql_driver(database) -> ConnectionRegistry.get(alias)
  -> (pool, PolicyEngine) -> SafeSqlDriver._prepare_query(sql, agent_sql=...)
       _validate            structural check + PolicyEngine.check_statement
       apply_row_limit      mutates the outermost SELECT in place -> bool
       build_mask_plan      output-column name -> masker
       RawStream()(parsed)  ONE deparse, and only if some rule mutated the tree
  -> inner driver executes -> apply_mask_plan(plan, rows)
```

`get_sql_driver` (`server.py:108`): with no policy file `registry.enforce_policy` is
False and `policy_engine` is `None` — the permissive fallback preserves pre-policy
behaviour byte for byte. `--config` implies the parsing driver even in
`--access-mode=unrestricted`.

`engine.py` walks the tree more than once, and that is intentional:

1. `_walk(parsed_stmt)` — one flat node list computed in `check_statement` and threaded
   into `check_required_predicates`, `check_statistics_columns` via the `nodes=` param.
2. `_check_columns_in` — scope-aware descent; **rejects only**, runs inside `_validate`.
3. `_shape_of` — scope-aware descent; **plans only**, runs after validation and only
   for agent SQL.
4. `apply_row_limit` — deliberately touches only the outermost SELECT; pushing a LIMIT
   into a subquery, CTE body or set-operation arm changes which rows are computed.

(2) and (3) share `_MaskScope` / `_Relation` / `_QueryShape` so a masked column renamed
out of a CTE is the same column to both — but they are **not** one pass, and merging
them changes behaviour. If you attempt a consolidation, the burden is a passing
`tests/unit/test_policy_*.py`, not a smaller diff.

## Commands

The `justfile` has **no** test/lint/typecheck recipes (only `dev`, `release`, and a
`test` recipe that launches an MCP CLI). Use these:

```bash
uv sync                                   # --all-extras is a no-op; no extras defined
uv run pytest tests/unit -q               # 1421 passed, 1 xfailed  (~65s)
uv run pytest tests/integration -q        # 101 passed, 9 skipped   (~67s, needs Docker)
uv run ruff check src tests               # clean
uv run ruff format src tests              # 69 files already formatted
uv run pyright                            # 22 errors — PRE-EXISTING, see below
uv run pgwarden-mcp --help
```

`uv run pyright` reporting **22 errors** is the expected baseline; they predate the
policy work. Red pyright is not evidence you broke something — compare the count.
There is no `pytest-randomly` installed, so `-p no:randomly` is unnecessary.
The integration suite really starts Postgres containers (`postgres:12/15/16`) and takes
about a minute; do not assume it is a stub.

## Conventions

- `from __future__ import annotations` at the top of every module.
- **One import per line** — enforced by ruff `isort.force-single-line`. See the ~80-line
  import block at the head of `sql/safe_sql.py`; that is the house style, not an accident.
- Full type hints. Line length 150.
- **Error messages are the product.** A policy violation names the table *and* the
  column *and* the fix, in prose. Match that voice — see
  `PolicyEngine._required_predicate_violation`, `_unresolved_shape_violation`,
  `_reject_mask_filter_contradictions`. A bare `raise PolicyViolation("denied")` is a
  regression.
- Tests: inherited upstream modules mirror the source tree (`tests/unit/sql/`,
  `tests/unit/explain/`, `tests/unit/index/`, `tests/unit/database_health/`). The
  policy layer's tests are flat at `tests/unit/test_policy_*.py`,
  `test_masking*.py`, `test_agent_sql_invariant.py`. Follow whichever the module you
  are touching already uses.

## Testing discipline

Many tests exist solely to pin an exploit fix and were verified to fail before that fix
landed (`test_policy_security_fixes.py`, `test_policy_oracle_fixes.py`,
`test_agent_sql_invariant.py`). **Never edit a test to make a refactor pass.** A test
that starts failing means behaviour changed — find out which behaviour and why.

For a security fix: write the test, confirm it fails, then fix. State the observed
failure, don't assume it.

## Fork context

Hard fork of [crystaldba/postgres-mcp](https://github.com/crystaldba/postgres-mcp), MIT.
`LICENSE` carries both Crystal Corp.'s copyright and Kiwi's — **do not strip the
upstream notice**; the MIT terms require it. Attribution also lives in `pyproject.toml`
and the README's credits.

Package is `pgwarden_mcp` (upstream: `postgres_mcp`); distribution `pgwarden-mcp`,
version restarted at 0.1.0. Env vars are `PGWARDEN_*`. All four have deprecated
fallbacks, defined in `src/pgwarden_mcp/env_compat.py` and read through
`get_env_with_legacy_fallback(name, env=None)`, each logging a warning:

| Current | Deprecated alias |
|---|---|
| `PGWARDEN_DATABASE_URI` | `DATABASE_URI` |
| `PGWARDEN_CONFIG` | `POSTGRES_MCP_CONFIG` |
| `PGWARDEN_MASK_SALT` | `POSTGRES_MCP_MASK_SALT` |
| `PGWARDEN_INCLUDE_LANGFUSE_TRACE` | `POSTGRES_MCP_INCLUDE_LANGFUSE_TRACE` |

The helper lives in its own module rather than `server.py` because the salt resolves in
`policy/masking.py` and the Langfuse toggle in `index/presentation.py`, neither of which
can import `server` without a cycle. Pass `env=` to keep the fallback working for
injectable-environment callers. Note a `${POSTGRES_MCP_MASK_SALT}` written *inside* a
policy file is ordinary `${VAR}` interpolation and is **not** aliased.

`sql/index.py` keeps the `crystaldba_idx_` prefix for generated indexes. That is a
compatibility decision, not an oversight — see the comment at its definition before
changing it.

## Known open gaps — do not report these as new discoveries

- **`SELECT (email='x@y.com') AS hit FROM users` is rejected, but only on the agent-SQL
  path.** `check_statement` passes it; `build_mask_plan`'s expression check catches it,
  and `build_mask_plan` runs only when `agent_sql=True`.
- **Plain `SELECT DISTINCT email FROM users` is allowed** and masked, so it leaks the
  distinct cardinality of a masked column. `SELECT DISTINCT ON (email)` *is* rejected
  (`distinctClause` is in `_PREDICATE_SLOTS`), and `count(DISTINCT email)` is allowed
  with no mask because `count` is in `NON_LEAKING_FUNCTIONS`.
- **`require_predicate_on` is a guardrail, not tenant isolation.** It checks that a
  predicate exists, never which value it pins. `WHERE tenant_id = <any tenant>`
  satisfies it. This is the single most dangerous misreading of the config; the field
  was renamed from `required_filters` precisely because the old name implied otherwise.
  Real per-tenant isolation needs Postgres RLS.
- Row limits bound one result set, not total exfiltration (`OFFSET` paging, repeated
  queries). `information_schema` is readable by default. `EXPLAIN` output is checked but
  never masked or limited. All three are documented in README "Security notes and
  limitations".
