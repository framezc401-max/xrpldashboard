"""Postgres bridge for xrpldashboard.

Why this exists
---------------
Workers (xrpl_stream.py, amm_scan_pools.py) only run on Charlie's Mac.
The Flask web app runs on Render. Without a shared store, prod reads
frozen committed SQLite snapshots — whales/tokens panels look dead.

This module is the bridge: workers dual-write to Postgres alongside
SQLite, and the Flask app reads from Postgres when DATABASE_URL is set,
falling back to SQLite on any error so partial outages serve stale-but-
correct data instead of 500s.

Activation
----------
- DATABASE_URL unset (local dev / first deploy): every helper here is a
  silent no-op for writes and `pg_available()` returns False for reads.
  Existing SQLite paths in app.py and the workers stay authoritative —
  zero behavior change.
- DATABASE_URL set + psycopg installed: writes mirror to Postgres,
  reads prefer Postgres.

Schema mirrors the SQLite tables (events.db / volumes.db) one-to-one
so the dual-write logic is symmetrical and easy to audit.

Worker connection model
-----------------------
Workers fire many writes per second during XRPL bursts, so we cache a
single long-lived module connection (`_writer_conn`). On any failure we
drop and reopen on the next call. Flask request paths use `pg_connect()`
context-managed connections, which is fine at our request volume.
"""

import datetime
import os
import sys
import tempfile
import hashlib
import json
import re
import threading
import time
from contextlib import contextmanager

# 2026-09-25 (Charlie ruling): the ONE self-probe definition. Readers
# exclude by it, the ingest stamps by it, and BOT_UA_PATTERNS /
# BOT_PATH_PATTERNS below fold it in so the is_bot_writer agrees.
from public_analytics_filters import (  # noqa: E402
    SELF_PROBE_UA_FRAGMENTS as _SELF_PROBE_UA_FRAGMENTS,
    SELF_PROBE_PATHS as _SELF_PROBE_PATHS,
    SELF_PROBE_PATH_PREFIXES as _SELF_PROBE_PATH_PREFIXES,
)

try:
    import psycopg  # psycopg 3 (psycopg[binary])
except ImportError:
    psycopg = None


# Rate-limited error logger. Workers fire many writes per second; if Postgres
# goes down, surfacing every exception would drown Render's log viewer. We
# emit the first failure of each category immediately, then at most once per
# minute per category, tagged with the suppressed-since count so the volume
# stays legible. The 2026-05-12 MPT walk wrote the JSON file fine but its
# 5.6-hour-deferred Postgres push failed silently — exactly the class of
# silent-write failure this helper makes visible.
_LAST_ERR_LOG = {}  # category -> (last_ts, suppressed_count)
_ERR_LOG_INTERVAL_S = 60
_SCHEMA_DRIFT_SEEN = set()  # category -> True once we've stack-dumped


def _is_schema_drift(exc):
    if psycopg is None:
        return False
    return isinstance(exc, (
        psycopg.errors.UndefinedTable,
        psycopg.errors.UndefinedColumn,
        psycopg.errors.UndefinedFunction,
        psycopg.errors.UndefinedObject,
    ))


def _is_lock_timeout(exc):
    """True when PG's `lock_timeout` fired (SQLSTATE 55P03).

    Guarded the same way as _is_schema_drift so a missing psycopg can never
    turn this into an AttributeError on the error path.
    """
    if psycopg is None:
        return False
    return isinstance(exc, psycopg.errors.LockNotAvailable)


# Hostname/URL/user/IP redactor for exception messages logged via _log_err.
# 2026-09-03 fix: writer_connect_failed errors in launchd_logs/ named the
# Neon username and backend IPs verbatim ("password authentication failed
# for user 'neondb_owner'", "connection to server at '<ip>' failed"). Scaled
# fix at the log helper so every _log_err caller inherits the redaction.
_LEAK_RE = re.compile(
    r"host ['\"]?[A-Za-z0-9._-]+['\"]?"                # DNS-error shape: host 'X'
    r"|postgres[a-z+]*://[^\s'\"]+"                    # full URL
    r"|ep-[A-Za-z0-9-]+\.[A-Za-z0-9.-]+"               # bare Neon endpoint hostname
    r"|at \"\d{1,3}(?:\.\d{1,3}){3}\""                 # psycopg backend IP form
    r"|\bneondb_owner\b"                               # Neon DB username
)


def _sanitize_for_log(obj) -> str:
    """Redact hostnames/URLs/user/IPs before stringifying an exception for log output."""
    return _LEAK_RE.sub("[REDACTED]", str(obj))


def _log_err(category, exc):
    # Schema-drift class NEVER self-heals; treating it like a transient
    # error hid the tx_type_hourly gap for 6 minutes on 2026-07-07.
    # Always loud, never rate-limited. First hit dumps the stack so the
    # caller is grep-able.
    exc_str = _sanitize_for_log(exc)
    if _is_schema_drift(exc):
        if category not in _SCHEMA_DRIFT_SEEN:
            import traceback
            tb = _sanitize_for_log("".join(traceback.format_exception(
                type(exc), exc, exc.__traceback__)))
            print(
                f"[db] !!! SCHEMA-DRIFT {category}: {type(exc).__name__}: {exc_str}\n"
                f"[db]     Won't self-heal — apply init_schema() or the "
                f"relevant migration.\n{tb}",
                flush=True,
            )
            _SCHEMA_DRIFT_SEEN.add(category)
        else:
            print(
                f"[db] !!! SCHEMA-DRIFT {category}: {type(exc).__name__}: {exc_str}",
                flush=True,
            )
        return

    now = time.time()
    last_ts, suppressed = _LAST_ERR_LOG.get(category, (0, 0))
    if now - last_ts < _ERR_LOG_INTERVAL_S:
        _LAST_ERR_LOG[category] = (last_ts, suppressed + 1)
        return
    tail = f" ({suppressed} suppressed in last {_ERR_LOG_INTERVAL_S}s)" if suppressed else ""
    print(f"[db] {category}: {type(exc).__name__}: {exc_str}{tail}", flush=True)
    _LAST_ERR_LOG[category] = (now, 0)


def _log_err_and_raise(category, exc):
    """Same-shape wrapper around _log_err that re-raises after logging.

    Use for **write** helpers whose caller assumes success on no-exception —
    the read-helper contract of `return None on failure` doesn't apply
    because a write's caller has no way to distinguish success from silent
    no-op. Silent-swallow on writes was the root cause of the 2026-09-05
    is_bot canary incident (writer walker_health stayed green for hours
    while refresh_bot_hash_tables was failing every run).

    Only migrate write helpers whose caller either propagates the
    exception to walker_health ok=False or wraps it in a try/except that
    marks the walker failed. See docs/IS_BOT_COLUMN_DESIGN.md §Wound
    2026-09-05 for the pattern.
    """
    _log_err(category, exc)
    raise


class WriterConnUnavailable(Exception):
    """Raised by a fail-loud write helper when pg_available() is True but
    _get_writer_conn() returned None — Neon reachable-ish (env set) but the
    connection open failed. Distinct from a mid-transaction Postgres error
    (which raises a psycopg exception through the helper's own except).

    Silent-return-False on this path was the second half of the 2026-09-05
    silent-swallow class — the outer try/except caught the actual pg
    exception inside _get_writer_conn, logged it via _log_err, returned
    None, and the caller returned False silently. Now the write helpers
    detect the None + raise this so the walker's outer try/except sees
    it and walker_health goes red.

    Read helpers keep the return-None contract — this class is write-only.
    """
    pass


SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS events (
    tx_hash      TEXT PRIMARY KEY,
    ledger_index BIGINT NOT NULL,
    ts           BIGINT NOT NULL,
    type         TEXT NOT NULL,
    from_addr    TEXT,
    to_addr      TEXT,
    amount_drops BIGINT,
    currency     TEXT,
    issuer       TEXT,
    raw_json     JSONB
);
CREATE INDEX IF NOT EXISTS events_ts_idx ON events (ts DESC);
CREATE INDEX IF NOT EXISTS events_type_ts_idx ON events (type, ts DESC);

CREATE TABLE IF NOT EXISTS token_volume (
    currency    TEXT NOT NULL,
    issuer      TEXT NOT NULL,
    hour_bucket BIGINT NOT NULL,
    volume_xrp  DOUBLE PRECISION NOT NULL DEFAULT 0,
    trade_count BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS token_volume_bucket_idx
    ON token_volume (hour_bucket DESC);
-- Migration 2026-08-02 (path-tagging): per-row path_type enables value-weighted
-- AMM/CLOB split (docs/FLOOR_RERUN_2026-08.md preconditions). Enum ∈
-- {AMM, CLOB, MIXED, DIRECT, AMM_LP, UNKNOWN}. NULL is reserved for
-- pre-2026-08-02 rows (past isn't taggable — we never backfill a guess).
-- Old PK dropped in favor of a UNIQUE INDEX that treats NULLs as distinct
-- (preserving legacy row uniqueness) while allowing new writes to bucket
-- separately by path. See migrations/2026_08_02_token_volume_path_type.sql.
ALTER TABLE token_volume ADD COLUMN IF NOT EXISTS path_type TEXT;
ALTER TABLE token_volume DROP CONSTRAINT IF EXISTS token_volume_pkey;
CREATE UNIQUE INDEX IF NOT EXISTS token_volume_path_uniq_idx
    ON token_volume (currency, issuer, hour_bucket, path_type);

-- AI-crawler telemetry (Phase 2 of the 2026-08-02 two-instrument build).
-- Every request to an agent-tier route from a bot-shaped UA writes one
-- row. `ua_class` is either an exact AI_CRAWLER_UA_SUBSTRINGS entry
-- (e.g. 'gptbot', 'claudebot', 'perplexitybot') OR the literal
-- 'UNLISTED' for bot-shaped UAs that don't match the allowlist —
-- Charlie's rule: log spoofers/unlisted agents as their own class, do
-- NOT force them into the 15.
--
-- Denominator scope: agent-tier routes only (see AGENT_TIER_ROUTE_PATHS).
-- General page traffic stays in `page_views`; the two surfaces are the
-- citation-signal / demand-signal split the ship note pinned.
--
-- No PK — this is an append-only fact table. Aggregations use the
-- (ua_class, ts) index. Retention: keep indefinitely at current rate;
-- if volume outgrows storage a `ts < now() - N days` prune is trivial.
CREATE TABLE IF NOT EXISTS ai_crawler_hits (
    ts       BIGINT NOT NULL,
    ua_class TEXT NOT NULL,
    path     TEXT NOT NULL,
    status   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ai_crawler_hits_class_ts_idx
    ON ai_crawler_hits (ua_class, ts DESC);
CREATE INDEX IF NOT EXISTS ai_crawler_hits_ts_idx
    ON ai_crawler_hits (ts DESC);

CREATE TABLE IF NOT EXISTS amm_pool_events (
    id          BIGSERIAL PRIMARY KEY,
    ts          BIGINT NOT NULL,
    amm_account TEXT NOT NULL,
    event_type  TEXT NOT NULL
);
ALTER TABLE amm_pool_events ADD COLUMN IF NOT EXISTS magnitude_xrp_drops BIGINT;
CREATE INDEX IF NOT EXISTS amm_pool_events_ts_idx
    ON amm_pool_events (ts DESC);

CREATE TABLE IF NOT EXISTS worker_heartbeat (
    worker        TEXT PRIMARY KEY,
    ts            BIGINT NOT NULL,
    txns_seen     BIGINT,
    last_ledger   BIGINT,
    extra         JSONB
);

CREATE TABLE IF NOT EXISTS amm_ranked_pools (
    id             BIGSERIAL PRIMARY KEY,
    amm_account    TEXT,
    pair           TEXT NOT NULL,
    fee_pct        DOUBLE PRECISION,
    fee_raw        INTEGER,
    amount_a       DOUBLE PRECISION,
    amount_b       DOUBLE PRECISION,
    asset_a        JSONB,
    asset_b        JSONB,
    tvl_usd        DOUBLE PRECISION,
    tvl_status     TEXT,
    kind           TEXT,
    lp_token_value NUMERIC,
    snapshot_ts    BIGINT NOT NULL
);
ALTER TABLE amm_ranked_pools ADD COLUMN IF NOT EXISTS lp_token_value NUMERIC;
CREATE INDEX IF NOT EXISTS amm_ranked_pools_tvl_idx
    ON amm_ranked_pools (tvl_usd DESC NULLS LAST);
-- amm_account is the natural key: one row per AMM pool per snapshot.
-- Required by the ON CONFLICT upsert in replace_amm_ranked_pools, which
-- replaced a DELETE-everything + insert-every-row rebuild (2026-10-09).
-- Verified safe before adding: 30,365 rows / 30,365 distinct accounts /
-- 0 NULLs / 0 duplicates in the live table.
CREATE UNIQUE INDEX IF NOT EXISTS amm_ranked_pools_account_uidx
    ON amm_ranked_pools (amm_account);

-- Write target for an IN-PROGRESS rank_amms pass (2026-10-26, Charlie
-- ruling: the public table must only ever reflect a *complete* sweep).
-- `LIKE amm_ranked_pools INCLUDING ALL` instead of a hand-duplicated column
-- list (2026-10-26, Charlie review) so the two tables' columns, defaults,
-- PRIMARY KEY, and indexes (tvl_usd DESC NULLS LAST; UNIQUE on amm_account)
-- can never drift apart -- a hand-copied DDL block could silently diverge
-- on the next edit to amm_ranked_pools and nobody would notice until the
-- swap promoted a staging table missing an index. Verified live against
-- Neon (CREATE TABLE ... LIKE ... INCLUDING ALL in a rolled-back
-- transaction, 2026-10-26): reproduces the PRIMARY KEY (id) and the two
-- indexes exactly, just under table-local names
-- (amm_ranked_pools_staging_pkey / _tvl_usd_idx / _amm_account_idx instead
-- of amm_ranked_pools_pkey / _tvl_idx / _account_uidx). That name
-- difference is harmless and expected: ON CONFLICT (amm_account) matches
-- an index by its COLUMN target, never by name, and nothing in this
-- codebase references these index names literally. One real side effect:
-- the `id` column's default stays `nextval('amm_ranked_pools_id_seq')` --
-- LIKE does not fork a new sequence -- so both tables draw from one
-- shared counter. Harmless: nothing reads `id` (see the comment on
-- replace_amm_ranked_pools above) and ids only need to be unique within
-- their own table's PRIMARY KEY, which they still are.
--
-- A rename-based swap also means index *names* don't travel with a
-- table's role: after an odd number of swaps, the table currently named
-- amm_ranked_pools carries index names stamped "..._staging_..." (and
-- vice versa) until the next swap flips it back. Cosmetic only -- see
-- the paragraph above for why nothing depends on the literal name -- but
-- documented here so a future `pg_indexes` read doesn't mistake it for
-- schema drift.
--
-- Never read directly by any route -- only rank_amms.py's in-progress
-- mirror and the swap touch this table.
CREATE TABLE IF NOT EXISTS amm_ranked_pools_staging (LIKE amm_ranked_pools INCLUDING ALL);

CREATE TABLE IF NOT EXISTS page_views (
    id            BIGSERIAL PRIMARY KEY,
    ts            BIGINT NOT NULL,
    path          TEXT NOT NULL,
    visitor_hash  TEXT,
    referrer      TEXT,
    user_agent    TEXT,
    country       TEXT,
    utm_source    TEXT,
    ip_day_hash   TEXT
);
ALTER TABLE page_views ADD COLUMN IF NOT EXISTS utm_source TEXT;
-- ip_day_hash links requests from the same client IP across UA rotation,
-- so a single scanner cycling through Chrome/Firefox/Safari UA strings
-- gets bucketed as one bot session instead of N distinct "people".
-- Backfilled NULL on pre-rollout rows; the bot-filter session join uses
-- COALESCE so NULLs do not poison classification.
ALTER TABLE page_views ADD COLUMN IF NOT EXISTS ip_day_hash TEXT;
-- status: HTTP response code per request (200, 404, 500, ...). Added
-- 2026-09-09 after the /registry/taxonomy 500-storm — before this
-- column, answering "what fraction of requests to route X got 500?"
-- required Render's log dashboard. Now first-party: any incident, any
-- route, any time window, answerable from PG alone. NULL on rows
-- written before this column landed (backfill from Render logs is
-- possible if a future incident spans the boundary, but not routine).
ALTER TABLE page_views ADD COLUMN IF NOT EXISTS status SMALLINT;
-- is_poll: TRUE when the request was an auto-refresh / JS poll rather than
-- a top-level navigation. Added 2026-10-14. templates/index.html refreshes
-- its live panels with fetch(pathname + '?_=' + Date.now()) every ~30s, and
-- because `path = request.path` drops the query string each one landed as a
-- plain `/` pageview. Measured at the time: 45,593 of 80,078 all-time
-- "human" pageviews (56.9%) were self-same-path refetches; `/` alone was
-- 39,510 pv from 1,462 visitors, and one open tab produced 4,111 pageviews
-- in 17.8 hours. UNIQUE VISITOR COUNTS WERE NEVER AFFECTED.
-- A POLL IS NOT A BOT. This column never implies is_bot and must never feed
-- a bot or crawler rule -- see poll_detection.py's HARD RULE. Readers that
-- count PAGEVIEWS add `AND is_poll IS NOT TRUE`; readers that count
-- VISITORS must NOT filter on it, or an engaged reader disappears.
-- NULL (not FALSE) on navigations and on every row written before this
-- column landed, matching how is_bot is stored. No history rewrite.
ALTER TABLE page_views ADD COLUMN IF NOT EXISTS is_poll BOOLEAN;
CREATE INDEX IF NOT EXISTS page_views_ts_idx ON page_views (ts DESC);
CREATE INDEX IF NOT EXISTS page_views_path_ts_idx
    ON page_views (path, ts DESC);
CREATE INDEX IF NOT EXISTS page_views_visitor_idx
    ON page_views (visitor_hash, ts DESC);
CREATE INDEX IF NOT EXISTS page_views_ip_day_idx
    ON page_views (ip_day_hash, ts DESC);
-- Partial index — 5xx responses only, ~1% of rows, fast for incident
-- analysis ("show me last 24h of /registry/taxonomy 500s").
CREATE INDEX IF NOT EXISTS page_views_status_5xx_idx
    ON page_views (path, ts DESC) WHERE status >= 500;

-- Single-row JSONB blob mirroring mpt_snapshot.json. Mac worker writes;
-- Render Flask reads. Render has no local snapshot file so PG is the
-- only source there; without this, /mpts on prod blocks ~10min walking
-- the ledger on every cold request.
-- One row per calendar day (ET) of the Evernorth treasury total, written
-- after the 21:00 ET signed snapshot. PRIMARY KEY on the date makes a
-- re-run idempotent: a retry overwrites that day rather than appending a
-- second row and doubling the history line on the card.
-- balances holds the 13 per-wallet readings so a later correction can be
-- audited against what was actually read, not just the total.
CREATE TABLE IF NOT EXISTS evernorth_daily_snapshot (
    snapshot_date  DATE PRIMARY KEY,
    taken_at       BIGINT NOT NULL,
    total_xrp      NUMERIC NOT NULL,
    readable_count INTEGER NOT NULL,
    wallet_count   INTEGER NOT NULL,
    balances       JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS mpt_snapshot (
    id         INTEGER PRIMARY KEY,
    payload    JSONB NOT NULL,
    written_at BIGINT NOT NULL,
    CHECK (id = 1)
);

CREATE TABLE IF NOT EXISTS historical_snapshot_meta (
    id         INTEGER PRIMARY KEY,
    payload    JSONB NOT NULL,
    written_at BIGINT NOT NULL,
    CHECK (id = 1)
);

-- Per-account daily snapshot. Mac worker (daily_snapshot.py) dual-writes
-- here alongside historical_snapshots/YYYY-MM-DD.json so Render-side
-- editorial surfaces can read per-account XRP + trust-line history
-- without reaching for the Mac's filesystem. PRIMARY KEY (snapshot_date,
-- address) gives same-day-replace semantics matching the JSON file's
-- daily-overwrite cadence — a launchd retry after a transient failure
-- UPSERTs cleanly.
--
-- trust_lines JSONB carries the account_lines payload (list of
-- {currency, issuer, balance, limit, no_ripple, ...}) for non-zero
-- balances only. JSONB chosen over a normalized table for Phase 1 —
-- editorial surfaces can extract specific currency:issuer pairs with
-- a JSONB path query. If trust-line-level history queries become a
-- hot path later, normalization is a forward migration.
CREATE TABLE IF NOT EXISTS historical_account_snapshots (
    snapshot_date  DATE NOT NULL,
    address        TEXT NOT NULL,
    name           TEXT,
    category       TEXT,
    balance_xrp    DOUBLE PRECISION,
    balance_drops  BIGINT,
    sequence       BIGINT,
    owner_count    INTEGER,
    trust_lines    JSONB,
    error          TEXT,
    written_at     BIGINT NOT NULL,
    PRIMARY KEY (snapshot_date, address)
);
CREATE INDEX IF NOT EXISTS historical_account_snapshots_addr_date_idx
    ON historical_account_snapshots (address, snapshot_date DESC);

-- Single-row JSONB blob for the /credentials live tracker. Holds
-- amendment status, the latest cumulative SHAMap walk result, and the
-- latest recent-activity tx scan. Walker writes (currently a daemon
-- thread inside a gunicorn worker, future: launchd job); every Flask
-- worker reads on each request so cold-start workers never render
-- placeholders.
CREATE TABLE IF NOT EXISTS credentials_snapshot (
    id         INTEGER PRIMARY KEY,
    payload    JSONB NOT NULL,
    written_at BIGINT NOT NULL,
    CHECK (id = 1)
);

-- Account labels registry. Three layers, one row per address:
--   manual      — curated by hand from xrpscan, bithomp, etc. (the source
--                 column records WHERE the label came from so visitors
--                 see "via xrpscan" rather than us implying we discovered it)
--   xrpscan     — bulk imports from xrpscan's public labels (when added)
--   derived:*   — auto-generated from on-chain state we already have
--                 (AMM pools, MPT issuers). These get rewritten on each
--                 importer run; manual/xrpscan never get overwritten by them.
-- One PRIMARY KEY (address) means a derived label can't shadow a curated
-- one — the importer must UPSERT with source-priority logic.
CREATE TABLE IF NOT EXISTS account_labels (
    address     TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    category    TEXT,
    source      TEXT NOT NULL,
    confidence  DOUBLE PRECISION DEFAULT 1.0,
    extra       JSONB,
    updated_at  BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS account_labels_category_idx
    ON account_labels (category);
CREATE INDEX IF NOT EXISTS account_labels_source_idx
    ON account_labels (source);

-- Per-pool TVL time-series. amm_tvl_recorder.py appends a row per
-- top-N pool every 15 min so we accumulate forward history (the
-- amm_ranked_pools snapshot is point-in-time only and gets wiped on
-- each rerank). Eventually drives a 30-day sparkline on /pools.
CREATE TABLE IF NOT EXISTS amm_tvl_history (
    amm_account TEXT NOT NULL,
    ts          BIGINT NOT NULL,
    tvl_usd     DOUBLE PRECISION,
    amount_a    DOUBLE PRECISION,
    amount_b    DOUBLE PRECISION,
    pair        TEXT,
    PRIMARY KEY (amm_account, ts)
);
CREATE INDEX IF NOT EXISTS amm_tvl_history_ts_idx
    ON amm_tvl_history (ts DESC);
CREATE INDEX IF NOT EXISTS amm_tvl_history_account_ts_idx
    ON amm_tvl_history (amm_account, ts DESC);

-- Per-MPT supply + concentration time-series. mpt_snapshot.py appends a
-- row per eligible MPT each hourly run — eligible meaning the holders
-- walk completed cleanly (reason ∈ {complete, no_holders}). Pending /
-- incomplete / skipped_test walks do NOT enter history, so any chart
-- rendered off this table is gap-free where it has data; gaps mean the
-- walk wasn't conclusive that hour, not that the issuance went dark.
--
-- outstanding_amount is NUMERIC because XRPL MPT amounts can exceed
-- bigint (the on-ledger Amount field is uint64). PRIMARY KEY (issuance,
-- ts) makes the worker idempotent across retries.
CREATE TABLE IF NOT EXISTS mpt_supply_history (
    mpt_issuance_id       TEXT NOT NULL,
    snapshot_ts           BIGINT NOT NULL,
    outstanding_amount    NUMERIC,
    holders_with_balance  INT,
    holders_authorized    INT,
    top1_share            NUMERIC(6,3),
    top3_share            NUMERIC(6,3),
    PRIMARY KEY (mpt_issuance_id, snapshot_ts)
);
CREATE INDEX IF NOT EXISTS mpt_supply_history_issuance_ts_idx
    ON mpt_supply_history (mpt_issuance_id, snapshot_ts DESC);

-- Last-good cross-chain RLUSD state for SSR cold-start fallback. Single-row
-- JSONB blob — same pattern as mpt_snapshot. rlusd_live's refresher dual-
-- writes here on every successful full-supply tick; /rlusd reads when the
-- live fetch fails so a cold worker still renders real numbers + a "Last
-- updated · X ago · reconnecting" chip instead of blank dashes.
CREATE TABLE IF NOT EXISTS rlusd_state_cache (
    id         INTEGER PRIMARY KEY,
    payload    JSONB NOT NULL,
    written_at BIGINT NOT NULL,
    CHECK (id = 1)
);

-- Daily RLUSD supply history (append-only). Companion to rlusd_state_cache:
-- the cache is a ~30s live singleton (overwrites every refresh, mostly
-- duplicate rows if flipped to append); RLUSD only meaningfully changes
-- ~20×/day. Daily-grain history captures change cadence without codifying
-- 30s noise. See migrations/2026_05_25_rlusd_supply_history.sql and
-- feedback_history_flip_cadence_rule.md.
CREATE TABLE IF NOT EXISTS rlusd_supply_history (
    snapshot_date        DATE     NOT NULL,
    xrpl_supply          NUMERIC  NOT NULL,
    eth_supply           NUMERIC  NOT NULL,
    total_supply         NUMERIC  NOT NULL,
    xrpl_holders         INTEGER,
    eth_holders          INTEGER,
    xrpl_mints_24h       NUMERIC,  -- historical; NULL from 2026-05-25 onward
    xrpl_burns_24h       NUMERIC,  -- historical; NULL from 2026-05-25 onward
    xrpl_net_change_24h  NUMERIC,  -- Option A: gateway_balances snapshot-diff
    eth_mints_24h        NUMERIC,
    eth_burns_24h        NUMERIC,
    written_at_iso       TEXT     NOT NULL,
    PRIMARY KEY (snapshot_date)
);
CREATE INDEX IF NOT EXISTS rlusd_supply_history_date_idx
    ON rlusd_supply_history (snapshot_date DESC);

-- Institutional RWA families with on-chain presence on XRPL. Seeded from
-- migrations/2026_05_14_rwa_schema.sql; SCHEMA_DDL re-declaration here keeps
-- fresh installs in sync. Idempotent.
CREATE TABLE IF NOT EXISTS rwa_family (
    family_slug        TEXT PRIMARY KEY,
    family_name        TEXT NOT NULL,
    description        TEXT,
    external_url       TEXT,
    attestation_level  TEXT NOT NULL
        CHECK (attestation_level IN ('verified','labeled','inferred','preliminary')),
    -- Charlie 2026-09-22 Tue PM: 'labeled' is the honest downgrade when
    -- two-way TOML verification fails. attestation_citation records the
    -- specific reason (e.g. "toml_http_404" or "no XRPL issuer attributed")
    -- so the /rwa card can render it under the pill. Populated by
    -- scripts/verify_rwa_families.py (one-shot) and, later, by a walker
    -- that re-verifies daily and demotes to 'labeled' when verification
    -- lapses (queued).
    attestation_citation      TEXT,
    attestation_verified_at   TIMESTAMPTZ,
    attestation_check_error   TEXT,
    created_at         TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS rwa_pool_attribution (
    pool_address  TEXT NOT NULL,
    family_slug   TEXT NOT NULL REFERENCES rwa_family(family_slug),
    confidence    TEXT NOT NULL CHECK (confidence IN ('high','medium','low')),
    provenance    TEXT NOT NULL,
    notes         TEXT,
    created_at    TIMESTAMPTZ DEFAULT NOW(),
    PRIMARY KEY (pool_address, family_slug)
);
CREATE INDEX IF NOT EXISTS idx_rwa_pool_attribution_family
    ON rwa_pool_attribution (family_slug);

-- Daily Ed25519-signed integrity snapshots. Mac worker (signed_snapshot.py)
-- writes one row per UTC day with the full signed JSON envelope; Flask on
-- Render reads from here to serve /.well-known/snapshots/<date>.json and
-- /snapshots/. Without PG mirroring, only the Mac can serve these files —
-- visitors hitting xrpldashboard.com (Render) get 404, which would silently
-- break the entire "verifiable history" claim. PRIMARY KEY (snapshot_date)
-- gives same-day replace semantics matching signed_snapshot.py.
CREATE TABLE IF NOT EXISTS signed_snapshots (
    snapshot_date  DATE PRIMARY KEY,
    envelope       JSONB NOT NULL,
    leaf_hash      TEXT NOT NULL,
    leaf_index     INTEGER NOT NULL,
    chain_root     TEXT NOT NULL,
    pubkey_fp      TEXT NOT NULL,
    written_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_signed_snapshots_leaf_index
    ON signed_snapshots (leaf_index);

-- Single-row live chain head, mirroring signed_snapshots/chain.json. Kept
-- separate from signed_snapshots so /.well-known/snapshots/chain.json can
-- read one row instead of aggregating across all per-day rows. The leaves
-- array on disk is reconstructable from signed_snapshots, but exposing it
-- precomputed keeps the route O(1).
CREATE TABLE IF NOT EXISTS signed_snapshot_chain (
    id              INTEGER PRIMARY KEY DEFAULT 1,
    current_root    TEXT NOT NULL,
    leaves_total    INTEGER NOT NULL,
    schema_version  INTEGER NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (id = 1)
);

-- CTA click events. One row per click on an instrumented call-to-action
-- (currently only the /institutional "Become a launch partner" mailto).
-- Server-side click endpoints log here before issuing the 302 redirect
-- so we capture clicks even when JS is disabled and have durable forensic
-- detail (referrer, optional ?ref= channel tag) the analytics tool can't
-- give us. Visitor hash reuses the same day-bucketed HMAC pattern as
-- page_views so a click can be correlated with a view by the same visitor
-- without storing identifiers we could otherwise dox.
CREATE TABLE IF NOT EXISTS cta_clicks (
    id            BIGSERIAL PRIMARY KEY,
    ts            BIGINT NOT NULL,
    cta_id        TEXT NOT NULL,
    ref_param     TEXT,
    referrer      TEXT,
    visitor_hash  TEXT,
    user_agent    TEXT,
    country       TEXT
);
CREATE INDEX IF NOT EXISTS cta_clicks_ts_idx ON cta_clicks (ts DESC);
CREATE INDEX IF NOT EXISTS cta_clicks_cta_ts_idx ON cta_clicks (cta_id, ts DESC);

-- Per-token XRP-equivalent price. Derived by token_prices.py from the
-- in-memory ranked pool list at the end of each rank_amms.py run. One
-- row per (currency, issuer); tokens whose XRP-paired pool has reserve
-- below MIN_POOL_XRP_RESERVE are intentionally NOT written — at that
-- depth the implied constant-product price is fictional (single small
-- swap moves it 30%+). The absence of a row IS the signal: "price not
-- derivable from a deep-enough pool"; consumers must not backfill.
--
-- History-append since migrations/2026_05_25_token_prices_history_append.sql:
-- PK is (currency, issuer, snapshot_ts) so every walker run appends a new
-- row per token (INSERT … ON CONFLICT DO NOTHING). token_prices_latest_idx
-- powers the "current price" read path; the snapshot_ts index powers the
-- time-series read path.
CREATE TABLE IF NOT EXISTS token_prices (
    currency           TEXT             NOT NULL,
    issuer             TEXT             NOT NULL,
    snapshot_ts        BIGINT           NOT NULL,
    xrp_price          DOUBLE PRECISION NOT NULL,
    pool_amm_account   TEXT             NOT NULL,
    pool_xrp_reserve   DOUBLE PRECISION NOT NULL,
    pool_token_reserve DOUBLE PRECISION NOT NULL,
    derivation_method  TEXT             NOT NULL,
    PRIMARY KEY (currency, issuer, snapshot_ts)
);
CREATE INDEX IF NOT EXISTS token_prices_latest_idx
    ON token_prices (currency, issuer, snapshot_ts DESC);
CREATE INDEX IF NOT EXISTS token_prices_snapshot_idx
    ON token_prices (snapshot_ts DESC);

-- Daily UNL composition snapshots. unl_snapshot.py fetches each
-- canonical published UNL (vl.ripple.com, vl.xrplf.org) once per day,
-- decodes the signed manifest server-side, and persists the validator
-- list as JSONB. Daily cadence matches the observed rotation rate:
-- Ripple UNL changed validators once in 39 months of Wayback history,
-- XRPLF twice in 18 months — re-sequencing happens ~4×/year per list
-- but validator-set changes are ~yearly. The diff between consecutive
-- snapshots powers the "Validator-set composition over time" section
-- on /network.
--
-- Payload shape (one row per source per day):
--   {"sequence": 85,
--    "expiration_iso": "2027-04-06T17:51:34Z",
--    "validator_count": 35,
--    "validators": [{"pubkey": "...", "domain": "bitso.com"|null,
--                    "manifest_b64": "..."}]}
--
-- PRIMARY KEY (source, snapshot_date) is daily-granular (DATE, not
-- BIGINT) so multiple same-day runs land idempotent upserts and
-- restart-replay is built in. ~730 rows/year total.
CREATE TABLE IF NOT EXISTS unl_snapshots (
    source           TEXT  NOT NULL,
    snapshot_date    DATE  NOT NULL,
    payload          JSONB NOT NULL,
    fetched_at_iso   TEXT  NOT NULL,
    PRIMARY KEY (source, snapshot_date)
);
CREATE INDEX IF NOT EXISTS unl_snapshots_date_idx
    ON unl_snapshots (snapshot_date DESC);

-- Route status log — terminal HTTP status per request, captured at the WSGI
-- boundary INDEPENDENT of the page_views classifier (Charlie ruling
-- 2026-09-25, item 11). page_views._log_page_view drops non-GET, skip-listed
-- paths, and Werkzeug self-probes, and never fires when a view raises before
-- Flask builds a response — exactly the blind spots that hid /rwa's outage
-- from the 5xx walker. This table is the fail-safe second source: one row per
-- request with its final status, written from @after_request AND
-- @teardown_request (exception path). A logging failure here must NEVER alter
-- the response (all writes best-effort, swallow every exception).
--
-- Deliberately minimal: no visitor hash, no UA, no geo — this is an
-- availability signal, not analytics. Hour-bucketed rollup is enough to answer
-- "what fraction of requests to route X returned 5xx in window W" without the
-- monitored-path whitelist dependency that made route_5xx_rate_walker blind to
-- /rwa (it only saw canary-listed routes).
CREATE TABLE IF NOT EXISTS route_status_log (
    id            BIGSERIAL PRIMARY KEY,
    ts            BIGINT  NOT NULL,      -- unix seconds
    path          TEXT    NOT NULL,
    method        TEXT    NOT NULL,
    status        INTEGER,               -- NULL only if even teardown couldn't resolve one
    via           TEXT    NOT NULL,      -- 'after_request' | 'teardown_exception'
    exc_type      TEXT                   -- exception class name when via='teardown_exception'
);
CREATE INDEX IF NOT EXISTS route_status_log_ts_idx ON route_status_log (ts DESC);
CREATE INDEX IF NOT EXISTS route_status_log_path_ts_idx ON route_status_log (path, ts DESC);
CREATE INDEX IF NOT EXISTS route_status_log_5xx_idx
    ON route_status_log (ts DESC) WHERE status >= 500;

-- Amendment majority history — one row per (amendment_hash, majority epoch).
-- Records the Majorities entries of the Amendments ledger object as read at
-- flag ledgers (every 256 ledgers) by the amendment_majority_walker. The
-- point is to RECORD majority gained/lost/regained transitions at the moment
-- they happen instead of bisecting them after the fact.
--
-- Motivating incident (2026-09-25): five outlets (CoinDesk, Yahoo/TheStreet,
-- Blockto, WordUp, Crinance) printed "PermissionDelegationV1_1 activates
-- Oct 5 11:18 UTC" sourced to /amendments. Correct at publication (majority
-- CloseTime was 2026-09-21 11:18:40 UTC). But support dipped to the 28/35
-- floor and the Majority was removed from the ledger object at
-- 2026-09-23 12:47:20 UTC, then re-recorded 2026-09-24 21:25:01 UTC ->
-- activation slipped to Oct 8 21:25 UTC. We only learned this by bisecting
-- flag ledgers after the fact; this table makes such resets first-party.
--
-- Shape: append-only. "Majority epoch" = a continuous majority window,
-- keyed by its CloseTime (the value rippled stamps in Majority.CloseTime,
-- which is stable for the life of a window and changes on reset). One row
-- per (amendment_hash, majority_close_time): first_seen / last_seen mark the
-- flag-ledger window we observed it present; removed_at_* is filled when a
-- later pass finds the majority gone. activation_eta = close_time + 14d.
CREATE TABLE IF NOT EXISTS amendment_majority_history (
    amendment_hash         TEXT   NOT NULL,
    amendment_name         TEXT,
    majority_close_time    BIGINT NOT NULL,   -- XRPL epoch seconds (Majority.CloseTime)
    majority_close_iso     TEXT   NOT NULL,   -- UTC ISO, for display
    activation_eta_close   BIGINT NOT NULL,   -- majority_close_time + 1209600 (14d)
    activation_eta_iso     TEXT   NOT NULL,   -- UTC ISO
    first_seen_ledger      BIGINT NOT NULL,   -- flag ledger where we first saw this window
    first_seen_close_time  BIGINT NOT NULL,   -- that flag ledger's own close time
    first_seen_iso         TEXT   NOT NULL,
    last_seen_ledger       BIGINT NOT NULL,   -- most recent flag ledger still showing it
    last_seen_close_time   BIGINT NOT NULL,
    last_seen_iso          TEXT   NOT NULL,
    removed_seen_ledger    BIGINT,            -- first flag ledger where it was GONE (NULL = still present)
    removed_close_time     BIGINT,
    removed_iso            TEXT,
    enabled_seen_ledger    BIGINT,            -- first ledger where the hash was seen in Amendments (enabled) — window COMPLETED, not lost
    enabled_close_time     BIGINT,
    enabled_iso            TEXT,
    vote_count_at_first    SMALLINT,          -- UNL votes when first observed (from tally reconstructions, best-effort)
    unl_threshold          SMALLINT,
    source                 TEXT   NOT NULL DEFAULT 'own_node_flag_ledger',
    updated_at_iso         TEXT   NOT NULL,
    PRIMARY KEY (amendment_hash, majority_close_time)
);
-- 2026-10-07: enabled_* columns (see migrations/2026_10_07_amendment_majority_history_enabled.sql).
ALTER TABLE amendment_majority_history ADD COLUMN IF NOT EXISTS enabled_seen_ledger BIGINT;
ALTER TABLE amendment_majority_history ADD COLUMN IF NOT EXISTS enabled_close_time  BIGINT;
ALTER TABLE amendment_majority_history ADD COLUMN IF NOT EXISTS enabled_iso         TEXT;
-- 2026-10-08: EnableAmendment pseudo-tx hash; when present, enabled_* are the TRUE enable
-- ledger/time (not the first ledger our walker observed). See migrations/2026_10_08_*.
ALTER TABLE amendment_majority_history ADD COLUMN IF NOT EXISTS enabled_tx_hash     TEXT;
CREATE INDEX IF NOT EXISTS amendment_majority_history_name_idx
    ON amendment_majority_history (amendment_name, majority_close_time DESC);
CREATE INDEX IF NOT EXISTS amendment_majority_history_active_idx
    ON amendment_majority_history (amendment_hash) WHERE removed_seen_ledger IS NULL;

-- XLS-80 PermissionedDomains Phase 1: walker + schema, no UI yet.
-- Append-only history shape from day 1 — the trajectory IS the data we
-- want (count rises 0→1→N as institutions adopt the primitive). Do NOT
-- collapse this to a singleton blob the way credentials_snapshot does;
-- per cadence-rule, write_cadence (daily) ≈ change_rate so a separate
-- daily-grain history table is the right shape.
CREATE TABLE IF NOT EXISTS permissioned_domains (
    snapshot_date         DATE NOT NULL,
    domain_id             TEXT NOT NULL,
    owner_account         TEXT NOT NULL,
    sequence              INTEGER NOT NULL,
    accepted_credentials  JSONB NOT NULL,
    cred_count            SMALLINT NOT NULL,
    previous_txn_id       TEXT,
    ledger_close_time     BIGINT NOT NULL,
    fetched_at_iso        TEXT NOT NULL,
    PRIMARY KEY (snapshot_date, domain_id)
);
CREATE INDEX IF NOT EXISTS permissioned_domains_history_idx
    ON permissioned_domains (domain_id, snapshot_date DESC);
CREATE INDEX IF NOT EXISTS permissioned_domains_owner_idx
    ON permissioned_domains (owner_account);

-- Phase 1: created empty. Phase 2/3 populates from a PermissionedDomainSet
-- /Delete tx scan once we have a UI consuming events. The table exists now
-- so future migration is a column-add, not a schema introduction.
CREATE TABLE IF NOT EXISTS permissioned_domain_events (
    event_id          BIGSERIAL PRIMARY KEY,
    tx_hash           TEXT NOT NULL UNIQUE,
    tx_type           TEXT NOT NULL,
    domain_id         TEXT NOT NULL,
    owner_account     TEXT NOT NULL,
    ledger_index      BIGINT NOT NULL,
    ledger_close_time BIGINT NOT NULL,
    payload           JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS permissioned_domain_events_domain_idx
    ON permissioned_domain_events (domain_id, ledger_close_time DESC);
CREATE INDEX IF NOT EXISTS permissioned_domain_events_time_idx
    ON permissioned_domain_events (ledger_close_time DESC);

-- One row per walker pass. Without this audit trail, an empty
-- permissioned_domains table is indistinguishable from "walker never
-- ran" or "walker errored silently." Phase 2's empty-state copy reads
-- straight off this table — "last walker pass <fetched_at_iso>, scanned
-- <accounts_queried> seed accounts, found <domains_found> domains" —
-- so the page reads as live infrastructure even at N=0.
CREATE TABLE IF NOT EXISTS permissioned_domain_walker_runs (
    snapshot_date      DATE PRIMARY KEY,
    fetched_at_iso     TEXT NOT NULL,
    seed_set_size      INTEGER NOT NULL,
    accounts_queried   INTEGER NOT NULL,
    domains_found      INTEGER NOT NULL,
    exhausted          BOOLEAN NOT NULL,
    walker_duration_ms INTEGER NOT NULL,
    notes              TEXT
);

-- Walker health — one row per scheduled background walker. start writes
-- last_run_started; end UPDATEs the outcome + bumps consecutive_failures
-- or resets to 0. /mpts (and future per-walker pages) read this so the
-- template renders a "may be stale" banner when a walker is silently
-- failing, instead of serving last-good as if it were live.
-- See migrations/2026_05_27_walker_health.sql + 2026_05_30_walker_health_cadence.sql.
-- cadence_seconds is each walker's self-declared expected run frequency
-- (mirrors its launchd plist StartInterval). The /walker_health page
-- uses it to compute staleness multiples (green/yellow/red) per row
-- without hardcoding thresholds. NULL allowed for walkers that haven't
-- declared one yet — page renders such rows with "unknown cadence".
-- signed_verified_tokens — PG-first store for the hourly signed
-- verified-tokens manifest (Charlie ruling 2026-09-21 afternoon,
-- item 4). Each row is a fully-signed envelope for one hourly
-- snapshot. Public URL /.well-known/verified-tokens.json serves the
-- MOST RECENT row PG-first with disk fallback. Envelope schema is
-- documented in the manifest itself ("schema_note" field). Written
-- by signed_verified_tokens.py, gated behind
-- SIGNED_VERIFIED_TOKENS_ENABLED — nothing publishes until it
-- verifies through one full overnight cycle. Retention: keep
-- indefinitely (hourly cadence + ~1KB per row = ~9MB/year).
CREATE TABLE IF NOT EXISTS signed_verified_tokens (
    snapshot_hour_utc   TIMESTAMPTZ PRIMARY KEY,
    envelope            JSONB NOT NULL,
    signature           JSONB NOT NULL,
    canonical_hash_hex  TEXT NOT NULL,
    written_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS signed_verified_tokens_written_at_idx
    ON signed_verified_tokens (written_at DESC);

-- signed_registry_snapshots — PG-first store for the daily signed
-- registry envelope. Written by signed_registry_snapshot.py after the
-- disk file lands; served by /.well-known/registry/<date>.json with
-- disk fallback. Retires the daily-registry-push carve-out — the
-- envelope is now durable in PG (Neon backups + point-in-time
-- restore) without any git push. Introduced 2026-09-21 (Charlie
-- Monday build item 4). Per Tier-0 chain_job_never_re_signs_a_date,
-- ON CONFLICT DO NOTHING so a same-day re-run cannot silently
-- replace a signed envelope.
CREATE TABLE IF NOT EXISTS signed_registry_snapshots (
    snapshot_date_utc   DATE PRIMARY KEY,
    envelope            JSONB NOT NULL,
    signature           JSONB NOT NULL,
    canonical_hash_hex  TEXT NOT NULL,
    written_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS walker_health (
    walker_name           TEXT PRIMARY KEY,
    last_run_started      TIMESTAMPTZ NOT NULL,
    last_run_completed    TIMESTAMPTZ,
    last_run_ok           BOOLEAN NOT NULL,
    last_run_message      TEXT,
    last_success_at       TIMESTAMPTZ,
    last_failure_at       TIMESTAMPTZ,
    consecutive_failures  INTEGER NOT NULL DEFAULT 0,
    cadence_seconds       INTEGER,
    -- findings_count: distinct signal from ok/consecutive_failures. A clean
    -- run that surfaces N vulnerabilities/CVEs/anomalies writes ok=True
    -- (execution succeeded) AND findings_count=N (loud signal, still paged
    -- via l1_pager.check_walker_findings). Conflating findings with
    -- consecutive_failures pages after 2 clean runs of a walker doing its
    -- job correctly. Introduced 2026-08-29 alongside pip_audit_walker.
    findings_count        INTEGER,
    -- last_progress_at: liveness DURING a long run, stamped at each
    -- checkpoint by write_walker_health_progress(). NOT a freshness
    -- signal -- it says the PROCESS is alive, not that the DATASET is
    -- current, so readers must prefer it over last_success_at ONLY while
    -- the run is in progress. Created by
    -- migrations/2026_12_03_walker_health_last_progress_at.sql and by
    -- nothing else: a runtime ALTER ... ADD COLUMN IF NOT EXISTS would
    -- take a brief ACCESS EXCLUSIVE lock on this table, which every
    -- walker writes on every tick (Charlie ruling 2026-12-03).
    last_progress_at      TIMESTAMPTZ
);

-- bridge_signer_history — append-only ledger of Axelar XRPL Gateway
-- SignerList state. Source for /sidechain verifier-set rotation history.
--
-- Two row kinds, distinguished by tx_hash:
--   1) Bootstrap (tx_hash = 'BOOTSTRAP'): one row per gateway, written
--      once by bridge_signer_walker.py on its first run. Captures the
--      current SignerList state observed via account_objects when
--      there is no underlying SignerListSet transaction to anchor to.
--   2) Steady-state (tx_hash = actual SignerListSet tx hash): one row
--      per observed rotation. Walker scans account_tx in the validated
--      ledger range and INSERTs on PK conflict-skip.
--
-- Query patterns:
--   - "current state": ORDER BY ledger_index DESC LIMIT 1
--   - "rotations only": WHERE tx_hash != 'BOOTSTRAP' ORDER BY ledger_index
--   - "rotation count": SELECT COUNT(*) WHERE tx_hash != 'BOOTSTRAP'
--
-- See migrations/2026_06_08_bridge_signer_history.sql + bridge_signer_walker.py.
CREATE TABLE IF NOT EXISTS bridge_signer_history (
    ledger_index   BIGINT NOT NULL,
    close_time     TIMESTAMPTZ NOT NULL,
    quorum         INTEGER,
    signer_count   INTEGER,
    signer_entries JSONB,
    tx_hash        TEXT NOT NULL,
    written_at     BIGINT NOT NULL,
    PRIMARY KEY (ledger_index, tx_hash)
);
CREATE INDEX IF NOT EXISTS bridge_signer_history_ledger_desc_idx
    ON bridge_signer_history (ledger_index DESC);

CREATE TABLE IF NOT EXISTS walker_node_fallback (
    id          BIGSERIAL PRIMARY KEY,
    ts          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    walker_name TEXT NOT NULL,
    reason      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS walker_node_fallback_ts_idx
    ON walker_node_fallback (ts DESC);
CREATE INDEX IF NOT EXISTS walker_node_fallback_walker_idx
    ON walker_node_fallback (walker_name, ts DESC);

-- crawler_forgery_shadow — one row per SHADOW_TRIP event alongside the
-- existing app-log line. Charlie ruling 2026-09-22 Tue 22:00 ET: the
-- enforce decision (which fleet-block signals to arm from log-only to
-- 429/403) must come from a queryable table, not a Render-log grep.
--
-- kind:
--   'session_scraper'  — visitor_hash hit HIT_THRESHOLD with
--                        <= PATH_THRESHOLD distinct paths in the window
--                        and never fetched a static asset. Would 429.
--   'disguised_chrome' — same window, but UA matches the
--                        _DISGUISED_CHROME_UA_FRAGMENTS list. Would 429
--                        earlier than the general threshold.
--   'crawler_forgery'  — UA claims a tracked crawler (GPTBot, Meta-
--                        ExternalAgent, etc.) but rDNS PTR is off-suffix
--                        or forward-confirm fails. Would 403.
--
-- verdict:
--   'shadow_only'    — flag is not enforced (LOG_ONLY_MODE / ENFORCE=0)
--   'would_enforce'  — enforcement is off but the trip is real
--   'enforced'       — enforce was on; the request received 429/403
--
-- No backfill. Rows written from now on. Grant SELECT to jj_ro so the
-- weekly analytics + nightly reports can classify shadow events by
-- claimed_ua and pick the enforce-decision path.
CREATE TABLE IF NOT EXISTS crawler_forgery_shadow (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    kind           TEXT NOT NULL,
    claimed_ua     TEXT,
    ip_hash        TEXT,
    path           TEXT,
    verdict        TEXT NOT NULL,
    details        JSONB
);
CREATE INDEX IF NOT EXISTS crawler_forgery_shadow_ts_idx
    ON crawler_forgery_shadow (ts DESC);
CREATE INDEX IF NOT EXISTS crawler_forgery_shadow_kind_ts_idx
    ON crawler_forgery_shadow (kind, ts DESC);

-- Escrows snapshot — one row per active EscrowCreate ledger object owned
-- by a tracked named-account. Backs the /cold-storage per-escrow browser
-- and the upcoming-releases calendar. Populated by escrow_walker.py on
-- a 30-min launchd cadence; /cold-storage reads through the 5-min TTL
-- cache in escrow_snapshot.py.
--
-- v1 scope: replace-on-write (the walker deletes every row and inserts
-- fresh state each pass). Fine for ~102 rows and a current-state view.
-- Realized release history is NOT here and must not be added here: it
-- lives in escrow_unlock_events (one row per EscrowFinish/EscrowCreate,
-- PK tx_hash), written by scripts/escrow_unlock_walker.py. The 2026-10-14
-- note that proposed an (owner, sequence, observed_ledger_index) sibling
-- was superseded on 2026-11-01 — Escrow objects carry no Sequence field,
-- as the PK comment below already explains.
--
-- amount_json holds the full XRPL Amount value: a string of drops for
-- XRP escrows, a {currency, issuer, value} object for IOU escrows,
-- a {mpt_issuance_id, value} object for MPT escrows. denom is a
-- convenience column derived at write time so the read path can
-- filter without JSON parsing.
-- PK is the ledger entry hash (`index`), a 64-char hex unique per Escrow
-- object. Ledger objects don't carry a top-level Sequence field —
-- reconstructing one would require a follow-up account_tx lookup per
-- object, which is not worth the round trips for a snapshot table.
CREATE TABLE IF NOT EXISTS escrows_snapshot (
    ledger_index_hash     TEXT PRIMARY KEY,     -- Escrow object's `index`
    owner                 TEXT NOT NULL,
    owner_name            TEXT,
    destination           TEXT,
    denom                 TEXT NOT NULL,        -- 'XRP' | 'IOU' | 'MPT'
    amount_drops          BIGINT,               -- XRP only; NULL for IOU/MPT
    amount_json           JSONB NOT NULL,
    finish_after          BIGINT,               -- ripple-time seconds
    cancel_after          BIGINT,               -- ripple-time seconds
    condition_present     BOOLEAN NOT NULL,
    previous_txn_id       TEXT,
    previous_txn_lgr_seq  BIGINT,
    snapshot_ledger_index BIGINT,
    fetched_at            BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS escrows_snapshot_finish_after_idx
    ON escrows_snapshot (finish_after ASC);
CREATE INDEX IF NOT EXISTS escrows_snapshot_denom_idx
    ON escrows_snapshot (denom);
CREATE INDEX IF NOT EXISTS escrows_snapshot_owner_idx
    ON escrows_snapshot (owner);

-- oracles_snapshot: per-Oracle-object rows from oracle_walker (XLS-47
-- PriceOracle). v1 seed = DIA (rP24...) — the one production provider
-- currently publishing to mainnet. Full ledger walk 2026-07-02 covered
-- ~10% of state and found only hobby providers (NexusESP32 microcontroller,
-- threexrp, ripitlabs, Ctrl Alt) — signal quality justifies curated scope
-- over XRPLWin's raw directory. If a new production provider ever needs
-- adding, drop it in named_accounts.json with category="oracle" and the
-- walker picks it up next cycle.
-- price_data_json is a pre-decoded list [{base, quote, price_raw_hex,
-- scale, price_float}] so the read layer and template do no math.
CREATE TABLE IF NOT EXISTS oracles_snapshot (
    ledger_index_hash     TEXT PRIMARY KEY,     -- Oracle object's `index`
    owner                 TEXT NOT NULL,
    owner_name            TEXT,
    document_id           BIGINT,               -- OracleDocumentID (uint32)
    provider              TEXT,                 -- decoded from hex ASCII
    uri                   TEXT,                 -- decoded, optional
    asset_class           TEXT,                 -- decoded, optional
    last_update_time      BIGINT,               -- Unix seconds (XLS-47)
    price_data_json       JSONB NOT NULL,
    pair_count            INTEGER NOT NULL,
    previous_txn_id       TEXT,
    previous_txn_lgr_seq  BIGINT,
    snapshot_ledger_index BIGINT,
    fetched_at            BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS oracles_snapshot_owner_idx
    ON oracles_snapshot (owner);
CREATE INDEX IF NOT EXISTS oracles_snapshot_last_update_idx
    ON oracles_snapshot (last_update_time DESC);

-- On-site institutional contact form submissions. The prior mailto:-only
-- CTA lost visitors on mobile (no mail app), corporate lockdowns, and
-- webmail users (21 clicks, 0 emails received May-Jun 2026). This table
-- backs the /institutional/contact form so submissions land server-side
-- regardless of the sender's mail-client posture. visitor_hash reuses
-- the same day-bucketed HMAC as page_views for optional cross-signal.
CREATE TABLE IF NOT EXISTS institutional_inquiries (
    id                 BIGSERIAL PRIMARY KEY,
    ts                 BIGINT NOT NULL,
    name               TEXT,
    email              TEXT NOT NULL,
    org                TEXT,
    best_time          TEXT,
    message            TEXT NOT NULL,
    ref_param          TEXT,
    referrer           TEXT,
    visitor_hash       TEXT,
    user_agent         TEXT,
    country            TEXT,
    email_alerted      BOOLEAN NOT NULL DEFAULT FALSE,
    turnstile_verified BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS institutional_inquiries_ts_idx
    ON institutional_inquiries (ts DESC);

-- General on-site contact form (bug reports, feedback, questions,
-- corrections). Complements institutional_inquiries (which is qualified
-- sales leads only). Same landing model: mailto: lost visitors on mobile
-- (no mail app), corporate lockdowns, and webmail-only users; the form
-- catches submissions server-side regardless of the sender's mail-client
-- posture. purpose enumerates the CTA source so click analytics + inbox
-- routing can segment by intent (bug-report, donation, general,
-- learn-feedback, verify-attestation, rwa-attestation, subprocessor-404,
-- methodology-discrepancy, data-correction, institutional-general).
CREATE TABLE IF NOT EXISTS contact_inquiries (
    id                 BIGSERIAL PRIMARY KEY,
    ts                 BIGINT NOT NULL,
    purpose            TEXT NOT NULL,
    name               TEXT,
    email              TEXT NOT NULL,
    message            TEXT NOT NULL,
    ref_param          TEXT,
    referrer           TEXT,
    visitor_hash       TEXT,
    user_agent         TEXT,
    country            TEXT,
    email_alerted      BOOLEAN NOT NULL DEFAULT FALSE,
    turnstile_verified BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS contact_inquiries_ts_idx
    ON contact_inquiries (ts DESC);
CREATE INDEX IF NOT EXISTS contact_inquiries_purpose_idx
    ON contact_inquiries (purpose);

-- Bot-drop log for /contact form (soft-drop filter, 2026-08-12).
-- One row per submission silently discarded. No payload stored — only
-- the ts, UA, and which signature fired. Lets us track campaign decay
-- and audit that the filter is doing what it says it does.
CREATE TABLE IF NOT EXISTS contact_bot_drops (
    id        BIGSERIAL PRIMARY KEY,
    ts        BIGINT NOT NULL,
    ua        TEXT,
    signature TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS contact_bot_drops_ts_idx
    ON contact_bot_drops (ts DESC);

-- NFT tables — back /nfts (Fable funnel + active/quiet + churn badge).
-- All figures counted from a cutoff ledger forward. True full-history
-- existing count lives in a separate stock table (nft_existing_snapshot);
-- the funnel flow numbers here are strictly since-cutoff. Two truths,
-- surfaced separately on the page — never blended. Cutoff configured at
-- walker start via nft_walker_state.backfill_target (immutable once set).
--
-- Per-tx append log. One row per NFT tx we observe inside the window.
-- Unique tx_hash makes ingest idempotent so re-runs (backfill overlap,
-- retry after node error) can't dupe rows. `raw` JSONB (full tx, kept
-- through v1 for re-derivation without re-fetching Clio) was dropped
-- 2026-10-26 once extraction settled: verified first that nothing in the
-- repo reads it (every SELECT/row-read against this table was grepped;
-- the only reference anywhere was the INSERT that wrote it), archived
-- the full pre-drop column to B2 first (nft_activity_archive, 9,716,760
-- rows, sha256-verified batch-by-batch + rclone cryptcheck against the
-- encrypted remote), THEN stopped writing it
-- (migrations/2026_10_26_drop_nft_activity_raw.sql) before dropping the
-- column. See that migration for the full before/after proof.
CREATE TABLE IF NOT EXISTS nft_activity (
    id              BIGSERIAL PRIMARY KEY,
    ledger_index    BIGINT       NOT NULL,
    close_time      TIMESTAMPTZ  NOT NULL,   -- ledger close_time, not ingest
    tx_hash         TEXT         NOT NULL UNIQUE,
    tx_type         TEXT         NOT NULL,   -- Mint | Burn | CreateOffer |
                                             --   AcceptOffer | CancelOffer
    nftoken_id      TEXT,                    -- null on some pre-Accept offers
    issuer          TEXT,                    -- decoded from nftoken_id
    taxon           BIGINT,                  -- decoded from nftoken_id
    buyer           TEXT,                    -- AcceptOffer only
    seller          TEXT,                    -- AcceptOffer only
    price_drops     BIGINT,                  -- XRP-denominated sales
    currency        TEXT,                    -- 'XRP' or issued-currency code
    currency_issuer TEXT,                    -- null for XRP
    is_broker       BOOLEAN                  -- AcceptOffer w/ Broker present
);
CREATE INDEX IF NOT EXISTS nft_activity_collection_time_idx
    ON nft_activity (issuer, taxon, close_time);
CREATE INDEX IF NOT EXISTS nft_activity_type_time_idx
    ON nft_activity (tx_type, close_time);
CREATE INDEX IF NOT EXISTS nft_activity_nftoken_idx
    ON nft_activity (nftoken_id);

-- Rolled-up per-collection stats. Recomputed by walker --mode rollup from
-- nft_activity. net_minted_since_cutoff (mints - burns since the cutoff
-- ledger) is a flow — NOT true existing NFT count. True stock lives in
-- nft_existing_snapshot. The name carries the truth so downstream code
-- can't misread it. Two numbers, two labels, never blended.
CREATE TABLE IF NOT EXISTS nft_collection_stats (
    issuer                    TEXT   NOT NULL,
    taxon                     BIGINT NOT NULL,
    mints_total               BIGINT NOT NULL DEFAULT 0,   -- since cutoff
    burns_total               BIGINT NOT NULL DEFAULT 0,   -- since cutoff
    net_minted_since_cutoff   BIGINT NOT NULL DEFAULT 0,   -- FLOW, not stock
    sales_30d                 BIGINT NOT NULL DEFAULT 0,
    distinct_buyers_30d       BIGINT NOT NULL DEFAULT 0,
    distinct_sellers_30d      BIGINT NOT NULL DEFAULT 0,
    last_sale_at              TIMESTAMPTZ,
    floor_bands_json          JSONB,                       -- top-5 asks snap
    churn_metrics_json        JSONB,                       -- intra-collection
    is_active                 BOOLEAN NOT NULL DEFAULT FALSE, -- buyers_30d≥5
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer, taxon)
);
CREATE INDEX IF NOT EXISTS nft_collection_stats_active_sales_idx
    ON nft_collection_stats (is_active, sales_30d DESC);

-- Walker cursor. Single row keyed by walker_name (only 'nft_activity' for
-- now, but scoped so a future --mode ledger-index or per-issuer walker
-- can share the shape). backfill_target is set once on first run and
-- must never change — mutating it retroactively would drift the cutoff
-- label. backfill_ledger walks DOWN from cursor_ledger's start toward
-- backfill_target; NULL when backfill is complete.
CREATE TABLE IF NOT EXISTS nft_walker_state (
    walker_name       TEXT PRIMARY KEY,
    cursor_ledger     BIGINT NOT NULL,   -- next ledger to ingest (forward)
    backfill_ledger   BIGINT,            -- next ledger to backfill (down)
    backfill_target   BIGINT,            -- cutoff ledger; immutable once set
    last_run_at       TIMESTAMPTZ,
    last_success_at   TIMESTAMPTZ
);

-- One-time (initially) full-state count via Clio ledger_data(NFTokenPage).
-- Refresh cadence stays MANUAL until change-rate observed for ~2 weeks —
-- verify-before-automating discipline. This is the STOCK number (true
-- existing NFTs on ledger right now), separate from the funnel FLOW.
CREATE TABLE IF NOT EXISTS nft_existing_snapshot (
    snapshot_at          TIMESTAMPTZ PRIMARY KEY,
    ledger_index         BIGINT  NOT NULL,
    total_existing_nfts  BIGINT  NOT NULL,
    total_pages_walked   BIGINT  NOT NULL,
    walk_duration_sec    INTEGER NOT NULL,
    source               TEXT    NOT NULL   -- e.g. 's2-clio.ripple.com'
);

-- Single-row page-summary cache for /nfts. Recomputed by
-- nft_activity_walker --mode summary (300s cadence). Exists so the /nfts
-- route reads ONE row by primary key (id=1) instead of running four heavy
-- aggregates (full-table COUNT + MIN/MAX, GROUP BY tx_type over ALL rows,
-- 24h/7d windows, top-issuers) over the ~2.2M-row nft_activity table on
-- every COLD render. The in-process SWR cache (_NFTS_CACHE, app.py) only
-- serves a warm gunicorn worker; a cold worker after a deploy / worker-
-- recycle / TTL boundary paid the full aggregate synchronously — sampled
-- 7.94s 2026-09-09, timed out under crawler bursts. This durable row
-- survives deploys and is shared across all workers, so the cold path is
-- a sub-ms PK lookup. Freshness ("freshest event") is derived at read time
-- from latest_close_time — NOT computed_at — so the label stays honest
-- even between summary recomputes. Pure DB rollup of nft_activity: it
-- makes no XRPL node calls, so it carries no sourcing field of its own
-- (nft_activity is own-node forward-ingest + disclosed public-Clio
-- historical backfill; the /nfts backfill banner already covers that).
CREATE TABLE IF NOT EXISTS nft_activity_summary (
    id                  SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    total_events        BIGINT      NOT NULL DEFAULT 0,
    range_start_ledger  BIGINT,
    range_end_ledger    BIGINT,
    range_start_date    DATE,
    range_end_date      DATE,
    latest_close_time   TIMESTAMPTZ,
    counts_24h          JSONB       NOT NULL DEFAULT '{}'::jsonb,
    counts_7d           JSONB       NOT NULL DEFAULT '{}'::jsonb,
    counts_all          JSONB       NOT NULL DEFAULT '{}'::jsonb,
    top_issuers         JSONB       NOT NULL DEFAULT '[]'::jsonb,
    computed_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- /tokens precomputed summary (2026-10-19); owner: scripts/tokens_summary_walker.py
CREATE TABLE IF NOT EXISTS tokens_summary (
    id                  SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    aggregates_24h      JSONB,
    aggregates_7d       JSONB,
    aggregates_all      JSONB,
    hero                JSONB,
    bucket_stats        JSONB,
    warnings_recent     JSONB,
    tier_lookup         JSONB,
    price_map           JSONB,
    label_lookup_json   TEXT,
    latest_bucket       BIGINT,
    col_hashes          JSONB       NOT NULL DEFAULT '{}'::jsonb,
    changed_at          TIMESTAMPTZ,
    computed_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Incremental all-time aggregates for nft_activity (Charlie 2026-09-26):
-- the summary walker folds in only rows with id > through_id each run, so
-- the 7.77M-row COUNT(*)/GROUP BY tx_type is never recomputed (it was
-- tripping the 25 s statement cap). Single row, id=1. Seeded once by a
-- manual full scan (statement_timeout=0); verified by
-- `nft_activity_walker.py --mode reconcile-type-rollup`.
-- Mirrored in db._NFT_ACTIVITY_TYPE_ROLLUP_DDL — change both.
CREATE TABLE IF NOT EXISTS nft_activity_type_rollup (
    id                  SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    through_id          BIGINT      NOT NULL DEFAULT 0,
    total_events        BIGINT      NOT NULL DEFAULT 0,
    counts_all          JSONB       NOT NULL DEFAULT '{}'::jsonb,
    range_start_ledger  BIGINT,
    range_end_ledger    BIGINT,
    range_start_close   TIMESTAMPTZ,
    range_end_close     TIMESTAMPTZ,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- New-accounts block (docs/NEW_ACCOUNTS_BLOCK_DESIGN_2026-09-25.md, v1
-- count-only, FORWARD-ONLY from 2026-09-26). One row per AccountRoot
-- CreatedNode seen by new_accounts_walker on our own node. `funder` is
-- kept for v2 concentration and is not surfaced in v1.
-- Mirrored in db._NEW_ACCOUNTS_DDL — change both.
CREATE TABLE IF NOT EXISTS new_accounts (
    address        TEXT PRIMARY KEY,
    funding_tx     TEXT NOT NULL,
    funder         TEXT,
    amount_drops   BIGINT,
    ledger_index   BIGINT NOT NULL,
    close_time     BIGINT NOT NULL,          -- XRPL epoch seconds
    first_seen_iso TEXT NOT NULL,
    source         TEXT NOT NULL DEFAULT 'own_node_stream'
);
CREATE INDEX IF NOT EXISTS new_accounts_close_time_idx ON new_accounts (close_time DESC);

-- Per-hour transaction-type counters populated by tx_type_bucket_handler
-- in xrpl_stream.py. Feeds the "Ledger activity" section on /network:
-- what share of on-chain activity is Payments vs DEX offers vs AMM vs
-- NFT ops vs TrustSet vs Escrow/etc. Count-only — no dollar value. The
-- data-side counterpart of the count-not-value discipline we already
-- apply on /tokens. Rolling windows (24h/7d/30d) sum hour buckets.
CREATE TABLE IF NOT EXISTS tx_type_hourly (
    tx_type      TEXT   NOT NULL,
    hour_bucket  BIGINT NOT NULL,
    count        BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tx_type, hour_bucket)
);
CREATE INDEX IF NOT EXISTS tx_type_hourly_bucket_idx
    ON tx_type_hourly (hour_bucket DESC);

-- Novelty layer for the never-blind guarantee. One row per LedgerEntryType
-- ever observed on the stream via meta.AffectedNodes; one row per
-- TransactionType ever observed. first_seen_* is set at INSERT and never
-- moved thereafter — batch buckets carry the min-ledger seen in the window
-- so a first-seen record isn't stamped up to a flush-window late.
CREATE TABLE IF NOT EXISTS ledger_entry_type_seen (
    entry_type         TEXT PRIMARY KEY,
    first_seen_ledger  BIGINT NOT NULL,
    first_seen_ts      BIGINT NOT NULL,
    last_seen_ledger   BIGINT NOT NULL,
    last_seen_ts       BIGINT NOT NULL,
    count_created      BIGINT NOT NULL DEFAULT 0,
    count_modified     BIGINT NOT NULL DEFAULT 0,
    count_deleted      BIGINT NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tx_type_seen (
    tx_type            TEXT PRIMARY KEY,
    first_seen_ledger  BIGINT NOT NULL,
    first_seen_ts      BIGINT NOT NULL,
    last_seen_ledger   BIGINT NOT NULL,
    last_seen_ts       BIGINT NOT NULL,
    count_total        BIGINT NOT NULL DEFAULT 0
);

-- Ledger-vocabulary source of truth from local rippled's server_definitions.
-- Singleton (id=1) + append-only history on hash change. Feeds the Coverage
-- Register's "defined" column in Phase 1b's three-way diff.
CREATE TABLE IF NOT EXISTS ledger_definitions (
    id             INT PRIMARY KEY DEFAULT 1,
    hash           TEXT NOT NULL,
    fetched_at     BIGINT NOT NULL,
    build_version  TEXT,
    tx_types       JSONB NOT NULL,
    entry_types    JSONB NOT NULL,
    payload        JSONB NOT NULL,
    CONSTRAINT ledger_definitions_singleton CHECK (id = 1)
);
CREATE TABLE IF NOT EXISTS ledger_definitions_history (
    id                   BIGSERIAL PRIMARY KEY,
    fetched_at           BIGINT NOT NULL,
    hash                 TEXT   NOT NULL,
    hash_prev            TEXT,
    build_version        TEXT,
    tx_types_added       JSONB,
    tx_types_removed     JSONB,
    entry_types_added    JSONB,
    entry_types_removed  JSONB,
    payload              JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS ledger_definitions_history_ts_idx
    ON ledger_definitions_history (fetched_at DESC);

-- Phase 1b Coverage Register.
--
-- coverage_labels — curated editorial mapping from a vocabulary key
-- (kind, name) to a display label + linked page. Small (~100 rows).
-- Populated once at ship via seed_coverage_labels.py so day-one doesn't
-- open with every seen type in the amber "unlabeled" state drowning the
-- genuinely interesting defined-but-unseen greys (Loan, Vault, Delegate,
-- Batch et al. awaiting first-ever XRPL sighting).
CREATE TABLE IF NOT EXISTS coverage_labels (
    kind        TEXT NOT NULL CHECK (kind IN ('tx','entry')),
    name        TEXT NOT NULL,
    label       TEXT NOT NULL,
    short_desc  TEXT NOT NULL,
    linked_page TEXT,
    updated_at  BIGINT NOT NULL,
    PRIMARY KEY (kind, name)
);

-- Escrow-lesson enforcement table. Every walker that reads from the XRPL
-- MUST have a row here; register renders UNDECLARED (its own alarm class)
-- for any walker in walker_health missing from this table. The register's
-- opening honesty concession — cold_storage's 20-account seed, the
-- credentials+PD 14-account seed, the nft_activity 2026-04-01 time cutoff
-- — surfaces as declared PARTIAL rows rather than the tool announcing
-- more coverage than it has.
--
-- updated_at is informational only, rendered as "declared: YYYY-MM-DD".
-- Never freshness-gated — a declaration has no cadence, and 2× staleness
-- makes no sense for a curation fact. Staleness comes only from
-- walker_health.last_success_at on the walker itself.
CREATE TABLE IF NOT EXISTS walker_scope_declarations (
    walker_name     TEXT PRIMARY KEY,
    declared_scope  TEXT NOT NULL,
    filter_note     TEXT NOT NULL,
    honest_partial  BOOLEAN NOT NULL,
    updated_at      BIGINT NOT NULL
);

-- Append-only history of the coverage-register state. Written by the
-- dedicated coverage_register_walker (own walker_health row), NOT by
-- request-side reads — computed-on-read gives a live view but the
-- artifact of the week nobody visited needs its own owner. Per the
-- HIGH-RISK-writer discipline codified 2026-07: named writer, watermark,
-- not an implication.
--
-- Writer appends when state differs from the most recent row OR >24h
-- has elapsed (guarantee floor so the record exists even in quiescent
-- weeks). Day-zero row seeded from the first_seen_baseline artifact.
CREATE TABLE IF NOT EXISTS coverage_register_history (
    id                    BIGSERIAL PRIMARY KEY,
    fetched_at            BIGINT NOT NULL,
    definitions_hash      TEXT NOT NULL,
    defined_tx_count      INT NOT NULL,
    defined_entry_count   INT NOT NULL,
    seen_tx_count         INT NOT NULL,
    seen_entry_count      INT NOT NULL,
    undefined_tx          JSONB NOT NULL,
    undefined_entry       JSONB NOT NULL,
    new_since_last        JSONB NOT NULL,
    stale_walkers         JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS coverage_register_history_ts_idx
    ON coverage_register_history (fetched_at DESC);

-- API v1 key issuance. One row per issued key. Full plaintext key is
-- displayed once at generation and never stored — only SHA-256(key). Lookup
-- path is SHA-256(bearer) -> key_hash unique index -> row. key_prefix is
-- the human-recognizable head of the key ("xd_live_abcd1234") shown on the
-- account page so users can identify which key is which without ever seeing
-- the full secret again. Anchored in project_xrpldashboard_api_v1_anchors.
CREATE TABLE IF NOT EXISTS api_keys (
    id                     BIGSERIAL PRIMARY KEY,
    created_at             BIGINT NOT NULL,
    email                  TEXT NOT NULL,
    key_hash               TEXT NOT NULL UNIQUE,
    key_prefix             TEXT NOT NULL,
    tier                   TEXT NOT NULL DEFAULT 'free',
    status                 TEXT NOT NULL DEFAULT 'active',
    revoked_at             BIGINT,
    stripe_customer_id     TEXT,
    stripe_subscription_id TEXT,
    last_used_at           BIGINT
);
CREATE INDEX IF NOT EXISTS api_keys_email_status_idx
    ON api_keys (email, status);
CREATE INDEX IF NOT EXISTS api_keys_hash_idx
    ON api_keys (key_hash);

-- Stripe webhook event log. Stub for the billing rollout; empty tonight.
-- stripe_event_id UNIQUE gives replay idempotency (Stripe retries deliver
-- the same event id). processed_at NULL = unprocessed, non-null = handled.
CREATE TABLE IF NOT EXISTS stripe_events (
    id              BIGSERIAL PRIMARY KEY,
    stripe_event_id TEXT NOT NULL UNIQUE,
    event_type      TEXT NOT NULL,
    payload         JSONB NOT NULL,
    processed_at    BIGINT,
    created_at      BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS stripe_events_type_idx
    ON stripe_events (event_type);
CREATE INDEX IF NOT EXISTS stripe_events_processed_idx
    ON stripe_events (processed_at NULLS FIRST);

-- Per-key per-hour request counter. Neon-backed so the count survives
-- process restarts and is authoritative across Gunicorn workers. Hour
-- bucket = unix_ts // 3600. Old rows are cheap to sweep with a periodic
-- DELETE WHERE hour_bucket < now/3600 - 168 (7d retention is plenty for
-- rate-limit purposes).
-- Per-identity per-hour request counter. Identity is EITHER a key_id
-- (keyed caller) OR an ip_hash (anonymous caller). Exactly one is
-- populated per row; the CHECK enforces the XOR. Uniqueness across
-- (identity, hour) uses COALESCE in a unique index since PostgreSQL
-- PKs can't include expressions.
-- Shape change 2026-08-30 for /check.json v0.9 metering; migration:
-- migrations/2026_08_30_api_request_counters_ip_hash.sql.
CREATE TABLE IF NOT EXISTS api_request_counters (
    id            BIGSERIAL PRIMARY KEY,
    key_id        BIGINT,
    ip_hash       TEXT,
    hour_bucket   BIGINT NOT NULL,
    request_count INT NOT NULL DEFAULT 0,
    CONSTRAINT api_request_counters_identity_xor
        CHECK ((key_id IS NULL) <> (ip_hash IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS api_request_counters_identity_hour_uniq
    ON api_request_counters (
        COALESCE(key_id, 0),
        COALESCE(ip_hash, ''),
        hour_bucket
    );
CREATE INDEX IF NOT EXISTS api_request_counters_bucket_idx
    ON api_request_counters (hour_bucket);

-- Hour-keyed rollup cache for the heavy /analytics aggregates (2026-10-29).
-- Owner: db.cached_hourly(); readers are read_page_view_stats,
-- read_country_count, read_cta_click_stats and the scan_burst_cohorts
-- min-interval guard.
--
-- Why it exists: those aggregates are full-table COUNT(DISTINCT ...) scans
-- over page_views carrying the shared UA allow-lists, 1.8-3.9s each. They
-- were recomputed on every /analytics body rebuild, and the background
-- warmer (_analytics_warmer_loop, app.py) rebuilds whenever the 60s
-- in-process body cache lapses -- so they ran whether or not anyone was
-- visiting. Owner-side pg_stat_statements over the window opening
-- 2026-10-27 03:12 ET attributed 2,423 + 710 calls to read_country_count,
-- 2,933 to the COUNT(*)/COUNT(DISTINCT visitor_hash) pair, and 1,576 +
-- 1,617 to the two scan_burst_cohorts statements -- together the largest
-- non-backup consumer on the instance.
--
-- Hour bucket = unix_ts // 3600, the same convention as
-- api_request_counters.hour_bucket above. Keeping the cache in Postgres
-- rather than in-process is the point: it is shared by every process that
-- imports this module, on any host, so none of them can trigger a
-- recompute the way a per-process in-process TTL does (the same reasoning
-- as nft_activity_summary's "durable row" note).
--
-- RATIONALE CORRECTION 2026-10-29: the commit that introduced this table
-- attributed the call volume to "gunicorn worker recycle". That was wrong
-- and is disproven -- Render logs showed 3 "Booting worker" lines and 0
-- "WORKER TIMEOUT" in 24h. The real driver was that app.py started its
-- background daemons at module scope while signed_snapshot.py does
-- `import app as _app`, so all 16 launchd entrypoints that reach app
-- transitively ran the web tier's daemons on every walker tick. Fixed by
-- the web-tier gate in app.py (_is_web_tier/_start_background_thread).
-- A durable cache is still the right shape here, for the reason above.
CREATE TABLE IF NOT EXISTS analytics_rollup_cache (
    cache_key   TEXT    PRIMARY KEY,
    hour_bucket BIGINT  NOT NULL,
    payload     JSONB   NOT NULL,
    computed_at BIGINT  NOT NULL,
    compute_ms  INTEGER
);
CREATE INDEX IF NOT EXISTS analytics_rollup_cache_hour_idx
    ON analytics_rollup_cache (hour_bucket);

-- Cold-storage per-address balance cache. Mac walker (cold_storage_walker.py)
-- fetches balances for every category=ripple address in named_accounts.json
-- every 15 min via LAN rippled and upserts here. The /cold-storage route
-- reads latest rows from this table instead of making 21 live account_info
-- RPC calls per page render. Wired 2026-09-03 to stop Ripple public-node
-- dependence + kill ~214 walker_node_fallback rows/hr for walker_name=cold_storage.
CREATE TABLE IF NOT EXISTS cold_storage_snapshot (
    address       TEXT PRIMARY KEY,
    balance_xrp   NUMERIC(20, 6) NOT NULL,
    sequence      BIGINT,
    owner_count   INTEGER,
    ledger_index  BIGINT NOT NULL,
    fetched_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    fetch_ok      BOOLEAN NOT NULL DEFAULT TRUE
);
CREATE INDEX IF NOT EXISTS cold_storage_snapshot_fetched_at_idx
    ON cold_storage_snapshot (fetched_at DESC);

-- GeoLite2 database store (2026-09-26 MaxMind daily-download-limit incident):
-- ONE gzip'd GeoLite2-City.mmdb per edition, refreshed weekly by the Mac
-- walker geoip_db_refresh_walker (or seeded by the first successful direct
-- download). Render containers boot from THIS row (geoip_state.ensure_database
-- PG-first), so a deploy costs 0 MaxMind downloads. ~30 MB gz per row.
CREATE TABLE IF NOT EXISTS geoip_db_blob (
    edition      TEXT PRIMARY KEY,
    fetched_at   TIMESTAMPTZ NOT NULL,
    sha256       TEXT NOT NULL,
    size_bytes   INTEGER NOT NULL,
    source       TEXT NOT NULL,
    blob_gz      BYTEA NOT NULL
);

-- Per-issuer AccountRoot flags snapshot. Mac walker (token_issuer_flags_
-- walker.py) enumerates DISTINCT issuers from token_volume every 30 min,
-- fetches AccountInfo(signer_lists=True) per issuer via LAN rippled, and
-- upserts rows here. The /token/<cur>/<iss> detail route reads this table
-- for its "Ledger-level capabilities" panel instead of firing one live
-- AccountInfo RPC per page render. Wired 2026-09-06 to kill ~3/day
-- walker_node_fallback rows for walker_name=token_page. Staleness: 3
-- missed 30-min cycles (>=90 min old, or row absent for a new issuer)
-- flips the page's sourcing to stale-cache and lights the banner. flags,
-- transfer_rate, regular_key, and has_signer_list are exactly the inputs
-- check_data._capability_signals() reads — snapshot shape follows.
CREATE TABLE IF NOT EXISTS token_issuer_flags_snapshot (
    issuer          TEXT PRIMARY KEY,
    flags           BIGINT NOT NULL DEFAULT 0,
    transfer_rate   BIGINT,
    regular_key     TEXT,
    has_signer_list BOOLEAN NOT NULL DEFAULT FALSE,
    domain_hex      TEXT,
    ledger_index    BIGINT NOT NULL DEFAULT 0,
    fetched_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    fetch_ok        BOOLEAN NOT NULL DEFAULT TRUE
);
CREATE INDEX IF NOT EXISTS token_issuer_flags_snapshot_fetched_at_idx
    ON token_issuer_flags_snapshot (fetched_at DESC);

-- ─────────────────────────────────────────────────────────────────────
-- REGISTRY v1 (2026-09-06 Charlie ruling) — Step 2 of the build spec:
-- schema split into issuer_facts + token_facts, with facts_completeness
-- per row. Prior design conflated per-issuer facts (Domain, AccountRoot
-- Flags, blackholed) with per-(currency, issuer) facts (display, AMM
-- membership, decoded name) into the walker's flags_snapshot table
-- and app.py's enriched loop — that conflation was the root cause of
-- the 09-06 label_lookup_json bug. Explicit split so a per-pair fact
-- update never accidentally rewrites a per-issuer one.
-- Provenance envelope (Step 3, follow-up commit) will decorate each
-- row with observed_by / observed_at / ledger_index; this DDL declares
-- shape only, backfill happens post-DDL from the walkers' existing
-- state.
-- ─────────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS issuer_facts (
    issuer               TEXT PRIMARY KEY,
    domain               TEXT,                 -- decoded from Domain hex
    domain_two_way_proof TEXT,                 -- 'pass' | 'fail' | 'unchecked'
    account_flags        BIGINT NOT NULL DEFAULT 0,
    -- NULLABLE on purpose (2026-11-29). NULL means "this property does not
    -- apply to this kind of issuer", which is the only honest value for an
    -- AMM pool: its LP supply changes on every deposit and withdrawal, so
    -- neither true nor false describes it. Was NOT NULL DEFAULT FALSE, which
    -- would have failed the first pool write outright.
    blackholed           BOOLEAN,
    -- account | amm_pool | other_protocol. AMM pseudo-accounts are
    -- protocol-created with the master key disabled and no keys BY DESIGN,
    -- which is indistinguishable from a maximally blackholed account unless
    -- you read AMMID. All 255 rows the 2026-09-06 load marked blackholed=TRUE
    -- were AMM pools -- every one, nothing else in the table.
    issuer_kind          TEXT NOT NULL DEFAULT 'account',
    default_ripple       BOOLEAN NOT NULL DEFAULT FALSE,
    transfer_rate        BIGINT,
    require_auth         BOOLEAN NOT NULL DEFAULT FALSE,
    has_signer_list      BOOLEAN NOT NULL DEFAULT FALSE,
    regular_key          TEXT,
    first_ledger_seen    BIGINT,               -- issuer age proxy
    trustline_count      INTEGER,
    facts_completeness   INTEGER NOT NULL DEFAULT 0,   -- 0-100
    observed_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    observed_ledger_idx  BIGINT,
    -- INSERT-ONLY (2026-11-29). observed_at is LAST-seen and every writer
    -- overwrites it, so "when did this row first appear" was unanswerable
    -- for the whole table. That cost a real answer on 2026-11-28: deciding
    -- whether 7 Ceres issuers were newly issued or just newly observed was
    -- only possible by diffing a hand-taken dated backup, which exists by
    -- luck and which the rolling backup does not preserve.
    -- Upserts must never touch this column.
    first_seen_at        TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS issuer_facts_domain_idx
    ON issuer_facts (domain);
CREATE INDEX IF NOT EXISTS issuer_facts_completeness_idx
    ON issuer_facts (facts_completeness DESC);

CREATE TABLE IF NOT EXISTS token_facts (
    currency_hex         TEXT NOT NULL,
    issuer               TEXT NOT NULL,
    decoded_name         TEXT,                 -- ASCII when 40-hex decodes cleanly
    decode_kind          TEXT,                 -- 'xrp'|'short'|'decoded'|'junk'
    non_standard_code    BOOLEAN NOT NULL DEFAULT FALSE,
    ticker_collision     BOOLEAN NOT NULL DEFAULT FALSE,
    ticker_collision_of  TEXT,                 -- canonical ticker name if collision
    is_lp_token          BOOLEAN NOT NULL DEFAULT FALSE,
    amm_pool_count       INTEGER NOT NULL DEFAULT 0,
    trades_30d           BIGINT NOT NULL DEFAULT 0,
    trades_90d           BIGINT NOT NULL DEFAULT 0,
    mpt_asset_class      TEXT,                 -- from MPT XLS-89 metadata
    mpt_asset_subclass   TEXT,
    facts_completeness   INTEGER NOT NULL DEFAULT 0,
    observed_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    observed_ledger_idx  BIGINT,
    -- INSERT-ONLY (2026-11-29). Same reason as issuer_facts.first_seen_at:
    -- observed_at is LAST-seen and token_facts_writer overwrites it on every
    -- upsert, so "when did we first see this token" was unanswerable for all
    -- 28,036 rows. On 2026-11-28 the only way to tell whether 7 Ceres
    -- issuers were newly ISSUED or merely newly OBSERVED was to diff the
    -- hand-taken token_facts_backup_20261128 snapshot -- which exists by
    -- luck, is not reproduced by the rolling backup, and could be dropped at
    -- any time. Backfill from that snapshot gives a FLOOR, not an exact
    -- date, and the floor is worth capturing before the snapshot is gone.
    first_seen_at        TIMESTAMPTZ,
    PRIMARY KEY (currency_hex, issuer)
);
CREATE INDEX IF NOT EXISTS token_facts_issuer_idx
    ON token_facts (issuer);
CREATE INDEX IF NOT EXISTS token_facts_trades_30d_idx
    ON token_facts (trades_30d DESC);
CREATE INDEX IF NOT EXISTS token_facts_collision_idx
    ON token_facts (ticker_collision) WHERE ticker_collision = TRUE;
CREATE INDEX IF NOT EXISTS token_facts_completeness_idx
    ON token_facts (facts_completeness DESC);

-- ─────────────────────────────────────────────────────────────────────
-- REGISTRY v1 Step 3 (2026-09-06): append-only curation history +
-- provenance envelope for every category assignment. Wikidata's
-- statements-with-references pattern: no row is ever overwritten;
-- conflicting claims coexist; the tier ladder disambiguates at render.
-- Every fact/claim/category tuple carries (subject, predicate, value,
-- observed_by, observed_at, source, prior_version_ref). The 09-06
-- spec's central principle — storage schema is a DAG of provenance,
-- not a bag of labels — depends on this table existing before any
-- curator write.
-- ─────────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS token_category_history (
    id                   BIGSERIAL PRIMARY KEY,
    currency_hex         TEXT NOT NULL,
    issuer               TEXT NOT NULL,
    category             TEXT NOT NULL,         -- taxonomy v1 value
    tier                 TEXT NOT NULL,         -- 'verified' | 'self-described' | 'curator-inferred' | 'mechanical' | 'bare'
    source               TEXT NOT NULL,         -- 'curator' | 'toml' | 'mpt-metadata' | 'form-submission' | 'mechanical' | 'third-party:<name>'
    citation_url         TEXT,                  -- primary source URL
    citation_secondary   TEXT,                  -- optional additional source
    curator_id           TEXT,                  -- who made the call (null for mechanical/toml)
    curator_authority    TEXT,                  -- 'owner' | 'contributor' | 'automated' | 'issuer_self'
    prior_row_id         BIGINT REFERENCES token_category_history(id),  -- linked-list to prior state
    superseded_by        BIGINT REFERENCES token_category_history(id),  -- forward pointer; null when current
    observed_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    observed_ledger_idx  BIGINT,
    taxonomy_version     TEXT NOT NULL DEFAULT '1.0.0',
    note                 TEXT
);
CREATE INDEX IF NOT EXISTS token_category_history_pair_idx
    ON token_category_history (currency_hex, issuer);
CREATE INDEX IF NOT EXISTS token_category_history_current_idx
    ON token_category_history (currency_hex, issuer, observed_at DESC)
    WHERE superseded_by IS NULL;
CREATE INDEX IF NOT EXISTS token_category_history_tier_idx
    ON token_category_history (tier);
CREATE INDEX IF NOT EXISTS token_category_history_source_idx
    ON token_category_history (source);
CREATE INDEX IF NOT EXISTS token_category_history_observed_at_idx
    ON token_category_history (observed_at DESC);

-- View: current category per (currency, issuer) — the not-superseded row.
CREATE OR REPLACE VIEW token_category_current AS
    SELECT DISTINCT ON (currency_hex, issuer)
        currency_hex, issuer, category, tier, source,
        citation_url, curator_id, curator_authority,
        observed_at, taxonomy_version, id AS history_id
    FROM token_category_history
    WHERE superseded_by IS NULL
    ORDER BY currency_hex, issuer, observed_at DESC;

-- ─────────────────────────────────────────────────────────────────────
-- REGISTRY v1 Step 4: curator-review queue view. Priority = impact
-- score per Spec §3.2 — token_facts trades_30d weight × log-scaled
-- holders proxy (using amm_pool_count temporarily as holders proxy
-- since we have it in token_facts already; full holders count will
-- land when trustline-count walker ships) × collision multiplier ×
-- self-submission multiplier + freshness bonus for new issuers +
-- dispute weight from the /contact table (contact_messages) + 5%
-- random long-tail sampler. Renders the row Charlie sees when he
-- sits down for 20 minutes.
-- Excludes tokens with tier IN ('verified','self-described') — those
-- are already curator-touched. Bare + curator-inferred stay in queue
-- until promoted OR explicitly moved to unlabeled.
-- ─────────────────────────────────────────────────────────────────────

CREATE OR REPLACE VIEW curator_review_queue AS
WITH current AS (
    SELECT currency_hex, issuer, category, tier
    FROM token_category_current
),
scored AS (
    SELECT
        tf.currency_hex,
        tf.issuer,
        tf.decoded_name,
        tf.trades_30d,
        tf.ticker_collision,
        tf.ticker_collision_of,
        tf.non_standard_code,
        tf.is_lp_token,
        if_t.domain,
        if_t.blackholed,
        -- Carried so /admin/token-review can render WHY there is no
        -- blackholed verdict. NULL blackholed on an AMM pool is correct but
        -- renders as an absent badge, which reads like "not blackholed";
        -- the kind makes the absence explicit.
        COALESCE(if_t.issuer_kind, 'account') AS issuer_kind,
        if_t.first_ledger_seen,
        cur.category AS current_category,
        cur.tier AS current_tier,
        -- log10-scaled volume component
        LOG(GREATEST(tf.trades_30d, 1) + 1) AS log_vol,
        -- log10-scaled amm-pool count proxy (real holder count TBD)
        LOG(GREATEST(tf.amm_pool_count, 1) + 1) AS log_holders,
        -- collision → 5x multiplier (impostor USDT/USDC/etc. jumps queue)
        CASE WHEN tf.ticker_collision THEN 5.0 ELSE 1.0 END AS collision_mult,
        -- self-submission signal: TBD in Layer 2c; placeholder 1.0
        1.0::float AS self_sub_mult,
        -- freshness: issuer <30d old + trades rising → bonus.
        -- 30d = ~2.6M ledgers (3.5s/ledger). Very rough proxy.
        CASE
            WHEN if_t.first_ledger_seen IS NOT NULL
             AND if_t.first_ledger_seen > (SELECT MAX(first_ledger_seen)::bigint - 2600000 FROM issuer_facts)
            THEN 2.0 ELSE 1.0
        END AS freshness_mult
    FROM token_facts tf
    LEFT JOIN issuer_facts if_t USING (issuer)
    LEFT JOIN current cur USING (currency_hex, issuer)
    -- Exclude already-touched tiers; keep bare + curator-inferred
    WHERE (cur.tier IS NULL OR cur.tier IN ('bare', 'curator-inferred', 'mechanical'))
      -- Exclude LP tokens from queue by default (they're structural)
      AND tf.is_lp_token = FALSE
      -- Exclude junk-hex from surface queue (they render as non_standard_code
      -- via the mechanical tier already)
      AND tf.non_standard_code = FALSE
)
SELECT
    currency_hex,
    issuer,
    decoded_name,
    trades_30d,
    ticker_collision,
    ticker_collision_of,
    domain,
    blackholed,
    current_category,
    current_tier,
    log_vol,
    log_holders,
    collision_mult,
    self_sub_mult,
    freshness_mult,
    -- Impact score: log(vol) * log(holders_proxy) * collision * self_sub * freshness
    (log_vol * log_holders * collision_mult * self_sub_mult * freshness_mult) AS impact_score,
    -- APPENDED LAST, position 17. CREATE OR REPLACE VIEW can only ADD
    -- columns at the END: every existing column must keep its name, type and
    -- ordinal. I first put this next to `blackholed` for readability, which
    -- would have aborted the replace with
    --   cannot change name of view column "current_category" to "issuer_kind"
    -- and rolled back the whole migration transaction with it.
    issuer_kind
FROM scored;

CREATE INDEX IF NOT EXISTS token_facts_ticker_collision_of_idx
    ON token_facts (ticker_collision_of)
    WHERE ticker_collision = TRUE;

-- Inferred (not-hand-curated) token categories, sourced from issuer-
-- published xrp-ledger.toml [[TOKENS]] entries. Populated by the same
-- token_issuer_flags_walker cycle: for every issuer with a valid
-- AccountRoot Domain, the walker fetches https://<domain>/.well-known/
-- xrp-ledger.toml (rate-limited, fail-open, ~1 fetch/sec, 24h cache) and
-- writes one row per (currency, issuer) with the toml-declared category.
-- Merged into label_lookup at render with category_source='toml'; the
-- visual renders inferred pulses with a dashed ring and stat rollups
-- exclude them (curator-only, per Charlie's honesty-over-coverage rule).
-- category_source discipline is load-bearing: any downstream that uses
-- label_lookup must honor the source field before implying attestation.
CREATE TABLE IF NOT EXISTS token_category_inferred (
    currency_hex     TEXT NOT NULL,
    issuer           TEXT NOT NULL,
    currency_display TEXT,
    category         TEXT,
    source           TEXT NOT NULL DEFAULT 'toml',
    source_url       TEXT,
    fetched_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (currency_hex, issuer, source)
);
CREATE INDEX IF NOT EXISTS token_category_inferred_issuer_idx
    ON token_category_inferred (issuer);
CREATE INDEX IF NOT EXISTS token_category_inferred_fetched_at_idx
    ON token_category_inferred (fetched_at DESC);

-- Rate-limit / cache-cadence hint table for the toml-fetcher. Records
-- the last time we fetched EACH issuer's toml (regardless of success).
-- Walker uses this to enforce a 24h fetch-cache per issuer + a
-- ~1/sec global rate limit. Absence of a row means "never fetched."
CREATE TABLE IF NOT EXISTS token_toml_fetch_log (
    issuer         TEXT PRIMARY KEY,
    domain         TEXT NOT NULL,
    last_fetch_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_status    TEXT,
    last_error     TEXT
);

-- Escrow-supply aggregate cache. Companion to cold_storage_snapshot: sums
-- EscrowCreate objects across the same category=ripple cohort (minus RLUSD
-- issuer) and stores one aggregate row (singleton, id=1 per rlusd_state_cache
-- pattern). Mac walker (escrow_supply_walker.py) refreshes every 15 min.
-- Kills ~52 walker_node_fallback rows/hr for walker_name=escrow_supply.
CREATE TABLE IF NOT EXISTS escrow_supply_snapshot (
    id                INTEGER PRIMARY KEY,
    total_xrp         NUMERIC(24, 6) NOT NULL,
    object_count      INTEGER NOT NULL,
    accounts_scanned  INTEGER NOT NULL,
    accounts_total    INTEGER NOT NULL,
    ledger_index      BIGINT NOT NULL,
    fetched_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (id = 1)
);

-- Legal audit trail for paid calls that were SERVED but NOT METERED
-- under the billing-pause rule (Option B, ruled 2026-09-02, re-transmitted
-- 2026-09-06). Every paused paid call = one row. Never deleted; same
-- retention posture as page_views. See triage/SOURCING_DISCLOSURE_SPEC_
-- 2026-09-06.md + memory/project_billing_pause_rule.md for the full rule
-- text. Middleware writes via db.write_unbilled_call().
--
-- Indexes: ts_utc DESC (most common query is "show me the last N unbilled
-- calls"), plus per-endpoint / per-client / per-reason for audit lookups.
-- request_id has a UNIQUE constraint — same request retried by the client
-- doesn't double-log (idempotency baked in at the storage layer, not
-- something the middleware has to remember).
CREATE TABLE IF NOT EXISTS unbilled_calls (
    id                  BIGSERIAL   PRIMARY KEY,
    ts_utc              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    endpoint            TEXT        NOT NULL,
    request_id          TEXT        NOT NULL,
    sourcing            TEXT        NOT NULL,
    billing_reason      TEXT        NOT NULL,
    client_identifier   TEXT,
    canonical_hash      TEXT        NOT NULL,
    response_bytes      INTEGER     NOT NULL,
    UNIQUE (request_id)
);
CREATE INDEX IF NOT EXISTS unbilled_calls_ts_idx        ON unbilled_calls (ts_utc DESC);
CREATE INDEX IF NOT EXISTS unbilled_calls_endpoint_idx  ON unbilled_calls (endpoint, ts_utc DESC);
CREATE INDEX IF NOT EXISTS unbilled_calls_reason_idx    ON unbilled_calls (billing_reason, ts_utc DESC);
CREATE INDEX IF NOT EXISTS unbilled_calls_client_idx    ON unbilled_calls (client_identifier, ts_utc DESC) WHERE client_identifier IS NOT NULL;

-- ─────────────────────────────────────────────────────────────────────
-- Daily /changes envelope storage (2026-09-08).
--
-- The changes_walker computes a one-line-per-change envelope per UTC day
-- by diffing signed_snapshots + unl_snapshots + registry_state day-over-
-- day. Envelope is written here rather than to disk so Render's web app
-- reads the same source of truth as the Mac walker without a git-and-
-- deploy dance on every daily write. Reads are keyed by snapshot_date;
-- most-recent scans lean on the index.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS changes_envelopes (
    snapshot_date       DATE        PRIMARY KEY,
    envelope            JSONB       NOT NULL,
    generated_at_utc    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    change_count        INTEGER     NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS changes_envelopes_date_idx ON changes_envelopes (snapshot_date DESC);

-- ─────────────────────────────────────────────────────────────────────
-- Amendment roll-call (design approved 2026-09-25 20:51 ET).
--
-- Recorder: scripts/roll_call_recorder.py, run on the Lenovo as systemd
-- unit xrpld-roll-call, subscribed to the `validations` stream on the
-- loopback ws (no new LAN port). Validators attach their amendment
-- yes-votes ONLY to validations of the VOTING ledger (index % 256 == 255,
-- the ledger before a flag ledger — rippled RCLConsensus isVotingLedger).
-- Append-only, three tables:
--   amendment_roll_call_rounds  — one row per voting ledger
--   amendment_roll_call_votes   — one row per (voting ledger, UNL validator)
--   amendment_roll_call_tallies — one row per (voting ledger, amendment)
-- Both denominators are stored (Charlie decision 2): unl_size (list size,
-- for the display "of 35") and trusted_available (rippled's TrustedVotes
-- denominator: trusted validators heard from within 24h). threshold and
-- passes follow rippled AmendmentTable.cpp verbatim:
--   threshold = max(1, trusted_available * 80 // 100)
--   passes    = yes > threshold   (yes >= threshold when trusted_available == 1)
-- The /amendments card reads these only after one full day of recording
-- (decision 3); until then Foundation VHS stays the labeled fallback.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS amendment_roll_call_rounds (
    voting_ledger_index  BIGINT      PRIMARY KEY,
    flag_ledger_index    BIGINT      NOT NULL,          -- voting_ledger_index + 1
    voting_ledger_hash   TEXT,
    signing_time_max     BIGINT,                        -- XRPL epoch seconds, latest validation seen
    observed_iso         TEXT        NOT NULL,          -- UTC ISO when the round was finalized
    unl_source           TEXT        NOT NULL,          -- e.g. vl.ripple.com
    unl_sequence         BIGINT,
    unl_size             SMALLINT    NOT NULL,          -- list size ("of 35")
    validations_seen     SMALLINT    NOT NULL,          -- UNL validators whose FULL validation we saw this round
    trusted_available    SMALLINT    NOT NULL,          -- rippled denominator (24h carry-forward)
    threshold_rippled    SMALLINT    NOT NULL,          -- rippled AmendmentSet::threshold_ (trusted*80//100)
    votes_needed         SMALLINT    NOT NULL,          -- threshold_rippled + 1 (strict '>'); the human number
    recorder_version     TEXT        NOT NULL,
    source               TEXT        NOT NULL DEFAULT 'own-node validations stream (Lenovo loopback ws)'
);
CREATE TABLE IF NOT EXISTS amendment_roll_call_votes (
    voting_ledger_index  BIGINT      NOT NULL,
    master_key           TEXT        NOT NULL,          -- base58 nH… (UNL identity)
    signing_key          TEXT,                          -- base58 n9… as seen on the wire
    signing_time         BIGINT,
    server_version       TEXT,
    amendments           TEXT[]      NOT NULL,          -- yes-votes in this validation ('{}' = yes on nothing)
    PRIMARY KEY (voting_ledger_index, master_key)
);
CREATE INDEX IF NOT EXISTS amendment_roll_call_votes_key_idx
    ON amendment_roll_call_votes (master_key, voting_ledger_index DESC);
CREATE TABLE IF NOT EXISTS amendment_roll_call_tallies (
    voting_ledger_index  BIGINT      NOT NULL,
    amendment_hash       TEXT        NOT NULL,
    yes_votes_round      SMALLINT    NOT NULL,          -- UNL yes votes in THIS round's validations only
    yes_votes_carried    SMALLINT    NOT NULL,          -- rippled rule: last vote per trusted validator, 24h carry
    passes_rippled       BOOLEAN     NOT NULL,
    PRIMARY KEY (voting_ledger_index, amendment_hash)
);
CREATE INDEX IF NOT EXISTS amendment_roll_call_tallies_hash_idx
    ON amendment_roll_call_tallies (amendment_hash, voting_ledger_index DESC);
"""


# ─────────────────────────────────────────────────────────────────────
# Configuration / availability
# ─────────────────────────────────────────────────────────────────────

def pg_url():
    """Return the DATABASE_URL value, or None if unset/blank."""
    val = os.environ.get("DATABASE_URL", "").strip()
    return val or None


def pg_available():
    """True iff DATABASE_URL is set AND psycopg is importable. Cheap to
    call from request hot paths — no network I/O, no caching needed."""
    return bool(pg_url()) and psycopg is not None


# ── pytest production-write guard (Charlie, 2026-12-05) ─────────────────
# Under pytest, a connection to a PRODUCTION database is put into
# `default_transaction_read_only = on`. Reads keep working; any INSERT,
# UPDATE, DELETE or DDL raises psycopg.errors.ReadOnlySqlTransaction.
#
# Enforced at the CONNECTION layer, by the server, because auditing test
# files does not work: on 2026-12-05 a bare `pytest -q` wrote 79 production
# rows, and one of the two culprits
# (tests/test_crawler_identity_secret_probe.py, 66 rows into
# crawler_forgery_shadow) contained no write SQL of its own -- it reached the
# table through an app code path. A grep-based allowlist would have missed
# it. Postgres refusing the write cannot be missed.
#
# DEFAULT-DENY: a URL is treated as production unless it is demonstrably not.
# Getting that backwards is the whole bug class -- an unrecognised host must
# fail closed, not open.
PYTEST_PROD_WRITE_OVERRIDE_ENV = "PYTEST_ALLOW_PROD_WRITES"

# Effectiveness is verified ONCE per process, not per connection. The check is
# a round-trip to the database, and the guard runs on every connect: paying it
# every time cost +143 ms per connection against a 367 ms baseline (+44%).
# shared_tier_verifier.resolve_tier opens one connection per token, so on a
# 89-token manifest that overhead alone added ~13 s. Tests that need to
# re-exercise the verification reset this flag explicitly.
_PYTEST_GUARD_VERIFIED = False


def running_under_pytest() -> bool:
    """True when this process is a pytest run.

    `PYTEST_CURRENT_TEST` only exists while a test is executing, so it is
    absent during collection and module import -- which is exactly when some
    modules open their connection. The sys.modules check covers that.
    """
    return "pytest" in sys.modules or bool(os.environ.get("PYTEST_CURRENT_TEST"))


def db_url_is_demonstrably_not_production(url: str) -> bool:
    """True only when `url` is provably a local or test database.

    Anything unrecognised returns False, i.e. 'treat as production'.
    """
    if not url:
        # No URL at all cannot be written to; nothing to guard.
        return True
    u = url.strip().lower()
    if u.startswith("sqlite"):
        return True
    host_is_local = (
        "@localhost" in u or "@127.0.0.1" in u or "@[::1]" in u
        or "host=localhost" in u or "host=127.0.0.1" in u
        or u.startswith("postgresql:///") or u.startswith("postgres:///")
    )
    m = re.search(r"/([^/?#]+)(?:[?#]|$)", u)
    dbname = (m.group(1) if m else "")
    name_is_test = (
        dbname.endswith("_test") or dbname.endswith("-test")
        or dbname.startswith("test_") or dbname == "test"
    )
    return bool(host_is_local or name_is_test)


class ProductionWriteGuardFailed(RuntimeError):
    """Raised when the read-only guard could not be made EFFECTIVE.

    Failing the connection is correct here. A guard that silently did not
    apply is worse than no guard, because the run looks protected.
    """


def apply_pytest_write_guard(conn, url: str = "") -> bool:
    """Make `conn` read-only when a pytest run points at production.

    Returns True if the guard is applied AND verified effective.

    SUBTLETY THAT BROKE THE FIRST VERSION (2026-12-05): `SET
    default_transaction_read_only = on` only governs transactions that START
    after it. psycopg3 opens an implicit transaction on the first execute, so
    on a non-autocommit connection the SET landed *inside* an already-open
    read-write transaction and the very next CREATE TABLE succeeded. The
    session looked guarded -- `SHOW default_transaction_read_only` returned
    `on` -- while writes still went through. Hence the commit() below, and
    hence the verification: this function now asserts `transaction_read_only`
    is actually `on` for the current transaction rather than trusting the SET.
    """
    if not running_under_pytest():
        return False
    if os.environ.get(PYTEST_PROD_WRITE_OVERRIDE_ENV) == "1":
        return False
    if db_url_is_demonstrably_not_production(url or pg_url() or ""):
        return False
    global _PYTEST_GUARD_VERIFIED
    autocommit = bool(getattr(conn, "autocommit", False))
    try:
        if autocommit:
            # psycopg3's conn.read_only emits BEGIN READ ONLY, and an
            # autocommit connection never issues BEGIN -- so it is silently
            # INEFFECTIVE here. Measured 2026-12-05: autocommit +
            # conn.read_only left transaction_read_only=off and a CREATE
            # TABLE succeeded against production. Autocommit connections must
            # use the server-side SET, which takes effect immediately because
            # each statement is its own transaction (no commit needed).
            with conn.cursor() as _cur:
                _cur.execute("SET default_transaction_read_only = on")
        else:
            # Client-side, zero extra round-trips: psycopg3 starts the next
            # transaction as BEGIN READ ONLY. Measured +10 ms vs +143 ms for
            # SET/commit/SHOW, and blocks DDL/INSERT/UPDATE/DELETE identically.
            conn.read_only = True
        if not _PYTEST_GUARD_VERIFIED:
            # Verify EFFECTIVENESS once, not just that the statement ran.
            # `transaction_read_only` reports the current transaction's real
            # state; the first guard version set the session flag inside an
            # already-open read-write transaction and writes still went
            # through while SHOW of the session setting said `on`.
            with conn.cursor() as _cur:
                _cur.execute("SHOW transaction_read_only")
                effective = (_cur.fetchone() or ["off"])[0]
            if str(effective).lower() != "on":
                raise ProductionWriteGuardFailed(
                    f"production write guard did not take effect "
                    f"(transaction_read_only={effective!r}, "
                    f"autocommit={autocommit}); refusing to hand back a "
                    f"connection that can write production during a test run"
                )
            _PYTEST_GUARD_VERIFIED = True
    except ProductionWriteGuardFailed:
        raise
    except Exception as e:  # noqa: BLE001
        raise ProductionWriteGuardFailed(
            f"could not apply the production write guard "
            f"({type(e).__name__}: {e}); refusing to hand back a connection "
            f"that may write production during a test run"
        ) from e
    return True


def _resolve_ipv4_hostaddr(url):
    """Return the URL host resolved to an IPv4 address, or None on any
    failure. Callers pass this as psycopg.connect(hostaddr=...) so libpq
    pins the TCP target to IPv4 while still using the hostname for TLS
    SNI and cert verification.

    Guards against the 2026-08-19 Render deploy loop: Neon's pooler
    returned AAAA records the outbound network couldn't route ("Network
    is unreachable" on 2600:1f16:...), and libpq stopped at the first
    address family it got. None-on-failure preserves the previous DNS
    path when IPv4 resolution isn't available."""
    import socket
    from urllib.parse import urlparse
    try:
        hostname = urlparse(url).hostname
        if not hostname:
            return None
        infos = socket.getaddrinfo(
            hostname, None, socket.AF_INET, socket.SOCK_STREAM,
        )
        if not infos:
            return None
        return infos[0][4][0]
    except Exception:
        return None


@contextmanager
def pg_connect():
    """Context-managed psycopg connection for short-lived (request-scope)
    work. Raises RuntimeError when Postgres isn't configured — callers
    should gate with pg_available() or wrap in a try/except."""
    if not pg_available():
        raise RuntimeError(
            "Postgres not configured: set DATABASE_URL and install psycopg[binary]."
        )
    # DATABASE_URL_DIRECT parity with _get_writer_conn: 2026-08-31 caught a
    # walker failing on statement_timeout error against the pooler URL.
    # _get_writer_conn honored DATABASE_URL_DIRECT, but pg_connect() did not,
    # so ANY read path (read_credentials_snapshot etc.) blew up on pool.
    _url = os.environ.get("DATABASE_URL_DIRECT", "").strip() or pg_url()
    # 2026-09-07: skip the hostaddr override for Neon's -pooler URLs.
    # The pooler routes by TLS SNI; pinning hostaddr to one resolved IPv4
    # lands on a specific pooler tenant that intermittently 'password
    # authentication failed' post-rotation (some tenants lag the
    # rotation propagation). Same DATABASE_URL used with raw
    # psycopg.connect(url) works every time. Triage:
    # triage/PG_CONNECT_POOLER_STALE_IP_2026-09-07.md. The hostaddr guard
    # from the 2026-08-19 Render deploy-loop AAAA fix stays in place for
    # non-pooler URLs, which is where the original problem was.
    _use_hostaddr = "-pooler." not in (_url or "")
    _v4 = _resolve_ipv4_hostaddr(_url) if _use_hostaddr else None
    _extra = {"hostaddr": _v4} if _v4 else {}
    conn = psycopg.connect(
        _url,
        connect_timeout=15,
        keepalives=1,
        keepalives_idle=30,
        keepalives_interval=10,
        keepalives_count=3,
        **_extra,
    )
    apply_pytest_write_guard(conn, _url)
    try:
        # Post-connect SET (not startup `options=`) — Neon's PgBouncer pooler
        # rejects statement_timeout in the startup packet ("unsupported
        # startup parameter in options"). Applied here so every request-scope
        # connection is capped without depending on server-side defaults.
        with conn.cursor() as _cur:
            _cur.execute("SET statement_timeout = '25s'")
        yield conn
    finally:
        conn.close()


# ─────────────────────────────────────────────────────────────────────
# /healthz memoized connection — see ping() below.
# ─────────────────────────────────────────────────────────────────────

_healthz_conn = None
_healthz_conn_lock = threading.Lock()


def _open_healthz_conn():
    """Open a persistent probe connection. Mirrors _get_writer_conn's
    pattern: prefer DATABASE_URL_DIRECT (Neon unpooled) so session-level
    SET statement_timeout sticks across autocommit queries; fall back to
    pooled DATABASE_URL if DIRECT is unset. Autocommit + TCP keepalives
    so a half-dead socket surfaces as an error rather than blocking.

    statement_timeout='3s' here (not walker-side 25s) — /healthz sits
    behind Render's 5s health-check ceiling. If a SELECT 1 stalls past
    3s, we'd rather surface QueryCanceled than let Render's probe time
    out and start SIGTERM-ing the worker."""
    url = os.environ.get("DATABASE_URL_DIRECT", "").strip() or pg_url()
    _v4 = _resolve_ipv4_hostaddr(url)
    _extra = {"hostaddr": _v4} if _v4 else {}
    conn = psycopg.connect(
        url,
        autocommit=True,
        connect_timeout=10,
        keepalives=1,
        keepalives_idle=30,
        keepalives_interval=10,
        keepalives_count=3,
        **_extra,
    )
    with conn.cursor() as cur:
        cur.execute("SET statement_timeout = '3s'")
    apply_pytest_write_guard(conn, url)
    return conn


def _drop_healthz_conn():
    """Close and clear the memoized healthz conn so the next ping() reopens."""
    global _healthz_conn
    try:
        if _healthz_conn is not None:
            _healthz_conn.close()
    except Exception:
        pass
    _healthz_conn = None


def ping():
    """Cheap PG round-trip for the /healthz routing probe. Raises on any
    failure (connection, auth, network) — /healthz then returns 503.

    Memoized per worker process: first probe pays TCP + SSL + auth (~200ms
    warm Neon, up to 8s if Neon compute is cold-starting); subsequent
    probes on the same worker reuse the physical socket (~1-5ms).
    Drop-and-retry on any query failure so a broken socket surfaces as
    one failed probe rather than a stuck worker.

    Prior design (fresh pg_connect() every 10s) contributed to the
    2026-08-17 + 08-19 + 08-28 Neon cold-start flap-storms: connect +
    SSL + auth against a scale-to-zero pooler routinely blew past
    Render's 5s ceiling. Refactor here + scale-to-zero OFF are belt +
    suspenders.

    Kept minimal so /healthz can answer 'can this container serve
    traffic?' without touching walker heartbeats — the 2026-08-07
    outage (project_healthz_outage_2026-08-07.md) proved that gating
    routing on walker liveness lets one stale Mac walker take the
    whole public site down."""
    global _healthz_conn
    with _healthz_conn_lock:
        try:
            if _healthz_conn is None or _healthz_conn.closed:
                _healthz_conn = _open_healthz_conn()
            with _healthz_conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
            return
        except Exception:
            _drop_healthz_conn()
        # One retry with a fresh conn — if this also fails, let it raise
        # so /healthz reports 503.
        _healthz_conn = _open_healthz_conn()
        with _healthz_conn.cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()


@contextmanager
def rpc_loop_safe_pg_connect():
    """Use ONLY when a Postgres conn MUST survive across external RPC calls
    (e.g., a walker paginating XRPL AccountTx). This is the last-resort
    connection helper.

    Preferred hierarchy (top to bottom):
      1. write_* helpers in this module (write_event, write_signer_row,
         write_signed_snapshot, ...) — go through the cached, keepalived,
         autocommit _get_writer_conn(). Use these whenever possible.
      2. pg_connect() — short-lived, request-scope. Open, run your SQL,
         exit the context. Never hold across a network call.
      3. rpc_loop_safe_pg_connect() — THIS one. Only when 1 and 2 don't fit
         because the caller genuinely needs one conn open across many RPCs
         (e.g., writing one row per XRPL page as pagination advances).

    Why this exists (invariant this helper defends):
      A plain pg_connect() held across a long RPC loop is fatal against
      Neon Postgres: the socket goes idle during the network wait, Neon's
      pooler closes it, and the eventual conn.commit() dies with
      ProtocolViolation. Bridge_signer_walker crashed hourly for 37h on
      exactly this pattern (2026-07-16 → 2026-07-17).

    Fix mechanics: autocommit=True (every row commits immediately, no
    within-run window to lose data) + TCP keepalives (Neon's pooler sees
    traffic on the socket during long RPC gaps and leaves it open).

    Callers must still gate with pg_available() or catch RuntimeError."""
    if not pg_available():
        raise RuntimeError(
            "Postgres not configured: set DATABASE_URL and install psycopg[binary]."
        )
    # DATABASE_URL_DIRECT parity — same rationale as pg_connect() above.
    # rpc_loop_safe callers (walker RPC loops) also need the direct endpoint
    # when it's set, otherwise pool-side startup-parameter rejection bites.
    _url = os.environ.get("DATABASE_URL_DIRECT", "").strip() or pg_url()
    conn = psycopg.connect(
        _url,
        autocommit=True,
        connect_timeout=10,
        keepalives=1,
        keepalives_idle=30,
        keepalives_interval=10,
        keepalives_count=3,
    )
    apply_pytest_write_guard(conn, _url)
    try:
        # Post-connect SET (not startup `options=`) — Neon's PgBouncer pooler
        # rejects statement_timeout in the startup packet. Same lesson as
        # pg_connect + _get_writer_conn (08-19 `db26af3` / `321d738`). Extends
        # the 25s cap to walker-side RPC-loop-safe writes so a pathologically
        # slow query can't wedge the walker beyond its own timeout belt.
        with conn.cursor() as _cur:
            _cur.execute("SET statement_timeout = '25s'")
        yield conn
    finally:
        try:
            conn.close()
        except Exception:
            pass


def init_schema():
    """Apply SCHEMA_DDL to the configured Postgres. Idempotent — safe to
    re-run. Run once after provisioning the DB:
        DATABASE_URL=... python3 -c 'from db import init_schema; init_schema()'
    """
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(SCHEMA_DDL)
        conn.commit()


def ensure_rwa_family_attestation_current():
    """Idempotent, targeted DB reconciliation (Charlie ruling 2026-09-23
    15:35 ET agreement probe; slug fix 2026-09-23 15:57 ET follow-up):
    rwa_family.attestation_level is a curator-maintained field that goes
    stale when a family's TOML starts passing two-way verification but
    nobody reruns the curator hand-set. Manifest is authoritative; sync
    the row on boot.

    Ondo: two-way TOML at ondo.finance passes for OUSG @ rHuiXX (both
    [[TOKENS]] and [[ISSUERS]] present). Manifest tier=verified. Bump
    rwa_family from labeled→verified AND replace the stale citation
    ("No XRPL issuer address attributed") with the real TOML URL so the
    green pill doesn't render next to a contradicting citation.

    Canonical rwa_family slug for Ondo is 'ondo' (matches
    rwa_pool_attribution.family_slug + scripts/verify_rwa_families.FAMILIES).
    NOT 'ondo_finance' — that's the rwa_supply_nav_daily / rwa_nav_sources.yaml
    namespace (a separate slug space for the on-ledger supply headline).
    The original commit (b038214) crossed the namespaces and the migration
    was a permanent no-op. See tests/test_rwa_family_attestation_migration.py.

    Guard clause is `attestation_level='labeled'` so this becomes a no-op
    after the fix takes and can never silently downgrade a manual curator
    action. Add new rows here only when a manifest→family disagreement
    is observed AND is stable enough to hard-code."""
    if not pg_available():
        return
    stmts = (
        ("UPDATE rwa_family "
         "SET attestation_level='verified', "
         "    attestation_citation="
         "'https://ondo.finance/.well-known/xrp-ledger.toml — "
         "[[TOKENS]] issuer=rHuiXXjHLpMP8ZE9sSQU5aADQVWDwv6h5p currency=OUSG "
         "AND [[ISSUERS]] address=rHuiXXjHLpMP8ZE9sSQU5aADQVWDwv6h5p; "
         "two-way TOML PASS via two_way_toml_verifier_walker (see "
         "token_category_history)', "
         "    attestation_verified_at=NOW() "
         "WHERE family_slug='ondo' "
         "  AND attestation_level='labeled'"),
    )
    with pg_connect() as conn:
        with conn.cursor() as cur:
            for s in stmts:
                cur.execute(s)
        conn.commit()


def ensure_tier_reverify_and_claim_verify_tables():
    """Idempotent, targeted schema additions (Charlie ruling 2026-09-23
    16:09 ET, items A + B — two walkers):

    A) `token_reverify_state` — per (currency_hex, issuer) state for the
       weekly/daily two-way TOML re-verify walker. Tracks last check,
       consecutive-fail streak, and downgrade decision. Downgrade only
       fires after ≥14 days of sustained failure (Charlie's grace rule:
       'a transient fetch error must never demote a real issuer').

    B) `claim_verify_samples` — per-sample audit result for the weekly
       claim-verify sampler walker. Ten public claims per run, checked
       against their primary source. Readable by jj_ro. FAIL rows page
       via a downstream monitor (walker itself just records)."""
    if not pg_available():
        return
    stmts = (
        # A — tier re-verify state
        "CREATE TABLE IF NOT EXISTS token_reverify_state ("
        " currency_hex TEXT NOT NULL,"
        " issuer TEXT NOT NULL,"
        " last_check_at TIMESTAMPTZ NOT NULL,"
        " last_ok BOOLEAN NOT NULL,"
        " last_fail_reason TEXT,"
        " first_fail_at TIMESTAMPTZ,"
        " last_fail_at TIMESTAMPTZ,"
        " downgraded_at TIMESTAMPTZ,"
        " PRIMARY KEY (currency_hex, issuer)"
        ")",
        "CREATE INDEX IF NOT EXISTS idx_token_reverify_state_last_check_at "
        "ON token_reverify_state (last_check_at DESC)",
        # B — claim-verify samples
        "CREATE TABLE IF NOT EXISTS claim_verify_samples ("
        " id BIGSERIAL PRIMARY KEY,"
        " sample_at TIMESTAMPTZ NOT NULL,"
        " claim_kind TEXT NOT NULL,"
        " claim_id TEXT NOT NULL,"
        " claim_text TEXT NOT NULL,"
        " primary_source_url TEXT NOT NULL,"
        " verdict TEXT NOT NULL,"
        " verdict_detail TEXT,"
        " check_duration_ms INT,"
        " run_id TEXT NOT NULL"
        ")",
        "CREATE INDEX IF NOT EXISTS idx_claim_verify_samples_run_id "
        "ON claim_verify_samples (run_id)",
        "CREATE INDEX IF NOT EXISTS idx_claim_verify_samples_verdict "
        "ON claim_verify_samples (verdict) WHERE verdict = 'FAIL'",
        # jj_ro grants — SELECT-only reads, mirrors the pattern used
        # by every other jj_ro-readable table.
        "GRANT SELECT ON token_reverify_state TO jj_ro",
        "GRANT SELECT ON claim_verify_samples TO jj_ro",
    )
    with pg_connect() as conn:
        with conn.cursor() as cur:
            for s in stmts:
                try:
                    cur.execute(s)
                except Exception as e:
                    # GRANT can fail if jj_ro role is absent locally;
                    # keep the schema DDL from blocking on that.
                    if "jj_ro" in s and "does not exist" in str(e).lower():
                        conn.rollback()
                        continue
                    raise
        conn.commit()


def check_page_render_env_or_fail() -> str | None:
    """Shared env guard for walkers that render pages via app.test_client()
    (homepage_summary_walker, whales_summary_walker, wallet_summary_walker,
    any future pre-rendered surface). Charlie ruling 2026-09-23 19:44 ET:
    no silent defaults.

    Returns None when the env is OK. Returns a REASON STRING when
    LIVE_STREAM_WSS_PRIMARY is unset OR equal to LIVE_STREAM_WSS_FALLBACK
    — in either case, the context processor `inject_live_stream_wss`
    resolves `live_stream_wss_own_node = False`, `_head_meta.html`'s
    URL-inject block is skipped, and every cached page body is baked
    without the relay URL. Visitors then go straight to xrplcluster,
    the amber fallback banner shows, and the sovereignty regression
    is invisible because the cache serves back its own stale output on
    every request.

    Motivating incident 2026-09-23 19:37 ET (recovered 19:45 ET):
    homepage_summary_walker had been quietly caching bodies without the
    relay URL since first ship; the sovereignty flip 2026-09-22 made
    that visible on-site once /methodology + about.html claimed the
    relay was primary. Fix was three lines to
    ~/.config/xrpldashboard/env. Guard cover the class."""
    import os as _os
    primary = _os.environ.get("LIVE_STREAM_WSS_PRIMARY", "").strip()
    fallback = _os.environ.get("LIVE_STREAM_WSS_FALLBACK", "").strip()
    if not primary:
        return "LIVE_STREAM_WSS_PRIMARY unset — refusing to render (would cache without relay URL)"
    if primary == fallback:
        return (f"LIVE_STREAM_WSS_PRIMARY == LIVE_STREAM_WSS_FALLBACK "
                f"({primary!r}) — refusing to render (would cache without relay URL)")
    return None


def ensure_token_icon_table():
    """Idempotent boot-time migration for the token_icon table.

    Charlie ruling 2026-09-23 16:29 ET (Coin emblems overnight cycle):
    each verified/self-described issuer's TOML may publish [[TOKENS]]
    with an `icon` URL. The token_icon_walker fetches, rasterizes (SVG →
    PNG), stores under a sha256-hashed filename in static/coin_emblems/,
    and records provenance here. Templates render the cached image when
    present; ticker initials otherwise. Flagged tokens (ticker_collision
    or non_standard_code) NEVER get an emblem — no row is inserted for
    them, so template fallback logic (initials + amber ring) fires."""
    if not pg_available():
        return
    stmts = (
        "CREATE TABLE IF NOT EXISTS token_icon ("
        " currency_hex TEXT NOT NULL,"
        " issuer TEXT NOT NULL,"
        " sha256 TEXT NOT NULL,"
        " source_url TEXT NOT NULL,"
        " source_mime_type TEXT,"
        " stored_path TEXT NOT NULL,"
        " width_px INT,"
        " height_px INT,"
        " source_size_bytes INT,"
        " fetched_at TIMESTAMPTZ NOT NULL,"
        " fetch_status TEXT NOT NULL,"
        " fail_reason TEXT,"
        " PRIMARY KEY (currency_hex, issuer)"
        ")",
        "CREATE INDEX IF NOT EXISTS idx_token_icon_fetched_at "
        "ON token_icon (fetched_at DESC)",
        "GRANT SELECT ON token_icon TO jj_ro",
    )
    with pg_connect() as conn:
        with conn.cursor() as cur:
            for s in stmts:
                try:
                    cur.execute(s)
                except Exception as e:
                    if "jj_ro" in s and "does not exist" in str(e).lower():
                        conn.rollback()
                        continue
                    raise
        conn.commit()


def ensure_turnstile_verified_column():
    """Idempotent, targeted migration (Charlie ruling 2026-09-23 15:28 ET):
    add `turnstile_verified BOOLEAN NOT NULL DEFAULT FALSE` to
    contact_inquiries + institutional_inquiries when missing. Ships as
    a boot-time migration because init_schema() is too heavy to run
    every restart on Neon and the full SCHEMA_DDL has other blocks that
    would rewrite. `ADD COLUMN IF NOT EXISTS` on a NOT NULL BOOLEAN
    with a DEFAULT is metadata-only on PG 11+ — no table rewrite."""
    if not pg_available():
        return
    stmts = (
        "ALTER TABLE contact_inquiries "
        "ADD COLUMN IF NOT EXISTS turnstile_verified "
        "BOOLEAN NOT NULL DEFAULT FALSE",
        "ALTER TABLE institutional_inquiries "
        "ADD COLUMN IF NOT EXISTS turnstile_verified "
        "BOOLEAN NOT NULL DEFAULT FALSE",
    )
    with pg_connect() as conn:
        with conn.cursor() as cur:
            for s in stmts:
                cur.execute(s)
        conn.commit()


def ensure_page_views_is_poll_column():
    """Idempotent boot-time migration: add `page_views.is_poll BOOLEAN`.

    Same pattern and reasoning as ensure_turnstile_verified_column: declaring
    the column in SCHEMA_DDL alone is NOT enough, because init_schema() is a
    manual one-off that nothing runs at app boot -- the gap that left
    evernorth_daily_snapshot absent from production on 2026-10-10 while every
    insert was silently swallowed. `ADD COLUMN IF NOT EXISTS` on a nullable
    BOOLEAN with no default is metadata-only, so this is safe against a large
    page_views on Neon -- no table rewrite.

    Deliberately NULLABLE with no default: pre-existing rows stay NULL rather
    than being retroactively labelled, because we are explicitly NOT
    rewriting history (Charlie, 2026-10-14). Readers test `is_poll IS NOT
    TRUE` for pageview counts and must NOT filter it for visitor counts.

    A POLL IS NOT A BOT -- this column must never feed a bot or crawler
    rule. See poll_detection.py's HARD RULE.

    Returns True when the column is present afterwards, False when PG is
    unavailable or the DDL failed. Fail-open: boot must not die on this.
    """
    if not pg_available():
        return False
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                # lock_timeout BEFORE the ALTER (Charlie, 2026-10-14 21:10).
                # ADD COLUMN takes ACCESS EXCLUSIVE, which conflicts with the
                # ACCESS SHARE that pg_dump holds for the whole 22:00 ET
                # backup. Without a timeout this ALTER would WAIT for that
                # lock -- and because PostgreSQL's lock queue is FIFO, every
                # reader arriving after it queues BEHIND it. A metadata-only
                # migration could therefore stall the entire site for the
                # length of a dump, turning a harmless column add into an
                # outage. The deploy that first runs this is as likely to
                # land in the backup window as anywhere else.
                #
                # 3s: give up fast rather than queue. Plain SET (not SET
                # LOCAL) so it applies regardless of autocommit mode; the
                # connection closes immediately after, so nothing leaks to
                # another session.
                #
                # On timeout we log and return False, and the next boot
                # retries -- the column is not urgent, but blocking readers
                # is unacceptable. `ADD COLUMN IF NOT EXISTS` makes every
                # retry idempotent, so repeated attempts are free.
                cur.execute("SET lock_timeout = '3s'")
                cur.execute(
                    "ALTER TABLE page_views "
                    "ADD COLUMN IF NOT EXISTS is_poll BOOLEAN"
                )
            conn.commit()
        return True
    except Exception as e:  # noqa: BLE001 - boot must not fail on this
        if _is_lock_timeout(e):
            # Distinct category so this is legible in the logs as "deferred,
            # will retry next boot" rather than a hard migration failure.
            _log_err("ensure_page_views_is_poll_column_lock_timeout", e)
        else:
            _log_err("ensure_page_views_is_poll_column_failed", e)
        return False


# ─────────────────────────────────────────────────────────────────────
# Worker-side: cached long-lived writer connection
# ─────────────────────────────────────────────────────────────────────

_writer_conn = None


def _get_writer_conn():
    """Lazily open / cache the worker writer connection. Returns None
    when Postgres isn't configured. On connection failure, returns None
    and clears the cache so the next call retries."""
    global _writer_conn
    if not pg_available():
        return None
    if _writer_conn is not None:
        return _writer_conn
    try:
        # Prefer DATABASE_URL_DIRECT (Neon unpooled endpoint) when set —
        # this is the long-lived cached conn, and PgBouncer transaction
        # mode rebalances server conns between client transactions.
        # Today's writes are all autocommit single-statement so it works
        # through the pooler, but adding SET LOCAL / prepared statements
        # would silently break. Falls back to DATABASE_URL if unset.
        # connect_timeout caps a single connect attempt; TCP keepalives let
        # a half-dead Neon connection surface as an error instead of
        # blocking the worker indefinitely (root cause of the 2026-05-08
        # wedge: socket sat in CLOSE_WAIT while the worker mutex parked).
        writer_url = os.environ.get("DATABASE_URL_DIRECT", "").strip() or pg_url()
        _v4 = _resolve_ipv4_hostaddr(writer_url)
        _extra = {"hostaddr": _v4} if _v4 else {}
        _writer_conn = psycopg.connect(
            writer_url,
            autocommit=True,
            connect_timeout=10,
            keepalives=1,
            keepalives_idle=30,
            keepalives_interval=10,
            keepalives_count=3,
            **_extra,
        )
        apply_pytest_write_guard(_writer_conn, writer_url)
        # Post-connect SET (not startup `options=`) — Neon's PgBouncer pooler
        # rejects statement_timeout in the startup packet. Applied here so the
        # cached writer conn is capped from first use; when DATABASE_URL_DIRECT
        # (unpooled) is set the setting sticks for the connection lifetime.
        with _writer_conn.cursor() as _cur:
            _cur.execute("SET statement_timeout = '25s'")
    except Exception as e:
        _log_err("writer_connect_failed", e)
        _writer_conn = None
    return _writer_conn


def _drop_writer_conn():
    """Force the cached writer connection to be re-opened on next use.
    Called after a write error so a stale/dead socket doesn't poison
    every subsequent call."""
    global _writer_conn
    try:
        if _writer_conn is not None:
            _writer_conn.close()
    except Exception:
        pass
    _writer_conn = None


def _writer_execute_with_retry(category, do_write):
    """Run do_write(conn) against the cached writer conn, retrying on
    transient connection errors (Neon SSL drops, server-closed-unexpectedly,
    socket EOF — all surface as psycopg.OperationalError / InterfaceError).

    Drops the cached conn between retries so attempt N+1 gets a fresh
    socket. On persistent failure or non-transient exception, logs via
    _log_err — preserving the visible-failure behavior _log_err provides.

    Silent no-op when Postgres isn't configured."""
    if psycopg is None or not pg_available():
        return
    last_exc = None
    for attempt in range(3):
        conn = _get_writer_conn()
        if conn is None:
            return
        try:
            do_write(conn)
            return
        except (psycopg.OperationalError, psycopg.InterfaceError) as e:
            last_exc = e
            _drop_writer_conn()
            if attempt < 2:
                time.sleep(0.2 * (attempt + 1))
                continue
        except Exception as e:
            _log_err(f"{category}_failed", e)
            _drop_writer_conn()
            return
    _log_err(f"{category}_failed_after_retries", last_exc)


# ─────────────────────────────────────────────────────────────────────
# Worker-side: write helpers (silent no-ops when DATABASE_URL unset)
# ─────────────────────────────────────────────────────────────────────

def log_route_status(ts, path, method, status, via, exc_type=None):
    """Fail-safe terminal-status logger (Charlie item 11, 2026-09-25).
    Writes one route_status_log row per request at the WSGI boundary,
    INDEPENDENT of the page_views classifier (no skip-lists, no GET-only,
    no UA filter) so outage-class 5xx can't hide the way /rwa's did.

    Hard rule: a logging failure must NEVER alter the response. Every path
    swallows exceptions; a dropped connection just reconnects next call.
    Silent no-op when Postgres isn't configured."""
    conn = _get_writer_conn()
    if conn is None:
        return
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO route_status_log (ts, path, method, status, via, exc_type) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (int(ts), (path or "/")[:300], (method or "?")[:16],
                 (int(status) if status is not None else None),
                 (via or "?")[:32],
                 (exc_type[:64] if exc_type else None)),
            )
    except Exception as e:
        _log_err("log_route_status_failed", e)
        _drop_writer_conn()


def write_event(
    tx_hash, ledger_index, ts, type_, from_addr, to_addr,
    amount_drops, currency, issuer, raw_json,
):
    """Mirror an events.db row to Postgres. Silent no-op when PG isn't
    configured. Errors drop the cached connection so the next call
    reconnects — never raises to the caller (worker SQLite write must
    not be blocked by a flaky Postgres)."""
    conn = _get_writer_conn()
    if conn is None:
        return
    if not isinstance(raw_json, str):
        raw_json = json.dumps(raw_json, default=str)
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO events "
                "(tx_hash, ledger_index, ts, type, from_addr, to_addr, "
                " amount_drops, currency, issuer, raw_json) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb) "
                "ON CONFLICT (tx_hash) DO NOTHING",
                (tx_hash, ledger_index, ts, type_, from_addr, to_addr,
                 amount_drops, currency, issuer, raw_json),
            )
    except Exception as e:
        _log_err("write_event_failed", e)
        _drop_writer_conn()


def upsert_token_volume(currency, issuer, hour_bucket, path_type,
                        trade_delta=1, volume_xrp_delta=0.0):
    """Increment trade_count and volume_xrp for a
    (currency, issuer, hour_bucket, path_type) bucket.

    path_type is REQUIRED and must be one of {"AMM", "CLOB", "MIXED",
    "DIRECT", "AMM_LP", "UNKNOWN"}. NULL is reserved for pre-2026-08-02
    legacy rows and is never written by this helper (past isn't taggable —
    house law: old rows stay NULL, new rows carry a stated tag).

    volume_xrp_delta defaults to 0.0 for callers that don't have a priced
    value (AMM deposit/withdraw, or Payment for a token with no XRP pool
    above the token_prices dust gate). Silent no-op when PG isn't
    configured."""
    conn = _get_writer_conn()
    if conn is None:
        return
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO token_volume "
                "(currency, issuer, hour_bucket, volume_xrp, trade_count, path_type) "
                "VALUES (%s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (currency, issuer, hour_bucket, path_type) DO UPDATE "
                "SET trade_count = token_volume.trade_count + EXCLUDED.trade_count, "
                "    volume_xrp = token_volume.volume_xrp + EXCLUDED.volume_xrp",
                (currency, issuer, hour_bucket, volume_xrp_delta, trade_delta, path_type),
            )
    except Exception as e:
        _log_err("upsert_token_volume_failed", e)
        _drop_writer_conn()


def write_ai_crawler_hit(ts, ua_class, path, status):
    """Append one row to ai_crawler_hits. Called from the request path
    in app.py; MUST be allocation-cheap and MUST NOT raise into the
    caller — any failure is rate-log-only and drops the writer conn so
    the next request tries a fresh one.

    Silent no-op when PG isn't configured (dev/local)."""
    conn = _get_writer_conn()
    if conn is None:
        return
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO ai_crawler_hits (ts, ua_class, path, status) "
                "VALUES (%s, %s, %s, %s)",
                (ts, ua_class, path, status),
            )
    except Exception as e:
        _log_err("write_ai_crawler_hit_failed", e)
        _drop_writer_conn()


def upsert_tx_type_counts(deltas):
    """Increment tx_type_hourly counters from an in-memory batch.

    `deltas` is a dict {(tx_type, hour_bucket): count}. Handler batches
    counts in RAM for 30-60s then flushes here in one round-trip using
    executemany + ON CONFLICT DO UPDATE. Silent no-op when PG isn't
    configured. Individual row failure logged via _log_err rate limiter.
    """
    if not deltas:
        return
    conn = _get_writer_conn()
    if conn is None:
        return
    rows = [(t, b, c) for (t, b), c in deltas.items() if c > 0]
    if not rows:
        return
    try:
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO tx_type_hourly (tx_type, hour_bucket, count) "
                "VALUES (%s, %s, %s) "
                "ON CONFLICT (tx_type, hour_bucket) DO UPDATE "
                "SET count = tx_type_hourly.count + EXCLUDED.count",
                rows,
            )
    except Exception as e:
        _log_err("upsert_tx_type_counts_failed", e)
        _drop_writer_conn()


def read_tx_type_counts(hours_back):
    """Return {tx_type: total_count} summed over the last `hours_back`
    hour buckets, plus (earliest_bucket, latest_bucket, distinct_buckets)
    so callers can render an honest window label.

    Returns ({}, None, None, 0) when PG isn't configured or on error —
    the caller renders the "collecting data" placeholder instead of
    silently showing zeros.
    """
    if not pg_available():
        return {}, None, None, 0
    cutoff = int(time.time() // 3600) - int(hours_back)
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT tx_type, SUM(count) FROM tx_type_hourly "
                "WHERE hour_bucket >= %s GROUP BY tx_type",
                (cutoff,),
            )
            counts = {row[0]: int(row[1] or 0) for row in cur.fetchall()}
            cur.execute(
                "SELECT MIN(hour_bucket), MAX(hour_bucket), "
                "       COUNT(DISTINCT hour_bucket) FROM tx_type_hourly "
                "WHERE hour_bucket >= %s",
                (cutoff,),
            )
            row = cur.fetchone() or (None, None, 0)
            return counts, row[0], row[1], int(row[2] or 0)
    except Exception as e:
        _log_err("read_tx_type_counts_failed", e)
        return {}, None, None, 0


def read_tx_type_first_bucket():
    """Earliest hour_bucket ever recorded in tx_type_hourly, or None.
    Used to render the honest "since [date]" label while windows have
    not fully accrued yet."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT MIN(hour_bucket) FROM tx_type_hourly")
            row = cur.fetchone()
            return row[0] if row else None
    except Exception as e:
        _log_err("read_tx_type_first_bucket_failed", e)
        return None


def upsert_ledger_entry_type_seen(deltas):
    """Batch upsert of LedgerEntryType observations.

    deltas: list[dict] each with keys
      entry_type, count_created, count_modified, count_deleted,
      min_ledger, min_ts, max_ledger, max_ts
    (min_* carries the batch's earliest observation so first_seen_* is
    stamped from the actual sighting, not the flush moment.)

    Returns list[dict] each with keys
      entry_type, was_insert (bool), first_seen_ledger
    so the caller can fire the novelty / canary logs. first_seen_* is
    NEVER moved backward on conflict — it belongs to the INSERT only.
    """
    if not pg_available() or not deltas:
        return []
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            results = []
            for d in deltas:
                cur.execute(
                    "INSERT INTO ledger_entry_type_seen "
                    "(entry_type, first_seen_ledger, first_seen_ts, "
                    " last_seen_ledger, last_seen_ts, "
                    " count_created, count_modified, count_deleted) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
                    "ON CONFLICT (entry_type) DO UPDATE SET "
                    " last_seen_ledger = GREATEST("
                    "   ledger_entry_type_seen.last_seen_ledger, EXCLUDED.last_seen_ledger), "
                    " last_seen_ts     = GREATEST("
                    "   ledger_entry_type_seen.last_seen_ts,     EXCLUDED.last_seen_ts), "
                    " count_created  = ledger_entry_type_seen.count_created  + EXCLUDED.count_created, "
                    " count_modified = ledger_entry_type_seen.count_modified + EXCLUDED.count_modified, "
                    " count_deleted  = ledger_entry_type_seen.count_deleted  + EXCLUDED.count_deleted "
                    "RETURNING (xmax = 0) AS was_insert, first_seen_ledger",
                    (d["entry_type"], d["min_ledger"], d["min_ts"],
                     d["max_ledger"], d["max_ts"],
                     int(d.get("count_created", 0)),
                     int(d.get("count_modified", 0)),
                     int(d.get("count_deleted", 0))),
                )
                row = cur.fetchone()
                results.append({
                    "entry_type": d["entry_type"],
                    "was_insert": bool(row[0]),
                    "first_seen_ledger": int(row[1]),
                })
            conn.commit()
            return results
    except Exception as e:
        _log_err("upsert_ledger_entry_type_seen_failed", e)
        return []


def upsert_tx_type_seen(deltas):
    """Batch upsert of TransactionType observations. Same contract as
    upsert_ledger_entry_type_seen — first_seen_* stamped from the batch's
    earliest sighting, never moved on conflict; returns was_insert per
    row so the caller can fire canary logic on first-appearance."""
    if not pg_available() or not deltas:
        return []
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            results = []
            for d in deltas:
                cur.execute(
                    "INSERT INTO tx_type_seen "
                    "(tx_type, first_seen_ledger, first_seen_ts, "
                    " last_seen_ledger, last_seen_ts, count_total) "
                    "VALUES (%s, %s, %s, %s, %s, %s) "
                    "ON CONFLICT (tx_type) DO UPDATE SET "
                    " last_seen_ledger = GREATEST("
                    "   tx_type_seen.last_seen_ledger, EXCLUDED.last_seen_ledger), "
                    " last_seen_ts     = GREATEST("
                    "   tx_type_seen.last_seen_ts,     EXCLUDED.last_seen_ts), "
                    " count_total = tx_type_seen.count_total + EXCLUDED.count_total "
                    "RETURNING (xmax = 0) AS was_insert, first_seen_ledger",
                    (d["tx_type"], d["min_ledger"], d["min_ts"],
                     d["max_ledger"], d["max_ts"],
                     int(d.get("count_total", 0))),
                )
                row = cur.fetchone()
                results.append({
                    "tx_type": d["tx_type"],
                    "was_insert": bool(row[0]),
                    "first_seen_ledger": int(row[1]),
                })
            conn.commit()
            return results
    except Exception as e:
        _log_err("upsert_tx_type_seen_failed", e)
        return []


def check_type_defined(kind, name):
    """Look up whether `name` is in the current ledger_definitions singleton.
    kind is "tx" or "entry".

    Returns True/False on a successful lookup, or None when the singleton
    is unreachable or empty at check time — which the caller must render
    as `!!! CANARY CHECK UNAVAILABLE`, distinct from a false positive.
    Neither cry-wolf on the loudest alarm nor silently skip.
    """
    if not pg_available():
        return None
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            col = "tx_types" if kind == "tx" else "entry_types"
            cur.execute(
                f"SELECT {col} ? %s FROM ledger_definitions WHERE id = 1",
                (name,),
            )
            row = cur.fetchone()
            if not row:
                # Singleton missing — Phase 0 walker hasn't run since a
                # DB wipe. Distinct from "type genuinely absent from vocab."
                return None
            return bool(row[0])
    except Exception as e:
        _log_err("check_type_defined_failed", e)
        return None


def read_ledger_definitions():
    """Return the current ledger_definitions singleton as a dict, or None.
    Consumed by the Coverage Register (Phase 1b) as the authoritative
    "what the node knows" column of the three-way diff."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT hash, fetched_at, build_version, tx_types, "
                "entry_types, payload FROM ledger_definitions WHERE id = 1"
            )
            row = cur.fetchone()
            if not row:
                return None
            return {
                "hash": row[0],
                "fetched_at": row[1],
                "build_version": row[2],
                "tx_types": row[3],
                "entry_types": row[4],
                "payload": row[5],
            }
    except Exception as e:
        _log_err("read_ledger_definitions_failed", e)
        return None


def write_ledger_definitions(hash_val, fetched_at, build_version,
                             tx_types, entry_types, payload):
    """Upsert the ledger_definitions singleton. If hash_val differs from
    the previous row, append a delta row to ledger_definitions_history
    with the full payload for forensic recovery of field-level changes
    that don't show up in add/remove sets.

    Returns dict:
      {"changed": bool, "hash_prev": str|None,
       "tx_types_added": [str], "tx_types_removed": [str],
       "entry_types_added": [str], "entry_types_removed": [str]}
    Caller uses this to loud-log the change (with a distinct louder tag
    for removals, per operator note — removals mean node downgrade or
    something genuinely wrong)."""
    if not pg_available():
        return {"changed": False, "hash_prev": None,
                "tx_types_added": [], "tx_types_removed": [],
                "entry_types_added": [], "entry_types_removed": []}
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT hash, tx_types, entry_types "
                "FROM ledger_definitions WHERE id = 1"
            )
            prev = cur.fetchone()
            prev_hash = prev[0] if prev else None
            prev_tx = set((prev[1] or {}).keys()) if prev else set()
            prev_entry = set((prev[2] or {}).keys()) if prev else set()
            new_tx = set(tx_types.keys())
            new_entry = set(entry_types.keys())

            changed = (prev_hash != hash_val)
            tx_added = sorted(new_tx - prev_tx)
            tx_removed = sorted(prev_tx - new_tx)
            entry_added = sorted(new_entry - prev_entry)
            entry_removed = sorted(prev_entry - new_entry)

            payload_json = json.dumps(payload)
            tx_types_json = json.dumps(tx_types)
            entry_types_json = json.dumps(entry_types)

            cur.execute(
                "INSERT INTO ledger_definitions "
                "(id, hash, fetched_at, build_version, tx_types, "
                " entry_types, payload) "
                "VALUES (1, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb) "
                "ON CONFLICT (id) DO UPDATE SET "
                " hash          = EXCLUDED.hash, "
                " fetched_at    = EXCLUDED.fetched_at, "
                " build_version = EXCLUDED.build_version, "
                " tx_types      = EXCLUDED.tx_types, "
                " entry_types   = EXCLUDED.entry_types, "
                " payload       = EXCLUDED.payload",
                (hash_val, fetched_at, build_version,
                 tx_types_json, entry_types_json, payload_json),
            )
            if changed:
                cur.execute(
                    "INSERT INTO ledger_definitions_history "
                    "(fetched_at, hash, hash_prev, build_version, "
                    " tx_types_added, tx_types_removed, "
                    " entry_types_added, entry_types_removed, payload) "
                    "VALUES (%s, %s, %s, %s, "
                    "        %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb, "
                    "        %s::jsonb)",
                    (fetched_at, hash_val, prev_hash, build_version,
                     json.dumps(tx_added), json.dumps(tx_removed),
                     json.dumps(entry_added), json.dumps(entry_removed),
                     payload_json),
                )
            conn.commit()
            return {
                "changed": changed,
                "hash_prev": prev_hash,
                "tx_types_added": tx_added,
                "tx_types_removed": tx_removed,
                "entry_types_added": entry_added,
                "entry_types_removed": entry_removed,
            }
    except Exception as e:
        _log_err("write_ledger_definitions_failed", e)
        return {"changed": False, "hash_prev": None,
                "tx_types_added": [], "tx_types_removed": [],
                "entry_types_added": [], "entry_types_removed": []}


# ─────────────────────────────────────────────────────────────────────
# Phase 1b Coverage Register helpers
# ─────────────────────────────────────────────────────────────────────


def read_walker_scope_declarations():
    """Return {walker_name: dict} of every declared scope. Consumed by the
    Coverage Register to render PARTIAL badges and by the walker itself to
    flag walker_health rows lacking a declaration (UNDECLARED — its own
    alarm class, discharges the escrow-lesson obligation)."""
    if not pg_available():
        return {}
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT walker_name, declared_scope, filter_note, "
                "honest_partial, updated_at "
                "FROM walker_scope_declarations"
            )
            return {
                row[0]: {
                    "walker_name": row[0],
                    "declared_scope": row[1],
                    "filter_note": row[2],
                    "honest_partial": bool(row[3]),
                    "updated_at": int(row[4]),
                }
                for row in cur.fetchall()
            }
    except Exception as e:
        _log_err("read_walker_scope_declarations_failed", e)
        return {}


def upsert_walker_scope_declaration(walker_name, declared_scope,
                                    filter_note, honest_partial):
    """Seed / update a single walker's declared scope. `updated_at` is
    stamped from time.time() at write; rendered informationally on the
    register, never freshness-gated."""
    if not pg_available():
        return False
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO walker_scope_declarations "
                "(walker_name, declared_scope, filter_note, honest_partial, updated_at) "
                "VALUES (%s, %s, %s, %s, %s) "
                "ON CONFLICT (walker_name) DO UPDATE SET "
                " declared_scope = EXCLUDED.declared_scope, "
                " filter_note    = EXCLUDED.filter_note, "
                " honest_partial = EXCLUDED.honest_partial, "
                " updated_at     = EXCLUDED.updated_at",
                (walker_name, declared_scope, filter_note,
                 bool(honest_partial), int(time.time())),
            )
            conn.commit()
            return True
    except Exception as e:
        _log_err("upsert_walker_scope_declaration_failed", e)
        return False


# 2026-10-08 (Charlie, audit): /coverage linked "AccountRoot" to /wallet,
# which has no index route (only /wallet/<address>) and 404s. The seed now
# points at /check (address lookup); this read-side remap fixes rows seeded before that so the
# live page is right on deploy without a DB write. Re-running
# seed_coverage_labels.py makes the remap a no-op.
_COVERAGE_LINK_REMAP = {"/wallet": "/check"}


def read_coverage_labels():
    """Return {(kind, name): dict} of curated display labels."""
    if not pg_available():
        return {}
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT kind, name, label, short_desc, linked_page, updated_at "
                "FROM coverage_labels"
            )
            return {
                (row[0], row[1]): {
                    "kind": row[0],
                    "name": row[1],
                    "label": row[2],
                    "short_desc": row[3],
                    "linked_page": _COVERAGE_LINK_REMAP.get(row[4], row[4]),
                    "updated_at": int(row[5]),
                }
                for row in cur.fetchall()
            }
    except Exception as e:
        _log_err("read_coverage_labels_failed", e)
        return {}


def upsert_coverage_label(kind, name, label, short_desc, linked_page=None):
    """Seed / update a curated (kind, name) label. Idempotent."""
    if not pg_available():
        return False
    if kind not in ("tx", "entry"):
        raise ValueError(f"kind must be 'tx' or 'entry', got {kind!r}")
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO coverage_labels "
                "(kind, name, label, short_desc, linked_page, updated_at) "
                "VALUES (%s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (kind, name) DO UPDATE SET "
                " label       = EXCLUDED.label, "
                " short_desc  = EXCLUDED.short_desc, "
                " linked_page = EXCLUDED.linked_page, "
                " updated_at  = EXCLUDED.updated_at",
                (kind, name, label, short_desc, linked_page, int(time.time())),
            )
            conn.commit()
            return True
    except Exception as e:
        _log_err("upsert_coverage_label_failed", e)
        return False


_STALE_MULTIPLE = 3
_STALE_FLOOR_SECONDS = 1800


def compute_walker_staleness(cadence_seconds, last_success_ts, now_ts,
                             walker_name=None):
    """Read-time derived STALE state for a walker_health row.

    Pure arithmetic — no I/O, no writers, no new tables. Called on every
    /coverage render. Opt-in via declared cadence: walkers without
    cadence_seconds never STALE (event-triggered / manual / paused).

    Threshold: max(cadence × 3, 30 min). N=3 covers scheduler jitter +
    one failed-and-retried cycle + margin. 30-min floor prevents
    short-cadence walkers from false-STALE during slow deploys.

    Cross-exam verdict 2026-08-06 (project_walker_liveness_cross_exam
    _2026-08-06.md answer #1, #2, #6). Would have caught Patient A
    (ledger_definitions, macOS 26 LNP block) and Patient B (rank_amms,
    --reset hardcoded) at their observed stale ages.
    """
    # UNSCHEDULED class (owner ruling 2026-11-02). `cadence_seconds IS NULL`
    # returning is_stale=False is deliberate for event-triggered and manual
    # jobs -- but it also meant a walker with no schedule could rot forever
    # while this function reported it healthy. That is exactly the state the
    # five retired names sat in (last runs Sept/Oct, nothing loaded, never
    # once flagged). is_stale stays False, because "stale" needs a schedule
    # to be late against and inventing a threshold for unscheduled work
    # would be a fabricated claim. Instead the condition is now NAMED, so
    # /coverage can render UNSCHEDULED as its own class instead of green.
    #
    # Paused walkers are exempt by owner requirement: paused_walkers.py is
    # the authoritative pause declaration and escrow_supply_walker must not
    # start alarming. Import is local + best-effort so this stays a pure
    # read-time helper that cannot be broken by an import cycle.
    paused = False
    if walker_name:
        try:
            import paused_walkers
            paused = paused_walkers.is_paused(walker_name)
        except Exception:  # noqa: BLE001 -- never let the guard break the read
            paused = False

    if not cadence_seconds:
        return {"is_stale": False, "stale_seconds": None,
                "stale_threshold": None,
                "no_cadence": True,
                "unscheduled": not paused,
                "paused": paused}
    threshold = max(_STALE_MULTIPLE * int(cadence_seconds),
                    _STALE_FLOOR_SECONDS)
    if last_success_ts is None:
        return {"is_stale": not paused, "stale_seconds": None,
                "stale_threshold": threshold,
                "no_cadence": False, "unscheduled": False,
                "paused": paused}
    stale_seconds = now_ts - last_success_ts
    return {"is_stale": (stale_seconds > threshold) and not paused,
            "stale_seconds": stale_seconds,
            "stale_threshold": threshold,
            "no_cadence": False, "unscheduled": False,
            "paused": paused}


def read_coverage_register_state():
    """Compute the three-way diff on read from Phase 0 (vocabulary),
    Phase 1a (seen tables), coverage_labels, walker_scope_declarations,
    and walker_health.

    Returns dict:
      {
        "definitions": {hash, build_version, fetched_at,
                        defined_tx_names, defined_entry_names},
        "seen_tx":     [{name, first_seen_ledger, last_seen_ledger,
                         last_seen_ts, count_total, label?, short_desc?,
                         linked_page?}, ...],
        "seen_entry":  [{name, ..., count_created, count_modified,
                         count_deleted, label?, ...}, ...],
        "defined_but_unseen_tx":    [name, ...],
        "defined_but_unseen_entry": [name, ...],
        "seen_but_undefined_tx":    [name, ...],  # SCREAM state
        "seen_but_undefined_entry": [name, ...],
        "unlabeled_tx":             [name, ...],  # amber curation-debt
        "unlabeled_entry":          [name, ...],
        "walker_scopes":            {walker_name: {...}},
        "walker_health":            {walker_name: {ok, last_success_at,
                                                   cadence_seconds,
                                                   is_stale, undeclared}},
      }

    Returns None if PG unreachable — caller should render "REGISTER
    UNAVAILABLE" as the honest degrade state.
    """
    if not pg_available():
        return None
    try:
        defs = read_ledger_definitions()
        if defs is None:
            return None
        defined_tx = set((defs.get("tx_types") or {}).keys())
        defined_entry = set((defs.get("entry_types") or {}).keys())

        labels = read_coverage_labels()
        scopes = read_walker_scope_declarations()

        with pg_connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT tx_type, first_seen_ledger, first_seen_ts, "
                "last_seen_ledger, last_seen_ts, count_total "
                "FROM tx_type_seen ORDER BY tx_type"
            )
            seen_tx_rows = cur.fetchall()

            cur.execute(
                "SELECT entry_type, first_seen_ledger, first_seen_ts, "
                "last_seen_ledger, last_seen_ts, "
                "count_created, count_modified, count_deleted "
                "FROM ledger_entry_type_seen ORDER BY entry_type"
            )
            seen_entry_rows = cur.fetchall()

            cur.execute(
                "SELECT walker_name, last_run_ok, last_success_at, "
                "cadence_seconds, consecutive_failures "
                "FROM walker_health"
            )
            wh_rows = cur.fetchall()

        seen_tx_names = {r[0] for r in seen_tx_rows}
        seen_entry_names = {r[0] for r in seen_entry_rows}

        def _tx_row(r):
            name = r[0]
            lab = labels.get(("tx", name))
            return {
                "name": name,
                "first_seen_ledger": int(r[1]),
                "first_seen_ts": int(r[2]),
                "last_seen_ledger": int(r[3]),
                "last_seen_ts": int(r[4]),
                "count_total": int(r[5]),
                "label": lab["label"] if lab else None,
                "short_desc": lab["short_desc"] if lab else None,
                "linked_page": lab["linked_page"] if lab else None,
                "labeled": lab is not None,
                "defined": name in defined_tx,
            }

        def _entry_row(r):
            name = r[0]
            lab = labels.get(("entry", name))
            return {
                "name": name,
                "first_seen_ledger": int(r[1]),
                "first_seen_ts": int(r[2]),
                "last_seen_ledger": int(r[3]),
                "last_seen_ts": int(r[4]),
                "count_created": int(r[5]),
                "count_modified": int(r[6]),
                "count_deleted": int(r[7]),
                "label": lab["label"] if lab else None,
                "short_desc": lab["short_desc"] if lab else None,
                "linked_page": lab["linked_page"] if lab else None,
                "labeled": lab is not None,
                "defined": name in defined_entry,
            }

        seen_tx = [_tx_row(r) for r in seen_tx_rows]
        seen_entry = [_entry_row(r) for r in seen_entry_rows]

        now = int(time.time())
        wh = {}
        for r in wh_rows:
            wname = r[0]
            last_success = r[2]
            cadence = r[3]
            last_success_ts = (
                int(last_success.timestamp()) if last_success else None
            )
            # walker_name is passed so the paused exemption can fire; the
            # returned no_cadence / unscheduled / paused keys land in the row
            # below via **staleness, so /coverage gets the UNSCHEDULED class
            # without any further plumbing.
            staleness = compute_walker_staleness(
                cadence_seconds=int(cadence) if cadence else None,
                last_success_ts=last_success_ts,
                now_ts=now,
                walker_name=wname,
            )
            wh[wname] = {
                "walker_name": wname,
                "last_run_ok": bool(r[1]),
                "last_success_ts": last_success_ts,
                "cadence_seconds": int(cadence) if cadence else None,
                "consecutive_failures": int(r[4]),
                **staleness,
                "undeclared": wname not in scopes,
            }

        # Flat lookup maps so the template can resolve labels for
        # defined-but-unseen rows without re-scanning seen_tx / seen_entry.
        labels_tx = {
            name: {
                "label": lab["label"],
                "short_desc": lab["short_desc"],
                "linked_page": lab["linked_page"],
            }
            for (k, name), lab in labels.items() if k == "tx"
        }
        labels_entry = {
            name: {
                "label": lab["label"],
                "short_desc": lab["short_desc"],
                "linked_page": lab["linked_page"],
            }
            for (k, name), lab in labels.items() if k == "entry"
        }

        return {
            "definitions": {
                "hash": defs.get("hash"),
                "build_version": defs.get("build_version"),
                "fetched_at": defs.get("fetched_at"),
                "defined_tx_names": sorted(defined_tx),
                "defined_entry_names": sorted(defined_entry),
                "defined_tx_count": len(defined_tx),
                "defined_entry_count": len(defined_entry),
            },
            "seen_tx": seen_tx,
            "seen_entry": seen_entry,
            "defined_but_unseen_tx": sorted(defined_tx - seen_tx_names),
            "defined_but_unseen_entry": sorted(defined_entry - seen_entry_names),
            "seen_but_undefined_tx": sorted(seen_tx_names - defined_tx),
            "seen_but_undefined_entry": sorted(seen_entry_names - defined_entry),
            "unlabeled_tx": [
                r["name"] for r in seen_tx if not r["labeled"]
            ],
            "unlabeled_entry": [
                r["name"] for r in seen_entry if not r["labeled"]
            ],
            "labels_tx": labels_tx,
            "labels_entry": labels_entry,
            "walker_scopes": scopes,
            "walker_health": wh,
        }
    except Exception as e:
        _log_err("read_coverage_register_state_failed", e)
        return None


def append_coverage_register_history(state, min_interval_seconds=86400):
    """Append a snapshot row iff state differs from the most recent row
    OR min_interval_seconds elapsed since last row (guarantee floor for
    the record artifact in quiescent weeks). Called only by
    coverage_register_walker — no request-side writers.

    Returns dict: {"appended": bool, "reason": str}."""
    if not pg_available() or state is None:
        return {"appended": False, "reason": "unavailable"}
    now = int(time.time())
    payload = {
        "definitions_hash": state["definitions"]["hash"],
        "defined_tx_count": state["definitions"]["defined_tx_count"],
        "defined_entry_count": state["definitions"]["defined_entry_count"],
        "seen_tx_count": len(state["seen_tx"]),
        "seen_entry_count": len(state["seen_entry"]),
        "undefined_tx": state["seen_but_undefined_tx"],
        "undefined_entry": state["seen_but_undefined_entry"],
        "stale_walkers": sorted(
            w for w, h in state["walker_health"].items() if h["is_stale"]
        ),
    }
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT fetched_at, definitions_hash, defined_tx_count, "
                "defined_entry_count, seen_tx_count, seen_entry_count, "
                "undefined_tx, undefined_entry, stale_walkers "
                "FROM coverage_register_history "
                "ORDER BY fetched_at DESC LIMIT 1"
            )
            prev = cur.fetchone()

            new_since_last = []
            if prev is None:
                reason = "seed"
                new_since_last = sorted(
                    [f"tx:{r['name']}" for r in state["seen_tx"]]
                    + [f"entry:{r['name']}" for r in state["seen_entry"]]
                )
            else:
                prev_state = {
                    "definitions_hash": prev[1],
                    "defined_tx_count": int(prev[2]),
                    "defined_entry_count": int(prev[3]),
                    "seen_tx_count": int(prev[4]),
                    "seen_entry_count": int(prev[5]),
                    "undefined_tx": list(prev[6] or []),
                    "undefined_entry": list(prev[7] or []),
                    "stale_walkers": list(prev[8] or []),
                }
                differs = any(
                    payload[k] != prev_state[k] for k in prev_state
                )
                elapsed = now - int(prev[0])
                if differs:
                    reason = "state_changed"
                    prev_tx_count = prev_state["seen_tx_count"]
                    prev_entry_count = prev_state["seen_entry_count"]
                    if (payload["seen_tx_count"] > prev_tx_count
                            or payload["seen_entry_count"] > prev_entry_count):
                        new_since_last = [
                            f"tx_delta:+{payload['seen_tx_count']-prev_tx_count}",
                            f"entry_delta:+{payload['seen_entry_count']-prev_entry_count}",
                        ]
                elif elapsed >= min_interval_seconds:
                    reason = "24h_floor"
                else:
                    return {"appended": False, "reason": "no_change"}

            cur.execute(
                "INSERT INTO coverage_register_history "
                "(fetched_at, definitions_hash, defined_tx_count, "
                " defined_entry_count, seen_tx_count, seen_entry_count, "
                " undefined_tx, undefined_entry, new_since_last, "
                " stale_walkers) "
                "VALUES (%s, %s, %s, %s, %s, %s, "
                "        %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb)",
                (now,
                 payload["definitions_hash"],
                 payload["defined_tx_count"],
                 payload["defined_entry_count"],
                 payload["seen_tx_count"],
                 payload["seen_entry_count"],
                 json.dumps(payload["undefined_tx"]),
                 json.dumps(payload["undefined_entry"]),
                 json.dumps(new_since_last),
                 json.dumps(payload["stale_walkers"])),
            )
            conn.commit()
            return {"appended": True, "reason": reason}
    except Exception as e:
        _log_err("append_coverage_register_history_failed", e)
        return {"appended": False, "reason": f"exception:{type(e).__name__}"}


def write_amm_pool_event(ts, amm_account, event_type, magnitude_xrp_drops=None):
    """Append a row to the amm_pool_events ring buffer in Postgres.
    Silent no-op when PG isn't configured."""
    conn = _get_writer_conn()
    if conn is None:
        return
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO amm_pool_events "
                "(ts, amm_account, event_type, magnitude_xrp_drops) "
                "VALUES (%s, %s, %s, %s)",
                (ts, amm_account, event_type, magnitude_xrp_drops),
            )
    except Exception as e:
        _log_err("write_amm_pool_event_failed", e)
        _drop_writer_conn()


def write_heartbeat(worker, txns_seen=None, last_ledger=None, extra=None):
    """Stamp a heartbeat row for `worker` (e.g. 'xrpl_stream'). Used by
    Flask /health on Render to verify the Mac-hosted worker is alive,
    since file-mtime liveness checks don't cross machines."""
    conn = _get_writer_conn()
    if conn is None:
        return
    # FD-count telemetry — surfaces the FD curve per worker so a leak (steady
    # climb) is legible in walker_health at a glance vs. a spike (one-time
    # jump). Diagnostic added after BetterStack alert 2026-07-26 (xrpl_stream
    # hit macOS's 256-FD default and crashed). listdir('/dev/fd') is the
    # macOS-portable /proc/self/fd equivalent; best-effort, never raises.
    try:
        import resource
        fd_count = len(os.listdir("/dev/fd"))
        fd_soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        extra = dict(extra) if extra else {}
        extra["fd_count"] = fd_count
        extra["fd_soft"] = fd_soft
    except Exception:
        pass
    extra_json = json.dumps(extra, default=str) if extra is not None else None
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO worker_heartbeat "
                "(worker, ts, txns_seen, last_ledger, extra) "
                "VALUES (%s, %s, %s, %s, %s::jsonb) "
                "ON CONFLICT (worker) DO UPDATE SET "
                "  ts = EXCLUDED.ts, "
                "  txns_seen = EXCLUDED.txns_seen, "
                "  last_ledger = EXCLUDED.last_ledger, "
                "  extra = EXCLUDED.extra",
                (worker, int(time.time()), txns_seen, last_ledger, extra_json),
            )
    except Exception as e:
        _log_err(f"write_heartbeat_failed[{worker}]", e)
        _drop_writer_conn()


def read_heartbeat(worker):
    """Return dict {ts, txns_seen, last_ledger, extra} for `worker`,
    or None if missing / Postgres unavailable. Best-effort: never raises."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT ts, txns_seen, last_ledger, extra "
                    "FROM worker_heartbeat WHERE worker = %s",
                    (worker,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                return {
                    "ts": int(row[0]),
                    "txns_seen": row[1],
                    "last_ledger": row[2],
                    "extra": row[3],
                }
    except Exception:
        return None


def read_heartbeat_prefix(prefix):
    """Return the freshest heartbeat row whose worker key starts with `prefix`,
    in the same shape as read_heartbeat. Host-tagged keys (xrpl_stream:mac,
    future :render) need this — a literal-key read picks up whichever orphan
    row was last written under the bare key and silently goes stale forever
    after the writer is renamed."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT ts, txns_seen, last_ledger, extra "
                    "FROM worker_heartbeat WHERE worker LIKE %s "
                    "ORDER BY ts DESC LIMIT 1",
                    (prefix + "%",),
                )
                row = cur.fetchone()
                if not row:
                    return None
                return {
                    "ts": int(row[0]),
                    "txns_seen": row[1],
                    "last_ledger": row[2],
                    "extra": row[3],
                }
    except Exception:
        return None


# One VALUES group for the amm_ranked_pools upsert. Must stay in step with
# the column list and the two ::jsonb casts in replace_amm_ranked_pools.
_AMM_ROW_PLACEHOLDER = (
    "(%s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s, %s, %s)"
)
# Rows per INSERT statement. 30k pools => ~31 statements instead of 30k.
_AMM_UPSERT_CHUNK = 1000


def replace_amm_ranked_pools(rows):
    """Upsert `rows` into amm_ranked_pools, then drop whatever vanished.

    Replaces an earlier DELETE-everything + insert-every-row rebuild
    (2026-10-09). That pattern cost 2.047 BILLION inserts and 2.047 billion
    deletes against a 30k-row table, and `cur.executemany` issued one
    statement per row — 152,523,005 INSERT executions in pg_stat_statements,
    plus the dead tuples and WAL from rewriting every row every cycle.

    Same observable result as before:
      * every pool in `rows` is present with the new `snapshot_ts`;
      * any pool NOT in `rows` is gone;
      * readers filtering on MAX(snapshot_ts) see exactly the new set;
      * the whole thing is one transaction, so /pools readers stay on the
        prior snapshot until COMMIT and never observe a partial table.

    Differences that are deliberate:
      * `id` is no longer reassigned on every cycle — an unchanged pool
        keeps its row and its id. Nothing reads `id`.
      * a row with no `amm_account` is skipped, not inserted. ON CONFLICT
        matches on amm_account and SQL NULL never equals itself, so such a
        row would duplicate on every run forever. The live table has 0 of
        them; the count is returned so a regression is visible.

    `rows` is the in-memory ranked list (same shape as amm_ranked.json).
    Empty input is treated as "skip" rather than "wipe" — it's almost always
    a bug to push 0 pools to prod.
    """
    if not rows:
        return None
    conn = _get_writer_conn()
    if conn is None:
        raise WriterConnUnavailable("replace_amm_ranked_pools: _get_writer_conn returned None")
    snapshot_ts = int(time.time())
    # Dedupe on the natural key, last occurrence wins: two VALUES groups with
    # the same amm_account in one statement would raise "ON CONFLICT DO UPDATE
    # command cannot affect row a second time".
    by_account = {}
    skipped_no_account = 0
    for _r in rows:
        _acct = _r.get("amm_account")
        if not _acct:
            skipped_no_account += 1
            continue
        by_account[_acct] = _r
    if not by_account:
        return {"upserted": 0, "deleted": 0,
                "skipped_no_account": skipped_no_account}
    payload = [
        (
            r.get("amm_account"),
            r.get("pair") or "?",
            r.get("fee_pct"),
            r.get("fee_raw"),
            r.get("amount_a"),
            r.get("amount_b"),
            json.dumps(r.get("asset_a"), default=str) if r.get("asset_a") is not None else None,
            json.dumps(r.get("asset_b"), default=str) if r.get("asset_b") is not None else None,
            r.get("tvl_usd"),
            r.get("tvl_status"),
            r.get("kind"),
            r.get("lp_token_value"),
            snapshot_ts,
        )
        for r in by_account.values()
    ]
    deleted = 0
    try:
        with conn.transaction():
            with conn.cursor() as cur:
                for _i in range(0, len(payload), _AMM_UPSERT_CHUNK):
                    chunk = payload[_i:_i + _AMM_UPSERT_CHUNK]
                    cur.execute(
                        "INSERT INTO amm_ranked_pools "
                        "(amm_account, pair, fee_pct, fee_raw, amount_a, amount_b, "
                        " asset_a, asset_b, tvl_usd, tvl_status, kind, "
                        " lp_token_value, snapshot_ts) VALUES "
                        + ",".join([_AMM_ROW_PLACEHOLDER] * len(chunk))
                        + " ON CONFLICT (amm_account) DO UPDATE SET "
                        " pair = EXCLUDED.pair, fee_pct = EXCLUDED.fee_pct, "
                        " fee_raw = EXCLUDED.fee_raw, amount_a = EXCLUDED.amount_a, "
                        " amount_b = EXCLUDED.amount_b, asset_a = EXCLUDED.asset_a, "
                        " asset_b = EXCLUDED.asset_b, tvl_usd = EXCLUDED.tvl_usd, "
                        " tvl_status = EXCLUDED.tvl_status, kind = EXCLUDED.kind, "
                        " lp_token_value = EXCLUDED.lp_token_value, "
                        " snapshot_ts = EXCLUDED.snapshot_ts",
                        [v for _row in chunk for v in _row],
                    )
                # Pools that disappeared from the ranked list still carry an
                # older snapshot_ts; removing them is what makes this
                # equivalent to the old full rebuild.
                cur.execute(
                    "DELETE FROM amm_ranked_pools WHERE snapshot_ts < %s",
                    (snapshot_ts,),
                )
                deleted = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
    except Exception as e:
        _drop_writer_conn()
        _log_err_and_raise("replace_amm_ranked_pools_failed", e)
    return {"upserted": len(payload), "deleted": deleted,
            "skipped_no_account": skipped_no_account}


def replace_amm_ranked_pools_staging(rows):
    """Same upsert/diff as `replace_amm_ranked_pools`, but against the
    scratch `amm_ranked_pools_staging` table instead of the public
    `amm_ranked_pools` table (2026-10-26, Charlie ruling).

    This is the write target for every checkpoint *during* a rank_amms
    pass. Nothing public reads this table, so an in-progress pass is free
    to upsert/delete against it exactly like the old single-table code
    did — the undercounting bug was never the upsert/delete logic itself,
    it was running that logic against the table `/pools` reads from while
    a pass was still only 30% done. `swap_amm_ranked_pools_staging()` is
    the only thing that makes a staging write visible to readers, and it
    only runs once a full pass has `finished_at` set.

    Same signature/return shape as `replace_amm_ranked_pools` on purpose
    so callers (and these tests) can share fixtures.
    """
    if not rows:
        return None
    conn = _get_writer_conn()
    if conn is None:
        raise WriterConnUnavailable(
            "replace_amm_ranked_pools_staging: _get_writer_conn returned None")
    snapshot_ts = int(time.time())
    by_account = {}
    skipped_no_account = 0
    for _r in rows:
        _acct = _r.get("amm_account")
        if not _acct:
            skipped_no_account += 1
            continue
        by_account[_acct] = _r
    if not by_account:
        return {"upserted": 0, "deleted": 0,
                "skipped_no_account": skipped_no_account}
    payload = [
        (
            r.get("amm_account"),
            r.get("pair") or "?",
            r.get("fee_pct"),
            r.get("fee_raw"),
            r.get("amount_a"),
            r.get("amount_b"),
            json.dumps(r.get("asset_a"), default=str) if r.get("asset_a") is not None else None,
            json.dumps(r.get("asset_b"), default=str) if r.get("asset_b") is not None else None,
            r.get("tvl_usd"),
            r.get("tvl_status"),
            r.get("kind"),
            r.get("lp_token_value"),
            snapshot_ts,
        )
        for r in by_account.values()
    ]
    deleted = 0
    try:
        with conn.transaction():
            with conn.cursor() as cur:
                for _i in range(0, len(payload), _AMM_UPSERT_CHUNK):
                    chunk = payload[_i:_i + _AMM_UPSERT_CHUNK]
                    cur.execute(
                        "INSERT INTO amm_ranked_pools_staging "
                        "(amm_account, pair, fee_pct, fee_raw, amount_a, amount_b, "
                        " asset_a, asset_b, tvl_usd, tvl_status, kind, "
                        " lp_token_value, snapshot_ts) VALUES "
                        + ",".join([_AMM_ROW_PLACEHOLDER] * len(chunk))
                        + " ON CONFLICT (amm_account) DO UPDATE SET "
                        " pair = EXCLUDED.pair, fee_pct = EXCLUDED.fee_pct, "
                        " fee_raw = EXCLUDED.fee_raw, amount_a = EXCLUDED.amount_a, "
                        " amount_b = EXCLUDED.amount_b, asset_a = EXCLUDED.asset_a, "
                        " asset_b = EXCLUDED.asset_b, tvl_usd = EXCLUDED.tvl_usd, "
                        " tvl_status = EXCLUDED.tvl_status, kind = EXCLUDED.kind, "
                        " lp_token_value = EXCLUDED.lp_token_value, "
                        " snapshot_ts = EXCLUDED.snapshot_ts",
                        [v for _row in chunk for v in _row],
                    )
                cur.execute(
                    "DELETE FROM amm_ranked_pools_staging WHERE snapshot_ts < %s",
                    (snapshot_ts,),
                )
                deleted = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
    except Exception as e:
        _drop_writer_conn()
        _log_err_and_raise("replace_amm_ranked_pools_staging_failed", e)
    return {"upserted": len(payload), "deleted": deleted,
            "skipped_no_account": skipped_no_account}


def swap_amm_ranked_pools_staging():
    """Atomically promote the staging table to be the public one.

    Catalog-only rename, no data copy:
        BEGIN;
        ALTER TABLE amm_ranked_pools RENAME TO amm_ranked_pools_old;
        ALTER TABLE amm_ranked_pools_staging RENAME TO amm_ranked_pools;
        ALTER TABLE amm_ranked_pools_old RENAME TO amm_ranked_pools_staging;
        COMMIT;

    Why this is safe for live readers: a rename only updates the table's
    row in pg_class, so the lock is near-instant regardless of table
    size. Postgres MVCC means any reader whose transaction started before
    the rename keeps seeing its original table under the old relfilenode
    until that transaction ends; no reader ever observes a half-renamed
    or empty table. After COMMIT, the table that used to be "staging"
    (the previous pass's complete snapshot) becomes "staging" again --
    i.e. a 3-way rotation, not a 2-way swap -- so the next pass's
    checkpoint writes have something real to upsert against instead of
    an empty table.

    Call this ONLY when the caller knows `amm_ranked_pools_staging`
    currently holds a *complete* ranked set (state["finished_at"] is
    set). Calling it mid-pass would promote a partial sweep -- exactly
    the bug this whole table split exists to avoid.

    Runs ANALYZE on the newly-promoted `amm_ranked_pools` as the last
    statement, still inside the same transaction (2026-10-26, Charlie
    review). Renaming a table doesn't invalidate its planner statistics --
    they're keyed to the table's OID, which a RENAME never changes -- but
    the table that OID belonged to spent the last ~2.5h as the staging
    write target for a pass that grew it checkpoint by checkpoint, so
    whatever stats autovacuum last captured may reflect a much smaller
    or very differently-shaped in-progress snapshot. ANALYZE (unlike
    VACUUM) is legal inside a transaction block, so this piggybacks on
    the same lock/commit as the renames rather than needing a second
    round-trip.
    """
    conn = _get_writer_conn()
    if conn is None:
        raise WriterConnUnavailable(
            "swap_amm_ranked_pools_staging: _get_writer_conn returned None")
    try:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    "ALTER TABLE amm_ranked_pools RENAME TO amm_ranked_pools_old")
                cur.execute(
                    "ALTER TABLE amm_ranked_pools_staging RENAME TO amm_ranked_pools")
                cur.execute(
                    "ALTER TABLE amm_ranked_pools_old RENAME TO amm_ranked_pools_staging")
                cur.execute("ANALYZE amm_ranked_pools")
    except Exception as e:
        _drop_writer_conn()
        _log_err_and_raise("swap_amm_ranked_pools_staging_failed", e)
    return True


# Return values for write_xrp_usd_history_sample. Strings rather than a
# bool because "the table is not there yet" is a NORMAL state between this
# code deploying and the owner pasting the DDL, and it must be
# distinguishable from both a successful write and a real failure.
XRP_USD_HISTORY_WRITTEN = "written"
XRP_USD_HISTORY_CONFLICT = "conflict"
XRP_USD_HISTORY_NO_TABLE = "skipped_no_table"
XRP_USD_HISTORY_NO_PG = "skipped_no_pg"


def write_xrp_usd_history_sample(sample):
    """Append one XRP/USD observation to xrp_usd_history.

    `sample` is price_oracle.xrp_usd_sample()'s dict. Append-only:
    ON CONFLICT DO NOTHING on the (snapshot_ts) PK, so re-observing the
    same cached price -- or a manual re-run inside one tick -- can never
    rewrite a past sample. Nothing in this module ever UPDATEs or DELETEs
    a row here.

    FAIL-CLOSED ROWS ARE KEPT ON PURPOSE. A sample with chosen_rate NULL
    records that the oracle refused to serve at that moment, which is
    itself the historical fact a later reader needs:
      * chosen_rate NULL + check_failed TRUE  -> RLUSD resolved but
        diverged from every sanity check by >PRICE_CHECK_MAX_ABS_PCT.
      * chosen_rate NULL + check_failed FALSE -> RLUSD did not resolve.
    Dropping these would leave an unexplained gap that a future reader
    could mistake for "the walker was down", and would invite
    interpolation across a window where we deliberately had no price.

    Returns one of the XRP_USD_HISTORY_* constants. A missing table is
    NOT an error: this writer ships before the DDL is applied, so until
    the owner runs the migration every tick returns
    XRP_USD_HISTORY_NO_TABLE and writes nothing. Any other DB failure is
    logged and raised, exactly like the other writers here.
    """
    if not sample or sample.get("snapshot_ts") is None:
        raise ValueError("write_xrp_usd_history_sample: sample needs snapshot_ts")
    if not pg_available():
        return XRP_USD_HISTORY_NO_PG
    conn = _get_writer_conn()
    if conn is None:
        return XRP_USD_HISTORY_NO_PG
    try:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO xrp_usd_history "
                    "(snapshot_ts, chosen_rate, rlusd_rate, usd_gh_rate, "
                    " usd_bitstamp_rate, check_failed, derivation_method) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s) "
                    "ON CONFLICT DO NOTHING",
                    (
                        int(sample["snapshot_ts"]),
                        sample.get("chosen_rate"),
                        sample.get("rlusd_rate"),
                        sample.get("usd_gh_rate"),
                        sample.get("usd_bitstamp_rate"),
                        bool(sample.get("check_failed")),
                        sample.get("derivation_method") or "unknown",
                    ),
                )
                wrote = cur.rowcount
        return XRP_USD_HISTORY_WRITTEN if wrote else XRP_USD_HISTORY_CONFLICT
    except Exception as e:
        # The table not existing yet is the expected pre-DDL state, so it
        # is reported as a skip and never logged as a failure. The writer
        # connection is dropped anyway: the aborted statement leaves the
        # session in a state we would rather not reason about, and one
        # reconnect every 300s for a transient window is free.
        if _is_schema_drift(e):
            _drop_writer_conn()
            return XRP_USD_HISTORY_NO_TABLE
        _drop_writer_conn()
        _log_err_and_raise("write_xrp_usd_history_sample_failed", e)


# ---------------------------------------------------------------------
# token_prices identical-write skip (2026-12-06, Charlie "(a3)")
#
# The writer stamps snapshot_ts = int(time.time()) at WRITE time, and the
# insert is ON CONFLICT DO NOTHING keyed on that timestamp -- so a fresh
# timestamp always wins and an unchanged payload is appended anyway. For
# RLUSD that produced 20 consecutive hourly rows byte-identical in price AND
# reserves while the pool had actually moved on-ledger: a manufactured
# freshness signal. Skipping the write turns that into a visible GAP in the
# series instead of a fake hourly heartbeat.
#
# Safe because every reader is latest-row-only -- read_token_prices_map
# (DISTINCT ON ... snapshot_ts DESC), read_token_price (LIMIT 1) and
# xrpl_stream's cache reload. None reads a window, so a gap cannot blank a
# chart or break a delta. Pinned by tests/test_token_prices_gap_tolerance.py.
# ---------------------------------------------------------------------

# Reserves are floats derived from ledger drops/IOU strings; compare at a
# tolerance rather than on raw equality so float re-derivation of the SAME
# ledger state does not read as a change and defeat the skip.
_PRICE_IDENTITY_PLACES = 10
_RESERVE_IDENTITY_PLACES = 6


def token_price_identity(row):
    """The fields that decide whether a price row says anything NEW.

    Mapping-shaped access so both a dict (incoming row) and a dict built
    from a DB tuple compare identically.
    """
    def _num(v, places):
        if v is None:
            return None
        try:
            return round(float(v), places)
        except (TypeError, ValueError):
            return None

    return (
        _num(row.get("xrp_price"), _PRICE_IDENTITY_PLACES),
        _num(row.get("pool_xrp_reserve"), _RESERVE_IDENTITY_PLACES),
        _num(row.get("pool_token_reserve"), _RESERVE_IDENTITY_PLACES),
        row.get("pool_amm_account"),
        row.get("derivation_method"),
    )


def rows_needing_write(new_rows, latest_by_key):
    """Split incoming price rows into (to_write, skipped_unchanged).

    `latest_by_key` maps (currency, issuer) -> the latest stored row. A token
    with no stored row is always written (first observation). Pure function:
    no DB, so the skip rule is testable on its own.
    """
    to_write = []
    skipped = 0
    for r in new_rows:
        prev = latest_by_key.get((r.get("currency"), r.get("issuer")))
        if prev is not None and token_price_identity(r) == token_price_identity(prev):
            skipped += 1
            continue
        to_write.append(r)
    return to_write, skipped


_TOKEN_PRICE_LATEST_COLS = (
    "currency", "issuer", "xrp_price", "pool_amm_account",
    "pool_xrp_reserve", "pool_token_reserve", "derivation_method",
)


def _read_token_prices_latest_rows(cur):
    """Latest stored row per token, as {(currency, issuer): row-dict}.

    Index-only scan on token_prices_latest_idx, same shape
    read_token_prices_map uses.
    """
    cur.execute(
        "SELECT DISTINCT ON (currency, issuer) "
        "  currency, issuer, xrp_price, pool_amm_account, "
        "  pool_xrp_reserve, pool_token_reserve, derivation_method "
        "FROM token_prices "
        "ORDER BY currency, issuer, snapshot_ts DESC"
    )
    out = {}
    for tup in cur.fetchall():
        row = dict(zip(_TOKEN_PRICE_LATEST_COLS, tup))
        out[(row["currency"], row["issuer"])] = row
    return out


def write_token_prices(rows):
    """Append a snapshot of token prices, SKIPPING rows identical to the
    token's latest stored row.

    PK is (currency, issuer, snapshot_ts). Readers must select the latest row
    per token via DISTINCT ON / ORDER BY snapshot_ts DESC (see
    read_token_prices_map and read_token_price). ON CONFLICT DO NOTHING
    handles same-second collisions if the walker is re-run manually within
    one second. Empty input is a no-op.

    Returns (written, skipped_unchanged). A skip means the pool genuinely has
    not moved since the last stored row -- the resulting gap in the series is
    the honest signal, and is what makes an upstream stall visible instead of
    hidden behind a fresh timestamp.
    """
    if not rows:
        return 0, 0
    conn = _get_writer_conn()
    if conn is None:
        raise WriterConnUnavailable("write_token_prices: _get_writer_conn returned None")
    try:
        with conn.cursor() as cur:
            latest = _read_token_prices_latest_rows(cur)
    except Exception as e:
        # A failed freshness read must never lose data: fall back to writing
        # everything (prior behaviour) rather than skipping blind.
        _log_err("token_prices_latest_read_failed", e)
        latest = {}
    rows, skipped_unchanged = rows_needing_write(rows, latest)
    if not rows:
        return 0, skipped_unchanged
    payload = [
        (
            r["currency"],
            r["issuer"],
            r["snapshot_ts"],
            r["xrp_price"],
            r["pool_amm_account"],
            r["pool_xrp_reserve"],
            r["pool_token_reserve"],
            r["derivation_method"],
        )
        for r in rows
    ]
    try:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.executemany(
                    "INSERT INTO token_prices "
                    "(currency, issuer, snapshot_ts, xrp_price, "
                    " pool_amm_account, pool_xrp_reserve, "
                    " pool_token_reserve, derivation_method) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
                    "ON CONFLICT DO NOTHING",
                    payload,
                )
        return len(rows), skipped_unchanged
    except Exception as e:
        _drop_writer_conn()
        _log_err_and_raise("write_token_prices_failed", e)


def read_token_prices_map():
    """Return {(currency, issuer): xrp_price} for the LATEST row per token.
    token_prices is history-append (PK includes snapshot_ts), so a naive
    SELECT returns every snapshot's rows. DISTINCT ON collapses to one
    row per (currency, issuer) using the most recent snapshot_ts.
    Backed by token_prices_latest_idx for index-only scan. Returns {}
    when PG isn't configured or the table is empty."""
    if not pg_available():
        return {}
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT DISTINCT ON (currency, issuer) "
                    "  currency, issuer, xrp_price "
                    "FROM token_prices "
                    "ORDER BY currency, issuer, snapshot_ts DESC"
                )
                return {(c, i): float(p) for (c, i, p) in cur.fetchall()}
    except Exception as e:
        _log_err("read_token_prices_map_failed", e)
        return {}


def read_token_price(currency, issuer):
    """Single-row variant for the token-detail page. Returns the latest
    XRP price for one token, or None when the token has no row (no XRP
    pool above floor). ORDER BY snapshot_ts DESC LIMIT 1 picks the most
    recent snapshot from the history-append table."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT xrp_price FROM token_prices "
                    "WHERE currency = %s AND issuer = %s "
                    "ORDER BY snapshot_ts DESC LIMIT 1",
                    (currency, issuer),
                )
                row = cur.fetchone()
                return float(row[0]) if row else None
    except Exception as e:
        _log_err("read_token_price_failed", e)
        return None


def write_unl_snapshot(source, payload, fetched_at_iso, snapshot_date=None):
    """Upsert one daily UNL row for `source` ("ripple" | "xrplf"). Idempotent
    on (source, snapshot_date) — same-day re-runs overwrite the prior row
    rather than appending. snapshot_date defaults to today (UTC). Returns
    1 on success, 0 on no-op (PG unavailable or insert failed)."""
    if not pg_available():
        return 0
    if snapshot_date is None:
        snapshot_date = datetime.datetime.now(datetime.timezone.utc).date()
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO unl_snapshots "
                    "(source, snapshot_date, payload, fetched_at_iso) "
                    "VALUES (%s, %s, %s, %s) "
                    "ON CONFLICT (source, snapshot_date) DO UPDATE SET "
                    "  payload = EXCLUDED.payload, "
                    "  fetched_at_iso = EXCLUDED.fetched_at_iso",
                    (source, snapshot_date, json.dumps(payload, default=str),
                     fetched_at_iso),
                )
            conn.commit()
        return 1
    except Exception as e:
        _log_err("write_unl_snapshot_failed", e)
        return 0


def read_recent_unl_snapshots(source, limit=30):
    """Return the most-recent `limit` snapshots for `source`, newest first.
    Each row: {"snapshot_date": "YYYY-MM-DD", "payload": {...},
    "fetched_at_iso": "..."}. Returns [] when PG unavailable or no rows
    (cold-start before the first daily run)."""
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT snapshot_date, payload, fetched_at_iso "
                    "FROM unl_snapshots WHERE source = %s "
                    "ORDER BY snapshot_date DESC LIMIT %s",
                    (source, limit),
                )
                rows = cur.fetchall()
        return [
            {
                "snapshot_date": d.isoformat() if d else None,
                "payload": p,
                "fetched_at_iso": f,
            }
            for (d, p, f) in rows
        ]
    except Exception as e:
        _log_err("read_recent_unl_snapshots_failed", e)
        return []


_AMM_RANKED_POOL_COLUMNS = (
    "amm_account", "pair", "fee_pct", "fee_raw", "amount_a", "amount_b",
    "asset_a", "asset_b", "tvl_usd", "tvl_status", "kind",
)


_amm_account_set_cache = {"snap": None, "accounts": None}


def read_amm_account_set():
    """Return (set_of_amm_account, snapshot_ts) — the narrowest possible read
    of amm_ranked_pools for callers that only need to know WHICH accounts are
    AMMs (xrpl_stream's watched-AMM set, account_labels_import). One 35-byte
    column instead of twelve; ~1 MB on the wire instead of ~4 MB.

    Neon egress finding 2026-09-30: the stream reloaded the full table every
    60 s ≈ 5.8 GB/day. That fix narrowed the COLUMN set but not the
    FREQUENCY -- xrpl_stream.py calls this on every tick with no cache, so
    the full account list still re-pulled every ~54s even though
    amm_ranked_pools only changes on an hourly rank_amms swap (2026-10-27
    egress audit: 16,901 calls over 10.6 days = one every ~54s, confirmed
    via pg_stat_statements).

    2026-10-27 fix: probe MAX(snapshot_ts) (one row, cheap) first and only
    re-pull the full account set when it changed, mirroring the pattern
    already used by live_stream_relay.py's own _pools_cache and by
    read_amm_index_entries_cached() below. Module-level cache is correct
    here because callers (xrpl_stream.py) are long-running daemon
    processes, not short-lived walker invocations that would start with
    an empty cache every time anyway.

    Returns (set(), None) when PG is unavailable. On any error, falls
    back to a full uncached read rather than returning a stale set --
    the whole point of this accessor is giving xrpl_stream a correct
    watched-AMM set, so a cache-layer failure must never silently serve
    outdated accounts."""
    if not pg_available():
        return set(), None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT MAX(snapshot_ts) FROM amm_ranked_pools")
                row = cur.fetchone()
                snap = int(row[0]) if row and row[0] is not None else None
                c = _amm_account_set_cache
                if (snap is not None and snap == c["snap"]
                        and c["accounts"] is not None):
                    return c["accounts"], snap
                cur.execute("SELECT amm_account FROM amm_ranked_pools "
                            "WHERE amm_account IS NOT NULL")
                accounts = {r[0] for r in cur.fetchall()}
                c["snap"], c["accounts"] = snap, accounts
                return accounts, snap
    except Exception:
        return set(), None


def read_amm_ranked_pools(columns=None, order_by_tvl=False, limit=None):
    """Return the ranked-pools snapshot as a list of dicts in the same shape
    as amm_ranked.json — so app.py and templates don't care whether the
    source was the file or Postgres. Returns [] when PG is unavailable or
    the table is empty (caller falls back to the file).

    columns: optional iterable of column names to project (subset of
    _AMM_RANKED_POOL_COLUMNS). Default = all columns, identical shape to
    before. "_snapshot_ts" is always included. Unknown names raise
    ValueError (never interpolated unchecked).

    order_by_tvl / limit (2026-10-25): with NO ORDER BY the default call
    returns heap order, which is whatever the last hourly rewrite left --
    stable within a snapshot, arbitrary across them. /pools.json sliced
    `[:50]` of that and published it, signed, as "ranked by TVL"; the top
    pool ($7.78M) was not in it. order_by_tvl=True adds
    ORDER BY tvl_usd DESC NULLS LAST; limit caps rows in SQL so the top-N
    callers stop pulling all ~30k rows (12.8 MB) to keep 50."""
    if not pg_available():
        return []
    if limit is not None:
        limit = int(limit)
        if limit <= 0:
            raise ValueError("read_amm_ranked_pools: limit must be positive")
    if columns is None:
        cols = list(_AMM_RANKED_POOL_COLUMNS)
    else:
        cols = [c for c in _AMM_RANKED_POOL_COLUMNS if c in set(columns)]
        unknown = set(columns) - set(_AMM_RANKED_POOL_COLUMNS)
        if unknown:
            raise ValueError(f"read_amm_ranked_pools: unknown columns {sorted(unknown)}")
        if not cols:
            raise ValueError("read_amm_ranked_pools: no valid columns")
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                sql = ("SELECT " + ", ".join(cols) + ", snapshot_ts "
                       "FROM amm_ranked_pools")
                params = []
                if order_by_tvl:
                    sql += " ORDER BY tvl_usd DESC NULLS LAST"
                if limit is not None:
                    sql += " LIMIT %s"
                    params.append(limit)
                cur.execute(sql, params)
                out = []
                for r in cur.fetchall():
                    d = dict(zip(cols, r))
                    d["_snapshot_ts"] = r[len(cols)]
                    out.append(d)
                return out
    except Exception:
        return []


def read_amm_homepage_stats(top_n=5):
    """C (2026-10-24, Neon egress): the four numbers the homepage AMM card
    needs, computed in SQL, plus the top-N pools by TVL -- instead of pulling
    all ~30,300 rows (12.8 MB) per render and aggregating in Python. The
    homepage_summary_walker renders `/` 288x a day with ?nocache=1, so this
    one read was 10.5 GB/day. Semantics match app.index() exactly:
      pool_count        = all rows
      total_tvl_usd     = sum(tvl_usd) where tvl_status in (exact, estimated)
      priced_pool_count = count where tvl_status in (exact, estimated) and tvl_usd > 0
      amm_xrp           = sum of the XRP side of every pool (asset_a or asset_b
                          currency == 'XRP') -- for _build_xrp_distribution
      top               = top_n rows with tvl_usd > 0 by tvl_usd desc, full
                          amm_ranked.json shape (same as read_amm_ranked_pools)
    Returns None when PG is unavailable or the table is empty."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COUNT(*),"
                    "       COALESCE(SUM(tvl_usd) FILTER (WHERE tvl_status IN ('exact','estimated')), 0),"
                    "       COUNT(*) FILTER (WHERE tvl_status IN ('exact','estimated') AND tvl_usd > 0),"
                    "       COALESCE(SUM(CASE WHEN asset_a->>'currency' = 'XRP' THEN amount_a"
                    "                         WHEN asset_b->>'currency' = 'XRP' THEN amount_b"
                    "                         ELSE 0 END), 0),"
                    "       MAX(snapshot_ts)"
                    "  FROM amm_ranked_pools"
                )
                n, tvl, priced, amm_xrp, snap = cur.fetchone()
                if not n:
                    return None
                cols = list(_AMM_RANKED_POOL_COLUMNS)
                cur.execute(
                    "SELECT " + ", ".join(cols) + ", snapshot_ts FROM amm_ranked_pools "
                    "WHERE tvl_usd > 0 ORDER BY tvl_usd DESC NULLS LAST LIMIT %s",
                    (int(top_n),),
                )
                top = []
                for r in cur.fetchall():
                    d = dict(zip(cols, r))
                    d["_snapshot_ts"] = r[-1]
                    top.append(d)
        return {
            "pool_count": int(n),
            "total_tvl_usd": float(tvl or 0),
            "priced_pool_count": int(priced or 0),
            "amm_xrp": float(amm_xrp or 0),
            "snapshot_ts": int(snap) if snap is not None else None,
            "top": top,
        }
    except Exception as e:
        _log_err("read_amm_homepage_stats_failed", e)
        return None


def read_amm_index_entries():
    """Mirror of amm_index.json for the wallet/token detail layers.

    amm_index.json is gitignored (built by the Mac worker), so the file
    is absent on Render and any code that loads it at import time sees
    an empty list — silent zero, identical bug class to volumes.db.

    Returns a list of dicts shaped like amm_index entries
    (Account / Asset / Asset2 / TradingFee / LPTokenBalance) sourced
    from the amm_ranked_pools snapshot. LPTokenBalance.value carries
    the real amm_info `lp_token.value` (the issued LP token supply for
    the pool); callers may use it for sorting or display.

    Pools written before the lp_token_value column was backfilled have
    NULL — those entries are skipped here to avoid downstream "0 LP"
    mislabels. Once one full rank_amms cycle has run, all rows carry
    the real value.

    Returns None when Postgres isn't configured — signals the caller
    to fall back to the local file (dev / Mac path). RAISES on PG
    query failure: production should fail loudly rather than render
    an empty AMM index, per the volumes.db post-mortem.
    """
    if not pg_available():
        return None
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT amm_account, asset_a, asset_b, fee_raw, lp_token_value "
                "FROM amm_ranked_pools"
            )
            rows = cur.fetchall()
    out = []
    for amm_acct, asset_a, asset_b, fee_raw, lp_token_value in rows:
        if not amm_acct:
            continue
        if lp_token_value is None:
            continue
        a = asset_a or {}
        b = asset_b or {}
        a_cur = a.get("currency")
        b_cur = b.get("currency")
        if not a_cur or not b_cur:
            continue
        Asset = {"currency": a_cur}
        if a.get("issuer"):
            Asset["issuer"] = a["issuer"]
        Asset2 = {"currency": b_cur}
        if b.get("issuer"):
            Asset2["issuer"] = b["issuer"]
        out.append({
            "Account": amm_acct,
            "Asset": Asset,
            "Asset2": Asset2,
            "TradingFee": int(fee_raw or 0),
            "LPTokenBalance": {"value": str(lp_token_value)},
        })
    return out


# ── B (2026-10-24, Neon egress): snapshot_ts-gated, file-backed AMM index ──
# read_amm_index_entries() returns ~30,300 rows x ~378 B = 11.4 MB. Until
# today token_data.py and wallet_data.py both called it at MODULE IMPORT, so
# every process that imported app paid 22.9 MB before doing anything -- the
# three summary walkers (300 s cadence, `import app` + test_client) alone
# made 864 such imports a day, and pg_stat_statements showed 1,498 calls/day
# = 17.2 GB/day of Neon egress for a table the ranker rewrites once an HOUR.
# This accessor asks for MAX(snapshot_ts) (1 row), and only re-reads the
# table when that changes. The last read is kept in-process AND in a small
# JSON file keyed by snapshot_ts, so a brand-new process (every walker run,
# every gunicorn worker) also skips the 11.4 MB read when the snapshot is
# unchanged. Falls back to a plain read on any cache error.
AMM_INDEX_CACHE_PATH = os.environ.get(
    "AMM_INDEX_CACHE_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), ".cache", "amm_index_cache.json"),
)
AMM_INDEX_CHECK_INTERVAL_S = int(os.environ.get("AMM_INDEX_CHECK_INTERVAL_S", "60"))
_amm_index_mem = {"snap": None, "entries": None, "checked_mono": 0.0}


def _amm_index_file_load(snap):
    try:
        with open(AMM_INDEX_CACHE_PATH, "r", encoding="utf-8") as f:
            d = json.load(f)
        if d.get("snapshot_ts") == snap and isinstance(d.get("entries"), list):
            return d["entries"]
    except Exception:
        pass
    return None


def _amm_index_file_store(snap, entries):
    """Atomic publish: write to a temp file UNIQUE to this writer (pid +
    random suffix, same directory), fsync, then os.replace() over the real
    path. os.replace is atomic on POSIX, so a reader sees either the old
    complete file or the new complete file, never a partial one. The unique
    temp name matters: three gunicorn workers can all miss the cache on the
    same snapshot change and store concurrently; a SHARED temp name would
    let one writer truncate another's half-written file and publish it
    (reproduced 2026-10-25 before this fix). Last complete writer wins;
    every candidate carries the same snapshot_ts, so any winner is correct.
    Any failure is logged and swallowed -- the cache is an optimisation,
    the caller already holds the entries it just read."""
    tmp = None
    try:
        os.makedirs(os.path.dirname(AMM_INDEX_CACHE_PATH), exist_ok=True)
        fd, tmp = tempfile.mkstemp(
            prefix=".amm_index_cache.", suffix=".tmp",
            dir=os.path.dirname(AMM_INDEX_CACHE_PATH))
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"snapshot_ts": snap, "entries": entries}, f, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, AMM_INDEX_CACHE_PATH)
        tmp = None
    except Exception as e:
        _log_err("amm_index_cache_store_failed", e)
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def read_amm_index_entries_cached(force=False):
    """Same result as read_amm_index_entries(), paid for once per snapshot.

    Order: in-process copy (re-validated against MAX(snapshot_ts) at most
    every AMM_INDEX_CHECK_INTERVAL_S) -> file cache keyed by snapshot_ts ->
    full table read (then both caches are filled). Returns None exactly when
    read_amm_index_entries() would (PG unavailable), so callers' file
    fallback is unchanged."""
    if not pg_available():
        return None
    m = _amm_index_mem
    now = time.monotonic()
    if (not force and m["entries"] is not None
            and now - m["checked_mono"] < AMM_INDEX_CHECK_INTERVAL_S):
        return m["entries"]
    snap = read_amm_snapshot_ts()
    m["checked_mono"] = now
    if snap is None:
        return m["entries"] if m["entries"] is not None else read_amm_index_entries()
    if not force and m["entries"] is not None and m["snap"] == snap:
        return m["entries"]
    entries = None if force else _amm_index_file_load(snap)
    if entries is None:
        entries = read_amm_index_entries()
        if entries is not None:
            _amm_index_file_store(snap, entries)
    if entries is not None:
        m["snap"], m["entries"] = snap, entries
    return entries


def read_token_category_inferred_watermark():
    """Return MAX(fetched_at) of token_category_inferred as a unix
    timestamp (or None when empty/unavailable) -- a one-row, cheap probe
    for gating the full read_token_category_inferred_map() pull. Mirrors
    read_amm_snapshot_ts() below; see that docstring and
    app.py's _cached_token_category_inferred_map() for why this exists
    (2026-10-27 egress audit)."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT MAX(fetched_at) FROM token_category_inferred")
                row = cur.fetchone()
                return row[0] if row and row[0] is not None else None
    except Exception:
        return None


def read_amm_snapshot_ts():
    """Return the snapshot_ts of the most-recent amm_ranked_pools write
    (all rows in a snapshot share the same ts), or None when empty/unavailable.
    Used by /pools for the freshness label in lieu of file mtime."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT MAX(snapshot_ts) FROM amm_ranked_pools")
                row = cur.fetchone()
                return int(row[0]) if row and row[0] is not None else None
    except Exception:
        return None


def write_mpt_snapshot(data):
    """Mirror mpt_snapshot.json into Postgres so Render can serve /mpts
    without doing a 10-minute ledger walk on cold request. Single-row
    table; UPSERT on the fixed id=1. Silent no-op when PG isn't configured.

    `data` is the full snapshot dict (issuances, by_class, total, etc.) —
    we round-trip it as JSONB and Flask reads it back into the same shape.
    Empty/unsuccessful payloads are skipped: pushing ok=False would mask
    a still-good prior snapshot."""
    if not data or not data.get("ok"):
        return
    conn = _get_writer_conn()
    if conn is None:
        return
    written_at = int(data.get("written_at") or time.time())
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO mpt_snapshot (id, payload, written_at) "
                "VALUES (1, %s::jsonb, %s) "
                "ON CONFLICT (id) DO UPDATE SET "
                "    payload = EXCLUDED.payload, "
                "    written_at = EXCLUDED.written_at",
                (json.dumps(data, default=str), written_at),
            )
    except Exception as e:
        _log_err("write_mpt_snapshot_failed", e)
        _drop_writer_conn()


def read_mpt_snapshot():
    """Return the MPT snapshot dict from Postgres, or None when PG is
    unavailable / table empty. Adds `snapshot_age_seconds` and a
    `from_postgres` flag so the template can label the freshness source."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT payload, written_at FROM mpt_snapshot WHERE id = 1"
                )
                row = cur.fetchone()
                if not row:
                    return None
                payload, written_at = row
                if not isinstance(payload, dict):
                    return None
                payload["snapshot_age_seconds"] = round(
                    time.time() - int(written_at), 1
                )
                payload["from_snapshot"] = True
                payload["from_postgres"] = True
                return payload
    except Exception:
        return None


_EVERNORTH_SNAPSHOT_DDL = """
CREATE TABLE IF NOT EXISTS evernorth_daily_snapshot (
    snapshot_date  DATE PRIMARY KEY,
    taken_at       BIGINT NOT NULL,
    total_xrp      NUMERIC NOT NULL,
    readable_count INTEGER NOT NULL,
    wallet_count   INTEGER NOT NULL,
    balances       JSONB NOT NULL
);
"""


def ensure_evernorth_daily_snapshot_table():
    """Create the table if it is missing. Called by the nightly job at the
    top of every tick.

    This exists because declaring the table in SCHEMA_DDL is NOT enough:
    `init_schema()` is a manual one-off (only backfill_amm_pools.py calls
    it) and nothing runs it at app boot, so the table was absent from the
    live database and the writer's best-effort `except` would have logged
    and swallowed every insert — a silently missing row rather than a
    visible failure. Same reasoning as the walker-owned
    `ALTER ... ADD COLUMN IF NOT EXISTS` pattern: the job that owns the
    table guarantees its own shape, so no owner-run migration step is
    needed.

    Idempotent and best-effort: returns True when the table is present
    afterwards, False when PG is unavailable or the DDL failed.
    """
    conn = _get_writer_conn()
    if conn is None:
        return False
    try:
        with conn.cursor() as cur:
            cur.execute(_EVERNORTH_SNAPSHOT_DDL)
        return True
    except Exception as e:  # noqa: BLE001 — job must still try to write
        _log_err("ensure_evernorth_daily_snapshot_table_failed", e)
        return False


# ── Escrow incremental tracking, stage 1 ────────────────────────────────
# See docs/ESCROW_INCREMENTAL_DESIGN_2026-10-14.md. Kept byte-aligned with
# migrations/2026_10_14_escrow_set_and_seed_progress.sql; a test asserts both
# declare the same tables, because a DDL that drifts from its migration is a
# table whose shape depends on which path created it.
_ESCROW_SET_DDL = """
CREATE TABLE IF NOT EXISTS escrow_set (
    escrow_index    TEXT PRIMARY KEY,
    owner           TEXT    NOT NULL,
    destination     TEXT,
    amount_drops    NUMERIC NOT NULL,
    sequence_num    BIGINT,
    condition       TEXT,
    finish_after    BIGINT,
    cancel_after    BIGINT,
    destination_tag BIGINT,
    source_tag      BIGINT,
    pinned_ledger   BIGINT  NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS escrow_set_pinned_ledger_idx
    ON escrow_set (pinned_ledger);
CREATE INDEX IF NOT EXISTS escrow_set_destination_idx
    ON escrow_set (destination);
CREATE TABLE IF NOT EXISTS escrow_seed_progress (
    seed_id        BIGSERIAL PRIMARY KEY,
    pinned_ledger  BIGINT      NOT NULL,
    marker         JSONB,
    pages_done     INTEGER     NOT NULL DEFAULT 0,
    objects_seen   INTEGER     NOT NULL DEFAULT 0,
    status         TEXT        NOT NULL DEFAULT 'running',
    message        TEXT,
    started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at   TIMESTAMPTZ,
    CONSTRAINT escrow_seed_progress_status_chk
        CHECK (status IN ('running', 'completed', 'abandoned'))
);
CREATE INDEX IF NOT EXISTS escrow_seed_progress_status_idx
    ON escrow_seed_progress (status, seed_id DESC);

-- Stage 2 (2026-10-15): the rejection tally lives WITH the attempt.
-- Additive and nullable; mirrored in
-- migrations/2026_10_15_escrow_seed_progress_rejections.sql.
-- WHY durable rather than stdout-only: on 2026-10-15 the 00:30 attempt was
-- SIGKILLed by its 7200s cap after 59,148 pages. Its tally lived only in the
-- dead process's in-memory Counter and escrow_set stores ACCEPTED rows only,
-- so recovering the number cost a full read-only re-walk of the same pinned
-- ledger. Checkpointing the tally alongside the marker makes that
-- unrecoverable-by-construction case impossible.
ALTER TABLE escrow_seed_progress
    ADD COLUMN IF NOT EXISTS rejections JSONB;
ALTER TABLE escrow_seed_progress
    ADD COLUMN IF NOT EXISTS rejections_total INTEGER;
ALTER TABLE escrow_seed_progress
    ADD COLUMN IF NOT EXISTS entry_types JSONB;
"""

ESCROW_SEED_STATUSES = ("running", "completed", "abandoned")


def ensure_escrow_set_tables():
    """Create the escrow seed tables if missing. Called by the seed job
    before it starts walking.

    Same reasoning as ensure_evernorth_daily_snapshot_table: declaring the
    tables in SCHEMA_DDL is NOT enough, because init_schema() is a manual
    one-off that nothing runs at app boot. On 2026-10-10 that gap left
    evernorth_daily_snapshot absent from production while every insert was
    swallowed by a best-effort except. The job that owns the table
    guarantees its own shape, so no owner-run migration step is needed.

    Idempotent and best-effort: True when the tables are present afterwards,
    False when PG is unavailable or the DDL failed.

    The blob now carries additive ALTERs (the stage-2 rejection columns), so
    `SET lock_timeout` runs FIRST — before the ALTER, not after. ADD COLUMN
    takes ACCESS EXCLUSIVE, which conflicts with the ACCESS SHARE pg_dump
    holds for the whole nightly backup (22:00 ET), and Postgres's lock queue
    is FIFO: the ALTER would not merely wait, every reader arriving after it
    would queue BEHIND it. Giving up after 3s turns a potential site-wide
    stall into "deferred, retries next tick", and IF NOT EXISTS makes the
    retry free. Lock timeout is logged as its OWN category so "deferred"
    never hides a genuinely broken ALTER.
    """
    conn = _get_writer_conn()
    if conn is None:
        return False
    try:
        with conn.cursor() as cur:
            cur.execute("SET lock_timeout = '3s'")
            cur.execute(_ESCROW_SET_DDL)
        return True
    except Exception as e:  # noqa: BLE001 — job must still try to write
        if _is_lock_timeout(e):
            _log_err("ensure_escrow_set_tables_lock_timeout", e)
            return False
        _log_err("ensure_escrow_set_tables_failed", e)
        return False


def escrow_seed_start(pinned_ledger):
    """Open a seed attempt against a PINNED ledger index; return its seed_id.

    pinned_ledger is mandatory and is never 'validated'. A walk that lets the
    ledger advance underneath it produces a blend of several ledger states,
    which reconciles against nothing (design doc, "Seed").
    """
    conn = _get_writer_conn()
    if conn is None:
        return None
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO escrow_seed_progress (pinned_ledger) "
                "VALUES (%s) RETURNING seed_id",
                (int(pinned_ledger),),
            )
            return cur.fetchone()[0]
    except Exception as e:  # noqa: BLE001
        _log_err("escrow_seed_start_failed", e)
        return None


def escrow_seed_checkpoint(seed_id, marker, pages_done, objects_seen,
                          rejections=None, entry_types=None):
    """Persist the resume point after a page.

    This is what lets the seed run with NO hard cap: the cap is exactly what
    was truncating walks mid-flight, so instead of bounding the walk we make
    it restartable. marker=None means the walk is exhausted.

    The tally travels WITH the marker (2026-10-15). It is not an
    end-of-run-only write, because the 00:30 attempt that night was killed
    mid-walk and its in-memory Counter died with it — and `escrow_set` holds
    accepted rows only, so nothing on disk could answer "how many were
    rejected". Checkpointing it means a reaped attempt resumes its counters
    instead of restarting them, and the final number covers the WHOLE walk
    rather than only the resumed slice.

    rejections/entry_types None leaves the stored values untouched, so a
    caller that does not track them cannot blank them.
    """
    conn = _get_writer_conn()
    if conn is None:
        return False
    try:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE escrow_seed_progress SET marker=%s::jsonb, "
                "pages_done=%s, objects_seen=%s, updated_at=now(), "
                "rejections=COALESCE(%s::jsonb, rejections), "
                "rejections_total=COALESCE(%s, rejections_total), "
                "entry_types=COALESCE(%s::jsonb, entry_types) "
                "WHERE seed_id=%s",
                # json.dumps + ::jsonb is this module's house pattern (see
                # write_evernorth_daily_snapshot / write_mpt_snapshot);
                # psycopg's Json adapter is NOT imported here and adding an
                # import for one call site would diverge.
                (json.dumps(marker, default=str) if marker is not None
                 else None,
                 int(pages_done), int(objects_seen),
                 json.dumps(dict(rejections), default=str)
                 if rejections is not None else None,
                 sum(dict(rejections).values())
                 if rejections is not None else None,
                 json.dumps(dict(entry_types), default=str)
                 if entry_types is not None else None,
                 int(seed_id)),
            )
        return True
    except Exception as e:  # noqa: BLE001
        _log_err("escrow_seed_checkpoint_failed", e)
        return False


def escrow_seed_finish(seed_id, status, message=None, rejections=None,
                       entry_types=None):
    """Close a seed attempt as 'completed' or 'abandoned'.

    'abandoned' is the correct outcome when the pinned ledger falls out of the
    node's retained history: a set stitched across two pinned ledgers is the
    blended-state bug, so it is never patched — a new attempt starts instead.

    The final tally is stamped here too, so the closed row is self-contained:
    a reader does not have to join against a log to learn what the walk threw
    away. None leaves the checkpointed values in place.
    """
    if status not in ESCROW_SEED_STATUSES:
        raise ValueError(f"invalid seed status: {status!r}")
    conn = _get_writer_conn()
    if conn is None:
        return False
    try:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE escrow_seed_progress SET status=%s, message=%s, "
                "updated_at=now(), completed_at=now(), "
                "rejections=COALESCE(%s::jsonb, rejections), "
                "rejections_total=COALESCE(%s, rejections_total), "
                "entry_types=COALESCE(%s::jsonb, entry_types) "
                "WHERE seed_id=%s",
                (status, message,
                 json.dumps(dict(rejections), default=str)
                 if rejections is not None else None,
                 sum(dict(rejections).values())
                 if rejections is not None else None,
                 json.dumps(dict(entry_types), default=str)
                 if entry_types is not None else None,
                 int(seed_id)),
            )
        return True
    except Exception as e:  # noqa: BLE001
        _log_err("escrow_seed_finish_failed", e)
        return False


def escrow_seed_resumable():
    """Return the newest still-'running' seed attempt, or None.

    Shape: (seed_id, pinned_ledger, marker, pages_done, objects_seen,
            rejections, entry_types).

    The two tally columns are returned so a resumed walk SEEDS its counters
    from what the killed attempt already counted, instead of reporting only
    the resumed slice. That asymmetry is exactly what made the 2026-10-15
    report unanswerable: the resumed run's 261 rejections covered its own
    19,110 pages, while the first 59,148 pages' 675 were simply gone.
    """
    conn = _get_writer_conn()
    if conn is None:
        return None
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT seed_id, pinned_ledger, marker, pages_done, "
                "objects_seen, rejections, entry_types "
                "FROM escrow_seed_progress "
                "WHERE status='running' ORDER BY seed_id DESC LIMIT 1"
            )
            return cur.fetchone()
    except Exception as e:  # noqa: BLE001
        _log_err("escrow_seed_resumable_failed", e)
        return None


def upsert_escrow_objects(rows, pinned_ledger):
    """UPSERT escrow objects from one seed page. Returns rows written.

    UPSERT on escrow_index so a resumed walk that re-reads a page it already
    checkpointed is idempotent rather than a primary-key error — the resume
    boundary is a page, so overlap is expected, not exceptional.
    """
    if not rows:
        return 0
    conn = _get_writer_conn()
    if conn is None:
        return 0
    try:
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO escrow_set (escrow_index, owner, destination, "
                "amount_drops, sequence_num, condition, finish_after, "
                "cancel_after, destination_tag, source_tag, pinned_ledger, "
                "updated_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,now()) "
                "ON CONFLICT (escrow_index) DO UPDATE SET "
                "owner=EXCLUDED.owner, destination=EXCLUDED.destination, "
                "amount_drops=EXCLUDED.amount_drops, "
                "sequence_num=EXCLUDED.sequence_num, "
                "condition=EXCLUDED.condition, "
                "finish_after=EXCLUDED.finish_after, "
                "cancel_after=EXCLUDED.cancel_after, "
                "destination_tag=EXCLUDED.destination_tag, "
                "source_tag=EXCLUDED.source_tag, "
                "pinned_ledger=EXCLUDED.pinned_ledger, updated_at=now()",
                [(r["escrow_index"], r["owner"], r.get("destination"),
                  r["amount_drops"], r.get("sequence_num"),
                  r.get("condition"), r.get("finish_after"),
                  r.get("cancel_after"), r.get("destination_tag"),
                  r.get("source_tag"), int(pinned_ledger)) for r in rows],
            )
        return len(rows)
    except Exception as e:  # noqa: BLE001
        _log_err("upsert_escrow_objects_failed", e)
        return 0


def escrow_set_totals(pinned_ledger=None):
    """Return (object_count, total_drops) for the seeded escrow set.

    Scoped to one pinned_ledger when given. Stage 3 compares this against a
    full walk; a mismatch is an alarm, never a silent correction.
    """
    conn = _get_writer_conn()
    if conn is None:
        return (0, 0)
    try:
        with conn.cursor() as cur:
            if pinned_ledger is None:
                cur.execute(
                    "SELECT count(*), COALESCE(sum(amount_drops),0) "
                    "FROM escrow_set"
                )
            else:
                cur.execute(
                    "SELECT count(*), COALESCE(sum(amount_drops),0) "
                    "FROM escrow_set WHERE pinned_ledger=%s",
                    (int(pinned_ledger),),
                )
            row = cur.fetchone()
            return (int(row[0]), int(row[1]))
    except Exception as e:  # noqa: BLE001
        _log_err("escrow_set_totals_failed", e)
        return (0, 0)


def write_evernorth_daily_snapshot(snapshot_date, taken_at, total_xrp,
                                   readable_count, wallet_count, balances):
    """Upsert one calendar day's Evernorth treasury reading.

    UPSERT on snapshot_date, so a retry or a second run on the same day
    overwrites rather than appending — otherwise the card's history line
    would show two points for one day. Silent no-op when PG isn't
    configured, matching every other writer here.

    `balances` is the per-wallet dict (address -> XRP or None). It is
    stored alongside the total so a later correction can be audited
    against what was actually read, not just the aggregate.
    """
    conn = _get_writer_conn()
    if conn is None:
        return
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO evernorth_daily_snapshot "
                "  (snapshot_date, taken_at, total_xrp, readable_count,"
                "   wallet_count, balances) "
                "VALUES (%s, %s, %s, %s, %s, %s::jsonb) "
                "ON CONFLICT (snapshot_date) DO UPDATE SET "
                "  taken_at = EXCLUDED.taken_at, "
                "  total_xrp = EXCLUDED.total_xrp, "
                "  readable_count = EXCLUDED.readable_count, "
                "  wallet_count = EXCLUDED.wallet_count, "
                "  balances = EXCLUDED.balances",
                # json.dumps + ::jsonb is this module's house pattern (see
                # write_mpt_snapshot); psycopg's Json adapter is not imported
                # here and adding an import for one call site would diverge.
                [snapshot_date, int(taken_at), total_xrp,
                 int(readable_count), int(wallet_count),
                 json.dumps(balances or {}, default=str)],
            )
    except Exception as e:  # noqa: BLE001 — a missed day must not break the walker
        _log_err("write_evernorth_daily_snapshot_failed", e)


def read_evernorth_daily_totals(limit=30):
    """Newest-first daily totals for the card's history line.

    Returns [] (never None) on PG unavailable or error, so the card can
    simply omit the history rather than 500.
    """
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT snapshot_date, total_xrp, readable_count, "
                    "       wallet_count, taken_at "
                    "  FROM evernorth_daily_snapshot "
                    " ORDER BY snapshot_date DESC LIMIT %s",
                    [int(limit)],
                )
                return [
                    {
                        "date": d.isoformat() if hasattr(d, "isoformat") else str(d),
                        "total_xrp": float(t) if t is not None else None,
                        "readable_count": rc,
                        "wallet_count": wc,
                        "taken_at": ta,
                    }
                    for d, t, rc, wc, ta in cur.fetchall()
                ]
    except Exception:
        return []


def read_evernorth_latest_snapshot():
    """The most recent Evernorth daily row, or None.

    The /institutional card reads its balances from HERE rather than from
    the node, so a page render never waits on 13 account_info calls. The
    nightly job is the only thing that touches the node (cold-path rule:
    a route that renders fine locally can still hang only on Render).

    `balances` comes back as the stored dict (address -> XRP or None); an
    unreadable wallet stays None so the card can exclude it instead of
    counting it as zero.
    """
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT snapshot_date, taken_at, total_xrp, "
                    "       readable_count, wallet_count, balances "
                    "  FROM evernorth_daily_snapshot "
                    " ORDER BY snapshot_date DESC LIMIT 1"
                )
                row = cur.fetchone()
                if not row:
                    return None
                d, ta, t, rc, wc, bal = row
                if isinstance(bal, str):
                    bal = json.loads(bal)
                return {
                    "date": d.isoformat() if hasattr(d, "isoformat") else str(d),
                    "taken_at": ta,
                    "total_xrp": float(t) if t is not None else None,
                    "readable_count": rc,
                    "wallet_count": wc,
                    "balances": bal or {},
                }
    except Exception:
        return None


def read_evernorth_moves(addresses, limit=10):
    """Recent XRP moves touching any of `addresses`, newest first.

    Reads the `events` table the relay already fills, so this costs one
    indexed query instead of 13 account_tx calls on the request path.

    XRP-denominated rows only: a token amount in `amount_drops` is not a
    drops value, and pricing one here would put a number on the card that
    the ledger never stated. Returns [] (never None) so the card omits the
    block rather than 500ing.

    The XRP predicate is `currency = 'XRP' OR currency IS NULL`. From
    2026-10-10 to 2026-10-20 it was `currency IS NULL` alone -- written to
    this docstring's intent rather than to the stream's output. xrpl_stream
    has stamped the literal 'XRP' on every XRP row since 2026-05-08 (1.19M
    rows, zero NULLs), so the card's "Recent moves" never rendered once in
    ten days, including 2026-10-20 when three 100k-200k XRP moves from a
    watched wallet sat in `events` the whole time. IS NULL is kept for
    forward-compatibility only. The reader test pins the predicate to the
    stream's actual literal, not to this prose.

    `amount_drops >= 1000000` (1 XRP): the dust floor belongs in the query,
    not only in build_moves, because LIMIT applies BEFORE any Python
    filter. On 2026-10-20 six 1-drop rows from a dusting bot filled the
    10-row window and a real 10 XRP move -- the 11th newest -- never
    reached the card. build_moves keeps its own MOVES_MIN_XRP guard for
    callers that feed it from elsewhere.
    """
    addrs = [a for a in (addresses or []) if a]
    if not addrs or not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT tx_hash, ts, from_addr, to_addr, amount_drops "
                    "  FROM events "
                    " WHERE (currency = 'XRP' OR currency IS NULL) AND amount_drops >= 1000000 "
                    "   AND (from_addr = ANY(%s) OR to_addr = ANY(%s)) "
                    " ORDER BY ts DESC LIMIT %s",
                    [addrs, addrs, int(limit)],
                )
                owned = set(addrs)
                out = []
                for tx, ts, frm, to, drops in cur.fetchall():
                    is_out = frm in owned
                    # An internal wallet-to-wallet move has no external
                    # counterparty; show it as such rather than naming our
                    # own other wallet as the other side.
                    internal = frm in owned and to in owned
                    out.append({
                        "hash": tx,
                        "iso": datetime.datetime.fromtimestamp(
                            int(ts), tz=datetime.timezone.utc,
                        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "amount_xrp": (int(drops) / 1_000_000
                                       if drops is not None else None),
                        "direction": "out" if is_out else "in",
                        "counterparty": None if internal else (to if is_out else frm),
                        "internal": internal,
                    })
                return out
    except Exception:
        return []


def read_rwa_families():
    """Return every rwa_family row with its attributed pool count.

    Shape mirrors what /rwa renders (app.py:3033) but returns a flat count
    of attributed pools rather than the array — the MCP tool exposes the
    count for agents; the human page keeps the addresses. None on PG
    unavailable so the caller can raise a distinct RuntimeError instead
    of returning an empty list that looks like "no families exist."""
    if not pg_available():
        return None
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT f.family_slug, f.family_name, f.description,
                       f.external_url, f.attestation_level,
                       f.attestation_citation, f.attestation_verified_at,
                       COUNT(p.pool_address) AS pool_count
                  FROM rwa_family f
             LEFT JOIN rwa_pool_attribution p
                    ON f.family_slug = p.family_slug
              GROUP BY f.family_slug, f.family_name, f.description,
                       f.external_url, f.attestation_level,
                       f.attestation_citation, f.attestation_verified_at
              ORDER BY pool_count DESC NULLS LAST, f.family_name
            """)
            return [
                {
                    "family_slug": r[0],
                    "family_name": r[1],
                    "description": r[2],
                    "external_url": r[3],
                    "attestation_level": r[4],
                    "attestation_citation": r[5],
                    "attestation_verified_at": r[6],
                    "pool_count": int(r[7] or 0),
                }
                for r in cur.fetchall()
            ]


def read_rwa_pools_attributed():
    """Return every rwa_pool_attribution row with its family slug and
    provenance. Left-join against amm_ranked_pools so agents get the
    TVL alongside the attribution — the two datasets are curated
    independently but always read together on /rwa (app.py:3086).
    None on PG unavailable."""
    if not pg_available():
        return None
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT p.pool_address, p.family_slug, p.confidence,
                       p.provenance, p.notes, a.tvl_usd, a.tvl_status
                  FROM rwa_pool_attribution p
             LEFT JOIN amm_ranked_pools a
                    ON p.pool_address = a.amm_account
              ORDER BY p.family_slug, p.pool_address
            """)
            return [
                {
                    "pool_address": r[0],
                    "family_slug": r[1],
                    "confidence": r[2],
                    "provenance": r[3],
                    "notes": r[4],
                    "tvl_usd": r[5],
                    "tvl_status": r[6],
                }
                for r in cur.fetchall()
            ]


def write_credentials_snapshot(data):
    """Persist the /credentials state blob so every gunicorn worker
    (and any future standalone walker) reads the same view. Silent no-op
    when PG isn't configured. Empty payloads are dropped: never overwrite
    a good snapshot with one that lacks any successful component."""
    if not data:
        return
    if not (data.get("amendment") or data.get("cumulative") or data.get("recent")):
        return
    conn = _get_writer_conn()
    if conn is None:
        return
    written_at = int(data.get("written_at") or time.time())
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO credentials_snapshot (id, payload, written_at) "
                "VALUES (1, %s::jsonb, %s) "
                "ON CONFLICT (id) DO UPDATE SET "
                "    payload = EXCLUDED.payload, "
                "    written_at = EXCLUDED.written_at",
                (json.dumps(data, default=str), written_at),
            )
    except Exception as e:
        _log_err("write_credentials_snapshot_failed", e)
        _drop_writer_conn()


def read_credentials_snapshot():
    """Return the credentials snapshot dict from Postgres, or None when
    PG is unavailable / table empty. Adds `snapshot_age_seconds` so the
    template can show freshness."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT payload, written_at FROM credentials_snapshot WHERE id = 1"
                )
                row = cur.fetchone()
                if not row:
                    return None
                payload, written_at = row
                if not isinstance(payload, dict):
                    return None
                payload["snapshot_age_seconds"] = round(
                    time.time() - int(written_at), 1
                )
                payload["written_at"] = int(written_at)
                payload["from_postgres"] = True
                return payload
    except Exception:
        return None


# ─────────────────────────────────────────────────────────────────────
# Walker health — every scheduled walker writes a start row at the top
# of its run and updates the same row with the outcome at the end via
# try/finally. Lets /mpts and future per-walker pages render a stale
# banner instead of silently serving last-good when the worker has been
# failing for weeks. Pattern triggered by 2026-05-27 mpt_snapshot
# investigation (11 of last 13 walks silently failed).
# ─────────────────────────────────────────────────────────────────────


# ─────────────────────────────────────────────────────────────────────
# walker_runs: append-only run history behind walker_health.
# ─────────────────────────────────────────────────────────────────────
#
# WHY NO SAVEPOINT (Charlie asked for "SAVEPOINT, or a separate short
# transaction"). _get_writer_conn() opens with autocommit=True, and its own
# comment warns that "adding SET LOCAL / prepared statements would silently
# break" because the cached conn may run through PgBouncer in transaction
# mode. A SAVEPOINT requires an explicit transaction block, which is exactly
# what that warning forbids -- it would trade a history bug for a pooling
# bug. Autocommit already gives every statement its own short transaction,
# so the walker_health write is committed and done before any walker_runs
# statement is issued. What was missing is the try/except, below.
#
# A failed statement under autocommit does NOT leave the connection in an
# aborted state, so these helpers deliberately do NOT drop the cached conn
# the way _writer_execute_with_retry does. Dropping it would churn the
# writer socket on every walker run during the window before the migration
# lands, which is self-inflicted damage from a monitoring table.
WALKER_RUNS_RETENTION_DAYS = 30

# Logs ONCE per process, not once per run. A missing table would otherwise
# emit a line on every walker start across ~20k runs/day and bury the
# signal it is trying to raise.
_walker_runs_degraded = False


def _walker_runs_write(label, do_write):
    """Run one walker_runs statement in ISOLATION from walker_health.

    Returns do_write's value, or None on any failure. History is
    observability: a monitoring table that can fail a production walker is
    worse than no table, so every failure here is swallowed after one log
    line and the walker continues.
    """
    global _walker_runs_degraded
    if psycopg is None or not pg_available():
        return None
    conn = _get_writer_conn()
    if conn is None:
        return None
    try:
        return do_write(conn)
    except Exception as e:  # noqa: BLE001 -- including UndefinedTable
        if not _walker_runs_degraded:
            _walker_runs_degraded = True
            _log_err(f"walker_runs_{label}_failed_history_disabled", e)
        return None


def _walker_runs_start(walker_name):
    """Open a walker_runs row. Returns its id, or None if history is down."""
    def _do(conn):
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO walker_runs (walker, started_at) "
                "VALUES (%s, now()) RETURNING id",
                (walker_name,),
            )
            row = cur.fetchone()
            return row[0] if row else None
    return _walker_runs_write("start", _do)


def _walker_runs_finish(walker_name, ok, note=None):
    """Close this walker's most recent OPEN row.

    Looked up by name rather than by an id the caller holds, because six
    shell wrappers call _start and _end in SEPARATE python processes
    (python -c "import db; db.write_walker_health_end(...)"):
    run_auto_pull_mac.sh, run_is_bot_writer.sh, run_lending_snapshot.sh,
    run_pg_backup_canary.sh, run_refresh_ofac_sdn.sh,
    run_route_5xx_rate_walker.sh. An in-process handle would be lost for
    every one of them.

    If no open row exists -- a walker that called end without start, or one
    whose start happened before this table existed -- a COMPLETED row is
    inserted instead, mirroring how write_walker_health_end UPSERTs so a
    walker that forgot start is not invisible.
    """
    note = (note or None)
    if note is not None:
        note = str(note)[:500]

    def _do(conn):
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE walker_runs SET finished_at = now(), ok = %s, "
                "       note = %s "
                " WHERE id = (SELECT id FROM walker_runs "
                "              WHERE walker = %s AND finished_at IS NULL "
                "              ORDER BY started_at DESC LIMIT 1) "
                "RETURNING id",
                (bool(ok), note, walker_name),
            )
            if cur.fetchone() is not None:
                return True
            cur.execute(
                "INSERT INTO walker_runs "
                "  (walker, started_at, finished_at, ok, note) "
                "VALUES (%s, now(), now(), %s, %s)",
                (walker_name, bool(ok), note),
            )
            return True
    return _walker_runs_write("finish", _do)


def _walker_runs_sweep_if_due():
    """Delete rows older than WALKER_RUNS_RETENTION_DAYS, at most ONCE A DAY.

    The fleet does roughly 20k runs/day; a scan-and-delete on every run
    would be absurd (Charlie, 2026-12-01). The sweep is CLAIMED with a
    single atomic UPDATE ... RETURNING against a one-row table, so whichever
    process wins does the delete and everyone else that day gets zero rows
    back and skips it. No cron entry, no extra unit, and no two hosts
    sweeping at once.

    Called from the END of a run, never the start: a walker should not pay
    for maintenance before doing its job.
    """
    def _do(conn):
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE walker_runs_retention SET last_swept_at = now() "
                " WHERE last_swept_at < now() - interval '1 day' "
                "RETURNING last_swept_at"
            )
            if cur.fetchone() is None:
                return 0          # someone already swept today
            cur.execute(
                "DELETE FROM walker_runs "
                " WHERE started_at < now() - make_interval(days => %s)",
                (WALKER_RUNS_RETENTION_DAYS,),
            )
            return cur.rowcount or 0
    return _walker_runs_write("sweep", _do)


def write_walker_health_start(walker_name, cadence_seconds=None):
    """UPSERT walker_health at the top of a walker run. Sets
    last_run_started=now(), last_run_ok=False, and last_run_message to
    the sentinel 'run_in_progress' so readers can distinguish "walker
    crashed silently" (ok=False + real message) from "walker still
    running" (ok=False + 'run_in_progress' + last_run_completed IS NULL).
    consecutive_failures is NOT touched here; the end-of-run write owns it.

    Charlie ruling 2026-09-22 Tue 22:00 ET: prior version cleared
    last_run_message to NULL at start, which slipped past the
    write_walker_health_end blank-message guard (guard applies only to
    end-of-run writes). A reader that queried between start and end saw
    ok=False + empty message — indistinguishable from a real silent
    failure. Motivating incident: whales_summary_walker at 01:49 UTC
    2026-09-23 caught mid-run by the Tuesday-close analytics pull.

    cadence_seconds: walker's self-declared expected run frequency
    (mirrors its launchd plist StartInterval). When provided, /walker_health
    uses it to compute per-row staleness thresholds. None leaves the
    existing value untouched (lets a partial rollout coexist with already-
    declared walkers).

    Silent no-op when PG isn't configured."""
    def _do(conn):
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO walker_health "
                "  (walker_name, last_run_started, last_run_ok, "
                "   last_run_message, cadence_seconds) "
                "VALUES (%s, now(), false, 'run_in_progress', %s) "
                "ON CONFLICT (walker_name) DO UPDATE SET "
                "  last_run_started = EXCLUDED.last_run_started, "
                "  last_run_ok = false, "
                "  last_run_completed = NULL, "
                "  last_run_message = 'run_in_progress', "
                "  cadence_seconds = COALESCE(EXCLUDED.cadence_seconds, walker_health.cadence_seconds)",
                (walker_name, cadence_seconds),
            )
    _writer_execute_with_retry(f"write_walker_health_start[{walker_name}]", _do)
    # AFTER the health write, in its own statement, and unable to affect it.
    _walker_runs_start(walker_name)


def pause_walker(walker_name, reason=None):
    """Pause a walker: drop its cadence AND close any in-flight row.

    Pausing is expressed as `cadence_seconds = NULL` (the house
    convention — l1_pager's walker_stale skips rows without a cadence,
    so a paused walker stops being reported as overdue while staying
    listed in /walker_health).

    The bug this fixes (found 2026-10-15): dropping the cadence was the
    ONLY thing pausing did, so if the walker was paused while a run was
    in flight, its row kept `last_run_message='run_in_progress'` and
    `last_run_completed IS NULL` FOREVER. `supply_escrow_walker` sat
    that way for 17.5h — and because the row also carried
    `consecutive_failures=3`, it satisfied walker_failing's threshold
    while being deliberately paused. So the pause simultaneously
    produced a false FAILING page and an un-closable in-flight row.

    Closing the row as "paused" is therefore part of pausing, not a
    separate cleanup step.

    Deliberately NOT done here:
      - `last_run_ok` is left alone. A paused run neither succeeded nor
        failed; forcing ok=true would assert a success that never
        happened, and `last_success_at` would then lie to walker_stale.
      - `consecutive_failures` / `last_failure_at` are left alone. The
        failure history is real and the next successful run zeroes it.
        Resetting here would erase evidence of why it was paused.
      - `last_run_completed` uses COALESCE, so an already-closed row
        keeps its true completion time instead of being restamped.

    Returns True on success, False when PG isn't configured or the
    walker has no row. Never raises — pausing must not be able to take
    down the caller.
    """
    stamp = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    message = (f"paused {stamp}: {reason}" if reason
               else f"paused {stamp}")
    conn = _get_writer_conn()
    if conn is None:
        return False
    try:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE walker_health "
                "   SET cadence_seconds = NULL, "
                "       last_run_completed = COALESCE(last_run_completed, now()), "
                "       last_run_message = %s "
                " WHERE walker_name = %s",
                (message, walker_name),
            )
            return cur.rowcount > 0
    except Exception as e:  # noqa: BLE001
        _log_err("pause_walker_failed", e)
        return False


def pause_walker(walker_name, reason=None, today=None):
    """Pause a walker: NULL its cadence AND close any in-flight row.

    Pausing is expressed as cadence_seconds = NULL. That is what makes
    l1_pager's walker_stale skip the row (and, from 2026-10-15,
    walker_failing too), and the scope-declaration seeder deliberately
    cannot do it — see xrpl-dashboard-walker.

    The half that was missing until 2026-10-15: a walker paused while a
    run was IN FLIGHT kept last_run_message='run_in_progress' with
    last_run_completed IS NULL forever, because nothing ever called
    write_walker_health_end. supply_escrow_walker sat that way for 17.5h
    (paused 2026-10-14 14:39Z) looking identical to a walker wedged
    mid-run. So pausing now CLOSES the row, stamping the reason.

    Why not route this through write_walker_health_end(ok=...):
      - ok=True would assert a run succeeded that did not — and would
        stamp last_success_at=now(), making a paused walker look freshly
        healthy forever, which is worse than the bug being fixed.
      - ok=False would increment consecutive_failures and stamp
        last_failure_at, manufacturing a failure out of an operator
        action (and that function raises on a blank message by design).
    Paused is a third state: not success, not failure. last_run_ok is
    left exactly as it was, consecutive_failures and last_failure_at are
    untouched (honest history — the next successful run zeroes them),
    and the MESSAGE carries the truth. COALESCE means an already-closed
    row keeps its original completion time rather than being back-dated
    to the pause.

    Returns True on success, False when PG is unavailable or the walker
    has no row — never raises, so a pause cannot take down a caller.
    """
    conn = _get_writer_conn()
    if conn is None:
        return False
    today = today or datetime.date.today()
    note = f"paused {today.isoformat()}"
    if reason:
        note = f"{note}: {reason}"
    try:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE walker_health SET cadence_seconds = NULL, "
                "  last_run_completed = COALESCE(last_run_completed, now()), "
                "  last_run_message = %s "
                " WHERE walker_name = %s",
                (note, walker_name),
            )
            return cur.rowcount > 0
    except Exception as e:  # noqa: BLE001
        _log_err("pause_walker_failed", e)
        return False


def write_walker_health_end(walker_name, ok, message=None, findings_count=None,
                            alive=False):
    """Update walker_health with the run outcome. On ok=True: stamps
    last_success_at=now() and zeroes consecutive_failures. On ok=False:
    stamps last_failure_at=now() and increments consecutive_failures.
    The row must already exist (start-of-run write created it); if not,
    we still UPSERT so a walker that forgot to call start isn't invisible.
    Silent no-op when PG isn't configured.

    findings_count is a distinct signal from ok/consecutive_failures: a
    walker whose job is to surface vulnerabilities (pip_audit_walker) can
    complete cleanly AND report N findings — that's ok=True + findings_count=N.
    Only true run failures (crash/timeout/subprocess broke) set ok=False
    and increment consecutive_failures. Pass None (default) to leave the
    column untouched; pass 0 to explicitly clear it after fixes land.

    alive=True means "this run COMPLETED and reported, so the walker proved
    it is alive" — it advances last_success_at even on ok=False. That column
    is what l1_pager's walker_stale reads (row age > max(cadence*3, 24h)), so
    for a canary whose JOB is to report findings, ok=False on every run would
    otherwise freeze last_success_at and page for a walker that is running
    perfectly. consecutive_failures and findings_count are untouched by this
    flag, so paging on the findings axis is unchanged, and a run that CRASHES
    never reaches this function at all — a genuinely dead walker still goes
    stale, which is the property that makes the signal worth having.

    Default False: a plain failure must NOT advance last_success_at, or
    last_success_at would lie to walker_stale.

    Charlie ruling 2026-09-21: a blank last_run_message on ok=False is
    a bug in the walker, not just the run. Fail LOUD here — the walker
    must always name why it failed. The exception surfaces the caller
    file:line in tracebacks; fix the walker to pass a real message
    (exception type, upstream code, whatever it knows) before it can
    stamp a failure. Empty-string equivalents (None, "", whitespace)
    all count as blank.
    """
    if not ok:
        if message is None or not str(message).strip():
            raise ValueError(
                f"write_walker_health_end[{walker_name}]: ok=False requires a "
                f"non-blank message. A blank failure is a bug in the walker "
                f"— name why it failed (exception type, upstream code, etc.). "
                f"See db.py write_walker_health_end docstring."
            )
    def _do(conn):
        with conn.cursor() as cur:
            if ok:
                cur.execute(
                    "INSERT INTO walker_health "
                    "  (walker_name, last_run_started, last_run_completed, "
                    "   last_run_ok, last_run_message, last_success_at, "
                    "   consecutive_failures, findings_count) "
                    "VALUES (%s, now(), now(), true, %s, now(), 0, %s) "
                    "ON CONFLICT (walker_name) DO UPDATE SET "
                    "  last_run_completed = now(), "
                    "  last_run_ok = true, "
                    "  last_run_message = EXCLUDED.last_run_message, "
                    "  last_success_at = now(), "
                    "  consecutive_failures = 0, "
                    "  findings_count = EXCLUDED.findings_count",
                    (walker_name, message, findings_count),
                )
            else:
                # Fixed literals only — no caller data is interpolated here.
                _alive_col = "last_success_at, " if alive else ""
                _alive_val = "now(), " if alive else ""
                _alive_set = "  last_success_at = now(), " if alive else ""
                cur.execute(
                    "INSERT INTO walker_health "
                    "  (walker_name, last_run_started, last_run_completed, "
                    "   last_run_ok, last_run_message, last_failure_at, "
                    f"   {_alive_col}consecutive_failures, findings_count) "
                    f"VALUES (%s, now(), now(), false, %s, now(), {_alive_val}1, %s) "
                    "ON CONFLICT (walker_name) DO UPDATE SET "
                    "  last_run_completed = now(), "
                    "  last_run_ok = false, "
                    "  last_run_message = EXCLUDED.last_run_message, "
                    "  last_failure_at = now(), "
                    f"{_alive_set}"
                    "  consecutive_failures = walker_health.consecutive_failures + 1, "
                    "  findings_count = EXCLUDED.findings_count",
                    (walker_name, message, findings_count),
                )
    _writer_execute_with_retry(f"write_walker_health_end[{walker_name}]", _do)
    # AFTER the health write, each in its own autocommit statement, and
    # unable to affect it. The sweep runs at END of a run, never at the
    # start: a walker should not pay for maintenance before doing its job.
    _walker_runs_finish(walker_name, ok, message)
    _walker_runs_sweep_if_due()


# Latched once per process: None = unknown, True = present, False = absent.
# False means a DB rollback removed the column while this code is deployed;
# the writer then no-ops silently after ONE log line instead of shouting on
# every checkpoint of every long walk.
_PROGRESS_COLUMN_PRESENT = None


def _is_undefined_column(exc) -> bool:
    """True for PostgreSQL 42703 undefined_column, however it is wrapped."""
    sqlstate = getattr(getattr(exc, "diag", None), "sqlstate", None)
    if sqlstate == "42703":
        return True
    return exc.__class__.__name__ == "UndefinedColumn"


def write_walker_health_progress(walker_name, message=None):
    """Stamp liveness DURING a long run. NEVER a success signal.

    Touches last_progress_at and (optionally) last_run_message ONLY.
    Deliberately does NOT touch last_success_at, last_run_ok,
    last_failure_at, consecutive_failures or findings_count: advancing
    freshness mid-pass would claim a half-rebuilt dataset is current,
    which is the defect already on record against
    dockvault_mirror_freshness_canary advancing last_success_at on a
    FAILED run. A reader wanting freshness must still use
    last_success_at; this column only answers "is the process alive".

    Why it exists: rank_amms' daily full re-rank is a DESIGNED ~157-minute
    pass (run_rank_amms.sh auto-resets past 20h), and between
    write_walker_health_start and write_walker_health_end the row carried
    no liveness at all -- so a correct long pass was indistinguishable
    from a wedged one.

    NO RUNTIME DDL (Charlie ruling 2026-12-03). The column comes only from
    migrations/2026_12_03_walker_health_last_progress_at.sql. An
    `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` here would take a brief
    ACCESS EXCLUSIVE lock on walker_health -- the table every walker in
    the fleet writes on every tick -- even when the column already
    exists. Instead this tolerates the column being absent: it latches a
    module flag, logs ONCE, and no-ops thereafter, which also makes a
    rollback order-independent (the column can be dropped while this code
    is still deployed without breaking any walker).

    Keep the 'run_in_progress' prefix on any message passed here: that is
    the sentinel write_walker_health_start sets and _walker_run_state
    matches on, so a progress message that drops it would flip run_state
    from 'running' to 'failed'.

    Silent no-op when PG isn't configured, like its two siblings.
    """
    global _PROGRESS_COLUMN_PRESENT
    if not pg_available():
        return
    if _PROGRESS_COLUMN_PRESENT is False:
        return

    def _do(conn):
        global _PROGRESS_COLUMN_PRESENT
        if _PROGRESS_COLUMN_PRESENT is False:
            return
        with conn.cursor() as cur:
            try:
                cur.execute(
                    "UPDATE walker_health "
                    "   SET last_progress_at = now(), "
                    "       last_run_message = COALESCE(%s, last_run_message) "
                    " WHERE walker_name = %s",
                    (message, walker_name),
                )
            except Exception as exc:  # noqa: BLE001
                if not _is_undefined_column(exc):
                    raise
                # Column absent (rolled back migration). Clear the aborted
                # transaction, latch, log once, never shout again.
                _PROGRESS_COLUMN_PRESENT = False
                try:
                    conn.rollback()
                except Exception:  # noqa: BLE001
                    pass
                _log_err(
                    f"write_walker_health_progress[{walker_name}]",
                    "walker_health.last_progress_at is absent; progress "
                    "heartbeats disabled for this process. Apply "
                    "migrations/2026_12_03_walker_health_last_progress_at.sql "
                    "to re-enable.",
                )
                return
        _PROGRESS_COLUMN_PRESENT = True

    _writer_execute_with_retry(
        f"write_walker_health_progress[{walker_name}]", _do)


def _walker_run_state(last_run_ok, last_run_completed, last_run_message):
    """Tri-state run status (Charlie ruling 2026-09-25, item: run_in_progress
    != ok=false). walker_health uses last_run_ok=False as BOTH the in-flight
    marker (start-of-run) AND the failure marker (end-of-run failure) — so a
    long-running walker (e.g. supply_escrow_walker's ~14.7min full-ledger walk
    on a 15min cadence) shows ok=False almost continuously and reads as
    'failed' to any glance, inviting repeated false re-diagnosis.

    This derives an honest tri-state WITHOUT changing the stored columns
    (so nothing downstream that keys on last_run_ok/consecutive_failures
    breaks):
      - 'running'  = start written, no end yet
                     (last_run_ok=False AND last_run_completed IS NULL
                      AND last_run_message == 'run_in_progress')
      - 'ok'       = last_run_ok is True
      - 'failed'   = last_run_ok is False with a completed run (real failure)
    The pager already keys on consecutive_failures (which start-of-run never
    increments), so this is purely to stop humans mis-reading the row."""
    if last_run_ok:
        return "ok"
    # startswith, not ==: write_walker_health_progress() appends detail to the
    # sentinel during a long run ('run_in_progress cursor=900/31496 pct=2.9'),
    # and an exact-equality test would read a correctly-progressing walker as
    # 'failed' the moment it stamped its first checkpoint (2026-12-03).
    if last_run_completed is None and (last_run_message or "").startswith("run_in_progress"):
        return "running"
    return "failed"


def read_walker_health_all():
    """Return every walker_health row as a list of dicts (alphabetical by
    walker_name). Each row includes `last_success_age_seconds`,
    `cadence_seconds`, and a derived `run_state` (ok|running|failed) so
    /walker_health can compute per-row severity without a second query and
    without mis-reading an in-flight long walk as failed. Returns [] when PG
    is unavailable."""
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT walker_name, last_run_started, last_run_completed, "
                    "       last_run_ok, last_run_message, "
                    "       last_success_at, last_failure_at, "
                    "       consecutive_failures, cadence_seconds, "
                    "       findings_count, last_progress_at "
                    "  FROM walker_health "
                    "  ORDER BY walker_name"
                )
                rows = cur.fetchall()
                now = time.time()
                out = []
                for row in rows:
                    last_success_at = row[5]
                    age_secs = (
                        now - last_success_at.timestamp()
                        if last_success_at is not None else None
                    )
                    out.append({
                        "walker_name": row[0],
                        "last_run_started": row[1],
                        "last_run_completed": row[2],
                        "last_run_ok": row[3],
                        "last_run_message": row[4],
                        "last_success_at": last_success_at,
                        "last_failure_at": row[6],
                        "consecutive_failures": row[7],
                        "cadence_seconds": row[8],
                        "findings_count": row[9],
                        "last_progress_at": row[10],
                        "last_success_age_seconds": (
                            round(age_secs, 1) if age_secs is not None else None
                        ),
                        "run_state": _walker_run_state(row[3], row[2], row[4]),
                    })
                return out
    except Exception:
        return []


def read_walker_health(walker_name):
    """Return the walker_health row as a dict, or None when PG is
    unavailable / row missing. Adds `last_success_age_seconds` for
    template staleness checks."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT last_run_started, last_run_completed, "
                    "       last_run_ok, last_run_message, "
                    "       last_success_at, last_failure_at, "
                    "       consecutive_failures, findings_count "
                    "  FROM walker_health WHERE walker_name = %s",
                    (walker_name,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                last_success_at = row[4]
                age_secs = None
                if last_success_at is not None:
                    age_secs = (
                        time.time() - last_success_at.timestamp()
                    )
                return {
                    "walker_name": walker_name,
                    "last_run_started": row[0],
                    "last_run_completed": row[1],
                    "last_run_ok": row[2],
                    "last_run_message": row[3],
                    "last_success_at": last_success_at,
                    "last_failure_at": row[5],
                    "consecutive_failures": row[6],
                    "findings_count": row[7],
                    "last_success_age_seconds": (
                        round(age_secs, 1) if age_secs is not None else None
                    ),
                    "run_state": _walker_run_state(row[2], row[1], row[3]),
                }
    except Exception:
        return None


def write_changes_envelope(snapshot_date, envelope):
    """UPSERT one daily /changes envelope. `snapshot_date` is a date object;
    `envelope` is the dict returned by changes_builder.build_changes_for_date().
    `change_count` is denormalized for cheap sitemap / homepage-strip listing.

    Silent no-op when PG isn't configured (walker will crash-loud upstream
    when it hits pg_connect first)."""
    def _do(conn):
        n = len(envelope.get("changes") or [])
        payload = json.dumps(envelope, sort_keys=False)
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO changes_envelopes "
                "  (snapshot_date, envelope, change_count) "
                "VALUES (%s, %s::jsonb, %s) "
                "ON CONFLICT (snapshot_date) DO UPDATE SET "
                "  envelope = EXCLUDED.envelope, "
                "  generated_at_utc = NOW(), "
                "  change_count = EXCLUDED.change_count",
                (snapshot_date, payload, n),
            )
    _writer_execute_with_retry(
        f"write_changes_envelope[{snapshot_date}]", _do,
    )


def read_changes_envelope(snapshot_date):
    """Return the envelope dict for `snapshot_date` (date or ISO string),
    or None when PG is unavailable or the row is missing."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT envelope FROM changes_envelopes "
                    "WHERE snapshot_date = %s",
                    (snapshot_date,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                env = row[0]
                if isinstance(env, str):
                    env = json.loads(env)
                return env
    except Exception:
        return None


def read_changes_envelopes_batch(limit=30):
    """Return [(iso_date, envelope_dict), ...] newest-first in ONE round-trip.

    Why this exists (Charlie 2026-10-07): /changes.xml used to call
    read_changes_envelope_dates() once and then read_changes_envelope() per
    date -- 1 + 30 = 31 SERIAL round-trips to remote Neon. Each is ~450ms of
    pure latency from Render, so a cold build took ~15s and raced the route
    canary's 15.0s timeout (network_ReadTimeout, 2026-10-07 06:06 ET). Same
    rows, same order, one query.

    Returns [] when PG is unavailable -- same contract as the two functions
    it replaces, so a DB outage still degrades to an empty feed rather than
    an exception.
    """
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT snapshot_date, envelope FROM changes_envelopes "
                    "ORDER BY snapshot_date DESC LIMIT %s",
                    (limit,),
                )
                out = []
                for row in cur.fetchall():
                    d, env = row[0], row[1]
                    if isinstance(env, str):
                        try:
                            env = json.loads(env)
                        except Exception:
                            env = None
                    out.append((d.isoformat(), env))
                return out
    except Exception:
        return []


def read_changes_envelope_dates(limit=90):
    """Return sorted (newest-first) list of snapshot_date ISO strings
    with envelopes available. Empty list when PG is unavailable."""
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT snapshot_date FROM changes_envelopes "
                    "ORDER BY snapshot_date DESC LIMIT %s",
                    (limit,),
                )
                return [r[0].isoformat() for r in cur.fetchall()]
    except Exception:
        return []


def read_latest_bridge_signers():
    """Return the most recent bridge_signer_history row as a dict, or
    None when PG is unavailable / table empty. Used by /sidechain to
    render quorum + signer count + (for uniform weights) the M-of-N
    framing visitors actually understand."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT ledger_index, close_time, quorum, signer_count, "
                    "       signer_entries, tx_hash "
                    "  FROM bridge_signer_history "
                    " ORDER BY ledger_index DESC LIMIT 1"
                )
                row = cur.fetchone()
                if not row:
                    return None
                return {
                    "ledger_index": row[0],
                    "close_time": row[1],
                    "quorum": row[2],
                    "signer_count": row[3],
                    "signer_entries": row[4],
                    "tx_hash": row[5],
                }
    except Exception:
        return None


def read_bridge_signer_rotations():
    """Return every observed SignerListSet rotation (tx_hash != 'BOOTSTRAP')
    ordered oldest → newest, with the prior row's signer_count and quorum
    attached for diff display. The bootstrap row participates as the
    "previous state" for the first rotation but is not itself returned.

    Empty list when PG unavailable, table empty, or no real rotations
    have been observed yet."""
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT ledger_index, close_time, quorum, signer_count, "
                    "       tx_hash "
                    "  FROM bridge_signer_history "
                    " ORDER BY ledger_index ASC"
                )
                rows = cur.fetchall()
                out = []
                prev = None
                for r in rows:
                    if r[4] == "BOOTSTRAP":
                        prev = (r[3], r[2])
                        continue
                    out.append({
                        "ledger_index": r[0],
                        "close_time": r[1],
                        "quorum": r[2],
                        "signer_count": r[3],
                        "tx_hash": r[4],
                        "prev_signer_count": prev[0] if prev else None,
                        "prev_quorum": prev[1] if prev else None,
                    })
                    prev = (r[3], r[2])
                return out
    except Exception:
        return []


# ─────────────────────────────────────────────────────────────────────
# /permissioned-domains (XLS-80) — Phase 1: walker writes, no UI yet.
# Append-only history: one row per (snapshot_date, domain_id) and one
# audit row per walker pass in permissioned_domain_walker_runs.
# ─────────────────────────────────────────────────────────────────────


def write_permissioned_domains(rows, fetched_at_iso, snapshot_date):
    """Insert today's snapshot rows into permissioned_domains. Idempotent:
    ON CONFLICT (snapshot_date, domain_id) DO NOTHING so same-day re-runs
    don't duplicate. Silent no-op when PG isn't configured. Empty `rows`
    is valid (zero domains found today)."""
    if not pg_available():
        return
    conn = _get_writer_conn()
    if conn is None:
        return
    try:
        with conn.cursor() as cur:
            for r in rows or []:
                cur.execute(
                    "INSERT INTO permissioned_domains ("
                    "  snapshot_date, domain_id, owner_account, sequence, "
                    "  accepted_credentials, cred_count, previous_txn_id, "
                    "  ledger_close_time, fetched_at_iso"
                    ") VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s) "
                    "ON CONFLICT (snapshot_date, domain_id) DO NOTHING",
                    (
                        snapshot_date,
                        r["domain_id"],
                        r["owner_account"],
                        r["sequence"],
                        json.dumps(r.get("accepted_credentials") or [], default=str),
                        r["cred_count"],
                        r.get("previous_txn_id"),
                        r["ledger_close_time"],
                        fetched_at_iso,
                    ),
                )
        conn.commit()
    except Exception as e:
        _log_err("write_permissioned_domains_failed", e)
        _drop_writer_conn()


def write_permissioned_domain_walker_run(metadata, snapshot_date):
    """Upsert one row per snapshot_date into permissioned_domain_walker_runs.
    Same-day second invocation overwrites with the newer pass (latest
    duration_ms / domains_found wins). Silent no-op when PG isn't configured."""
    if not pg_available():
        return
    conn = _get_writer_conn()
    if conn is None:
        return
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO permissioned_domain_walker_runs ("
                "  snapshot_date, fetched_at_iso, seed_set_size, "
                "  accounts_queried, domains_found, exhausted, "
                "  walker_duration_ms, notes"
                ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (snapshot_date) DO UPDATE SET "
                "  fetched_at_iso = EXCLUDED.fetched_at_iso, "
                "  seed_set_size = EXCLUDED.seed_set_size, "
                "  accounts_queried = EXCLUDED.accounts_queried, "
                "  domains_found = EXCLUDED.domains_found, "
                "  exhausted = EXCLUDED.exhausted, "
                "  walker_duration_ms = EXCLUDED.walker_duration_ms, "
                "  notes = EXCLUDED.notes",
                (
                    snapshot_date,
                    metadata["fetched_at_iso"],
                    metadata["seed_set_size"],
                    metadata["accounts_queried"],
                    metadata["domains_found"],
                    metadata["exhausted"],
                    metadata["walker_duration_ms"],
                    metadata.get("notes"),
                ),
            )
        conn.commit()
    except Exception as e:
        _log_err("write_permissioned_domain_walker_run_failed", e)
        _drop_writer_conn()


def read_permissioned_domains_latest():
    """Return the most recent snapshot row per domain_id. Empty list when
    PG unavailable or table empty (which is the expected steady state
    until XLS-80 adoption begins)."""
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT DISTINCT ON (domain_id) "
                    "  snapshot_date, domain_id, owner_account, sequence, "
                    "  accepted_credentials, cred_count, previous_txn_id, "
                    "  ledger_close_time, fetched_at_iso "
                    "FROM permissioned_domains "
                    "ORDER BY domain_id, snapshot_date DESC"
                )
                cols = [c.name for c in cur.description]
                return [dict(zip(cols, row)) for row in cur.fetchall()]
    except Exception:
        return []


def read_permissioned_domain_walker_runs(limit=30):
    """Return the most recent walker-run metadata rows, newest first.
    Phase 2's empty-state copy reads off this — last run, scan size,
    duration, exhaustion flag. Empty list when PG unavailable."""
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT snapshot_date, fetched_at_iso, seed_set_size, "
                    "  accounts_queried, domains_found, exhausted, "
                    "  walker_duration_ms, notes "
                    "FROM permissioned_domain_walker_runs "
                    "ORDER BY snapshot_date DESC LIMIT %s",
                    (int(limit),),
                )
                cols = [c.name for c in cur.description]
                return [dict(zip(cols, row)) for row in cur.fetchall()]
    except Exception:
        return []


def read_permissioned_domain_events(limit=50, offset=0):
    """Phase 1: returns [] because the events table is intentionally empty
    until Phase 2/3 adds tx-history population. Helper exists now so Phase
    2 templates can import the consumer API without a follow-up change."""
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT tx_hash, tx_type, domain_id, owner_account, "
                    "  ledger_index, ledger_close_time, payload "
                    "FROM permissioned_domain_events "
                    "ORDER BY ledger_close_time DESC "
                    "LIMIT %s OFFSET %s",
                    (int(limit), int(offset)),
                )
                cols = [c.name for c in cur.description]
                return [dict(zip(cols, row)) for row in cur.fetchall()]
    except Exception:
        return []


def read_rlusd_state_cache():
    """Return (payload_dict, written_at_epoch) or (None, None) when PG is
    unavailable / table empty. Powers the SSR cold-start fallback on /rlusd
    so visitors never see a blank treasury page when the live fetch fails."""
    if not pg_available():
        return None, None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT payload, written_at FROM rlusd_state_cache WHERE id = 1"
                )
                row = cur.fetchone()
                if row:
                    return row[0], row[1]
    except Exception:
        pass
    return None, None


def write_whales_cache_daily_delta(hits_delta, misses_delta, blocked_delta=0):
    """Roll /whales in-process cache hit/miss deltas into a daily receipts row.

    Called on every cache miss (deltas since last flush) and opportunistically
    on cache hits when the last flush was >5min ago, so worker recycling only
    takes at most ~5min of unflushed hits to the grave. Residual undercount is
    honest and bounded; the whole point of these receipts is decision-grade
    evidence for the future API-gate conversation, so they need to be
    trustworthy rather than pretty.

    blocked_delta counts requests turned away by the temporary IL/Chrome-142
    fleet block before the cache is even consulted.

    Table auto-creates on first call — schema is tiny and this is best-effort
    telemetry, no separate migration warranted. Row shape:
    (date, hits, misses, blocked, last_updated). Multi-worker safe because the
    upsert does += delta, not = total.
    """
    if not pg_available():
        return False
    if hits_delta == 0 and misses_delta == 0 and blocked_delta == 0:
        return False
    conn = _get_writer_conn()
    if conn is None:
        return False
    try:
        with conn.cursor() as cur:
            cur.execute(
                "CREATE TABLE IF NOT EXISTS whales_cache_daily ("
                "    date DATE PRIMARY KEY,"
                "    hits BIGINT NOT NULL DEFAULT 0,"
                "    misses BIGINT NOT NULL DEFAULT 0,"
                "    blocked BIGINT NOT NULL DEFAULT 0,"
                "    last_updated TIMESTAMPTZ"
                ")"
            )
            cur.execute(
                "INSERT INTO whales_cache_daily "
                "    (date, hits, misses, blocked, last_updated) "
                "VALUES (CURRENT_DATE, %s, %s, %s, NOW()) "
                "ON CONFLICT (date) DO UPDATE SET "
                "    hits = whales_cache_daily.hits + EXCLUDED.hits, "
                "    misses = whales_cache_daily.misses + EXCLUDED.misses, "
                "    blocked = whales_cache_daily.blocked + EXCLUDED.blocked, "
                "    last_updated = EXCLUDED.last_updated",
                (hits_delta, misses_delta, blocked_delta),
            )
        return True
    except Exception as e:
        _log_err("write_whales_cache_daily_delta", e)
        return False


def write_analytics_cache_daily_delta(hits_delta, misses_delta):
    """Roll /analytics in-process cache hit/miss deltas into a daily receipts row.

    Deliberately parallel to write_whales_cache_daily_delta — same shape,
    separate table. Two mirror tables is minimal build; consolidation into a
    single page_cache_daily with a page column can happen if a third mirror
    ever appears. Row shape: (date, hits, misses, last_updated). Upsert
    does += delta, so multi-worker safe."""
    if not pg_available():
        return False
    if hits_delta == 0 and misses_delta == 0:
        return False
    conn = _get_writer_conn()
    if conn is None:
        return False
    try:
        with conn.cursor() as cur:
            cur.execute(
                "CREATE TABLE IF NOT EXISTS analytics_cache_daily ("
                "    date DATE PRIMARY KEY,"
                "    hits BIGINT NOT NULL DEFAULT 0,"
                "    misses BIGINT NOT NULL DEFAULT 0,"
                "    last_updated TIMESTAMPTZ"
                ")"
            )
            cur.execute(
                "INSERT INTO analytics_cache_daily "
                "    (date, hits, misses, last_updated) "
                "VALUES (CURRENT_DATE, %s, %s, NOW()) "
                "ON CONFLICT (date) DO UPDATE SET "
                "    hits = analytics_cache_daily.hits + EXCLUDED.hits, "
                "    misses = analytics_cache_daily.misses + EXCLUDED.misses, "
                "    last_updated = EXCLUDED.last_updated",
                (hits_delta, misses_delta),
            )
        return True
    except Exception as e:
        _log_err("write_analytics_cache_daily_delta", e)
        return False


def write_rlusd_state_cache(payload):
    """Upsert the single-row last-good cache. Called from rlusd_live's
    refresh loop after every successful full-supply build. Best-effort —
    failures stay silent so a PG hiccup never breaks the live refresh."""
    if not pg_available():
        return False
    conn = _get_writer_conn()
    if conn is None:
        return False
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO rlusd_state_cache (id, payload, written_at) "
                "VALUES (1, %s::jsonb, %s) "
                "ON CONFLICT (id) DO UPDATE SET "
                "    payload = EXCLUDED.payload, "
                "    written_at = EXCLUDED.written_at",
                (json.dumps(payload, default=str), int(time.time())),
            )
        return True
    except Exception:
        return False


def write_rlusd_supply_history(payload):
    """Append/refresh today's RLUSD supply row in rlusd_supply_history.

    Called from signed_snapshot.collect_metrics() with the same payload
    already read out of rlusd_state_cache for the per-cycle metrics.
    Idempotent on snapshot_date — same-day re-runs UPSERT the latest
    values from the most recent cache refresh.

    snapshot_date and written_at_iso are both derived from
    payload['fetched_at'] (epoch seconds) — the data's own freshness
    timestamp, not now(). See feedback_history_flip_cadence_rule.md
    for the underlying principle.

    Best-effort: returns True on success, False on any failure (PG
    unavailable, payload missing required keys, etc.). Never raises —
    a logging hiccup here must not break the daily snapshot pass.
    """
    if not pg_available():
        return False
    if not isinstance(payload, dict):
        return False
    xrpl_branch = payload.get("xrpl") or {}
    eth_branch = payload.get("eth") or {}
    xrpl_supply = xrpl_branch.get("supply")
    eth_supply = eth_branch.get("supply")
    fetched_at = payload.get("fetched_at")
    if xrpl_supply is None or eth_supply is None or fetched_at is None:
        return False
    try:
        fetched_dt = datetime.datetime.fromtimestamp(
            int(fetched_at), tz=datetime.timezone.utc
        )
    except (TypeError, ValueError, OSError):
        return False
    snapshot_date = fetched_dt.date()
    written_at_iso = fetched_dt.isoformat()
    # eth_mints_24h / eth_burns_24h in the history table mean UTC calendar day
    # for the row's snapshot_date, NOT the trailing-24h rolling number the live
    # /rlusd footer shows. The eth_branch payload carries both: `mints_24h`
    # (rolling, for live) and `mints_calendar_today` (today's UTC day so far,
    # for the row we're writing here). Same for burns. See
    # project_xrpldashboard_rlusd_false_flat_2026-07-17 + Charlie's 2026-07-18
    # calendar-day mandate ("row labeled with a date is a claim about that
    # date"). Old rows carried trailing-24h wearing date labels — accidentally
    # correct on days near midnight, off by up to a full day otherwise.
    eth_mints_today = eth_branch.get("mints_calendar_today")
    eth_burns_today = eth_branch.get("burns_calendar_today")
    # XRPL side: net supply change from gateway_balances snapshot-diff
    # (Option A). Mirrors ETH structure — the "_today" value is used for
    # today's row, "_prev" finalizes yesterday's row below. See
    # rlusd_xrpl_option_a.py for the boundary semantics.
    xrpl_net_change_today = xrpl_branch.get("net_change_calendar_today")
    conn = _get_writer_conn()
    if conn is None:
        return False
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO rlusd_supply_history ("
                "    snapshot_date, xrpl_supply, eth_supply, total_supply, "
                "    xrpl_holders, eth_holders, "
                "    xrpl_mints_24h, xrpl_burns_24h, xrpl_net_change_24h, "
                "    eth_mints_24h, eth_burns_24h, "
                "    written_at_iso"
                ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (snapshot_date) DO UPDATE SET "
                "    xrpl_supply         = EXCLUDED.xrpl_supply, "
                "    eth_supply          = EXCLUDED.eth_supply, "
                "    total_supply        = EXCLUDED.total_supply, "
                "    xrpl_holders        = EXCLUDED.xrpl_holders, "
                "    eth_holders         = EXCLUDED.eth_holders, "
                "    xrpl_mints_24h      = EXCLUDED.xrpl_mints_24h, "
                "    xrpl_burns_24h      = EXCLUDED.xrpl_burns_24h, "
                "    xrpl_net_change_24h = EXCLUDED.xrpl_net_change_24h, "
                "    eth_mints_24h       = EXCLUDED.eth_mints_24h, "
                "    eth_burns_24h       = EXCLUDED.eth_burns_24h, "
                "    written_at_iso      = EXCLUDED.written_at_iso",
                (
                    snapshot_date,
                    float(xrpl_supply),
                    float(eth_supply),
                    float(xrpl_supply) + float(eth_supply),
                    xrpl_branch.get("holders"),
                    eth_branch.get("holders"),
                    # xrpl_mints_24h / xrpl_burns_24h intentionally None:
                    # the Option A net-change column replaces them
                    # semantically. Historical rows keep whatever they had
                    # (NULL after the 2026-07-17 migration).
                    None,
                    None,
                    xrpl_net_change_today,
                    eth_mints_today,
                    eth_burns_today,
                    written_at_iso,
                ),
            )
            # Finalize yesterday's row with its fully-closed calendar-day
            # totals — if the walker didn't happen to run exactly at 00:00Z,
            # yesterday's row was written with "today so far" values that
            # under-count the last few minutes of the day. Each cycle we
            # overwrite yesterday's cells with the finalized numbers.
            # Idempotent by construction (both Etherscan and gateway_balances
            # return the same figures for a closed day every time).
            eth_mints_prev = eth_branch.get("mints_calendar_prev")
            eth_burns_prev = eth_branch.get("burns_calendar_prev")
            xrpl_net_prev = xrpl_branch.get("net_change_calendar_prev")
            prev_date = snapshot_date - datetime.timedelta(days=1)
            # ETH pair — updated together (both derived from the same
            # Etherscan call). Skip if either failed.
            if eth_mints_prev is not None and eth_burns_prev is not None:
                cur.execute(
                    "UPDATE rlusd_supply_history SET "
                    "  eth_mints_24h = %s, "
                    "  eth_burns_24h = %s "
                    "WHERE snapshot_date = %s",
                    (eth_mints_prev, eth_burns_prev, prev_date),
                )
            # XRPL net change — independent RPC path, skip if it failed.
            # Split from the ETH UPDATE so a single-chain outage doesn't
            # hold up the other chain's finalization.
            if xrpl_net_prev is not None:
                cur.execute(
                    "UPDATE rlusd_supply_history SET "
                    "  xrpl_net_change_24h = %s "
                    "WHERE snapshot_date = %s",
                    (xrpl_net_prev, prev_date),
                )
        return True
    except Exception:
        return False


def write_snapshot_meta(meta):
    """Mirror the rollup of historical_snapshots/ into Postgres so Render
    can render the /institutional snapshot strip without access to the
    Mac's local directory. Single-row table; UPSERT on the fixed id=1.

    The payload's keys must match what _historical_snapshot_meta_from_disk()
    returns, because read_snapshot_meta() hands it straight to the template
    (which reads days_collected, accounts_tracked, pools_tracked,
    mpts_tracked, first_date). Renaming any of those breaks the strip."""
    if not meta:
        return
    conn = _get_writer_conn()
    if conn is None:
        raise WriterConnUnavailable("write_snapshot_meta: _get_writer_conn returned None")
    written_at = int(meta.get("written_at") or time.time())
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO historical_snapshot_meta (id, payload, written_at) "
                "VALUES (1, %s::jsonb, %s) "
                "ON CONFLICT (id) DO UPDATE SET "
                "    payload = EXCLUDED.payload, "
                "    written_at = EXCLUDED.written_at",
                (json.dumps(meta, default=str), written_at),
            )
    except Exception as e:
        _drop_writer_conn()
        _log_err_and_raise("write_snapshot_meta_failed", e)


def write_account_snapshots(snapshot_date, rows):
    """Mirror per-account snapshot rows (as returned by daily_snapshot.
    snapshot_accounts) into Postgres. Silent no-op when PG isn't
    configured. Errors drop the cached connection so the next call
    reconnects — never raises (worker JSON write must not be blocked
    by a flaky Postgres).

    snapshot_date: 'YYYY-MM-DD' string (matches the JSON filename so a
                   same-day rerun UPSERTs onto the same row set).
    rows: list of dicts from snapshot_accounts(); each row may carry
          balance_xrp/balance_drops/sequence/owner_count/trust_lines, or
          an `error` string when account_info failed.
    """
    if not rows:
        return
    conn = _get_writer_conn()
    if conn is None:
        return
    written_at = int(time.time())
    try:
        with conn.cursor() as cur:
            for r in rows:
                addr = r.get("address")
                if not addr:
                    continue
                trust_lines = r.get("trust_lines")
                trust_lines_json = (
                    json.dumps(trust_lines, default=str)
                    if trust_lines is not None else None
                )
                cur.execute(
                    "INSERT INTO historical_account_snapshots "
                    "(snapshot_date, address, name, category, balance_xrp, "
                    " balance_drops, sequence, owner_count, trust_lines, "
                    " error, written_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s) "
                    "ON CONFLICT (snapshot_date, address) DO UPDATE SET "
                    "    name = EXCLUDED.name, "
                    "    category = EXCLUDED.category, "
                    "    balance_xrp = EXCLUDED.balance_xrp, "
                    "    balance_drops = EXCLUDED.balance_drops, "
                    "    sequence = EXCLUDED.sequence, "
                    "    owner_count = EXCLUDED.owner_count, "
                    "    trust_lines = EXCLUDED.trust_lines, "
                    "    error = EXCLUDED.error, "
                    "    written_at = EXCLUDED.written_at",
                    (snapshot_date, addr, r.get("name"), r.get("category"),
                     r.get("balance_xrp"), r.get("balance_drops"),
                     r.get("sequence"), r.get("owner_count"),
                     trust_lines_json, r.get("error"), written_at),
                )
    except Exception as e:
        _log_err("write_account_snapshots_failed", e)
        _drop_writer_conn()


def read_snapshot_meta():
    """Return the snapshot-meta payload from Postgres, or None when PG is
    unavailable / table empty. Adds snapshot_age_seconds + from_postgres
    so /institutional can label freshness and source."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT payload, written_at FROM historical_snapshot_meta WHERE id = 1"
                )
                row = cur.fetchone()
                if not row:
                    return None
                payload, written_at = row
                if not isinstance(payload, dict):
                    return None
                payload["snapshot_age_seconds"] = round(
                    time.time() - int(written_at), 1
                )
                payload["from_postgres"] = True
                return payload
    except Exception:
        return None


# Sources we trust enough to never let a `derived:*` importer overwrite.
# Ordered loosely by trust, but the only check that matters is the
# membership test below.
_CURATED_LABEL_SOURCES = frozenset({"manual", "xrpscan", "bithomp", "toml"})


def upsert_account_label(address, name, source, category=None,
                         confidence=None, extra=None):
    """Insert or update one account label.
    - Curated sources (manual / xrpscan / bithomp) always win: they
      overwrite anything, including older curated labels — EXCEPT when
      the existing row carries `extra.name_locked = true`, in which case
      the name is preserved (metadata still refreshes). This protects
      hand-cleaned names (e.g., "Reaper Financial") from being clobbered
      by the weekly TOML rerun's auto-derived shape (e.g., "reaper.financial
      (Ascension issuer)" — last-write-wins across multi-token issuers).
    - Derived sources (derived:amm, derived:mpt) only write when the
      existing row is also derived (or absent). They MUST NOT shadow a
      curated label, even when the importer would generate a better
      derived one — the human-curated string is what we trust on display.

    Silent no-op when PG isn't configured. Returns True on a successful
    write, False otherwise."""
    if not address or not name or not source:
        return False
    conn = _get_writer_conn()
    if conn is None:
        return False
    extra_json = json.dumps(extra, default=str) if extra is not None else None
    now = int(time.time())
    is_curated = source in _CURATED_LABEL_SOURCES
    try:
        with conn.cursor() as cur:
            if is_curated:
                # name_locked path: preserve existing name + merge extra
                # so the lock flag itself survives. jsonb `||` favors right
                # side on key collision, so walker's fresh {mode, domain,
                # verified_via, verified_at_unix} still refreshes; existing
                # `name_locked` stays because walker's extra doesn't set it.
                cur.execute(
                    "INSERT INTO account_labels "
                    "(address, name, category, source, confidence, extra, updated_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s) "
                    "ON CONFLICT (address) DO UPDATE SET "
                    "  name = CASE WHEN (account_labels.extra->>'name_locked')::boolean IS TRUE "
                    "              THEN account_labels.name "
                    "              ELSE EXCLUDED.name END, "
                    "  category = EXCLUDED.category, "
                    "  source = EXCLUDED.source, "
                    "  confidence = EXCLUDED.confidence, "
                    "  extra = CASE WHEN (account_labels.extra->>'name_locked')::boolean IS TRUE "
                    "               THEN account_labels.extra || EXCLUDED.extra "
                    "               ELSE EXCLUDED.extra END, "
                    "  updated_at = EXCLUDED.updated_at",
                    (address, name, category, source,
                     confidence if confidence is not None else 1.0,
                     extra_json, now),
                )
            else:
                cur.execute(
                    "INSERT INTO account_labels "
                    "(address, name, category, source, confidence, extra, updated_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s) "
                    "ON CONFLICT (address) DO UPDATE SET "
                    "  name = EXCLUDED.name, "
                    "  category = EXCLUDED.category, "
                    "  source = EXCLUDED.source, "
                    "  confidence = EXCLUDED.confidence, "
                    "  extra = EXCLUDED.extra, "
                    "  updated_at = EXCLUDED.updated_at "
                    "WHERE account_labels.source LIKE 'derived:%%'",
                    (address, name, category, source,
                     confidence if confidence is not None else 0.6,
                     extra_json, now),
                )
        return True
    except Exception as e:
        _log_err("upsert_account_label_failed", e)
        _drop_writer_conn()
        return False


def bulk_upsert_derived_labels(rows):
    """Bulk path for the derived passes (AMM/MPT importer). One COPY-like
    executemany instead of N round-trips, which matters at 20k+ AMM
    accounts. Each row is a tuple:
        (address, name, category, source, confidence, extra_json_or_None)
    The ON CONFLICT DO UPDATE … WHERE clause enforces the curated-vs-
    derived priority server-side: a derived label NEVER overwrites a
    curated one (`source NOT LIKE 'derived:%'`). Returns count attempted,
    not count actually written — Postgres doesn't surface the skip count
    via executemany.rowcount cleanly; recomputing it would cost another
    round-trip and isn't worth it for a log line."""
    if not rows:
        return 0
    conn = _get_writer_conn()
    if conn is None:
        return 0
    now = int(time.time())
    payload = [
        (addr, name, cat, src,
         conf if conf is not None else 0.6,
         extra_json, now)
        for (addr, name, cat, src, conf, extra_json) in rows
        if addr and name and src
    ]
    if not payload:
        return 0
    try:
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO account_labels "
                "(address, name, category, source, confidence, extra, updated_at) "
                "VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s) "
                "ON CONFLICT (address) DO UPDATE SET "
                "  name = EXCLUDED.name, "
                "  category = EXCLUDED.category, "
                "  source = EXCLUDED.source, "
                "  confidence = EXCLUDED.confidence, "
                "  extra = EXCLUDED.extra, "
                "  updated_at = EXCLUDED.updated_at "
                "WHERE account_labels.source LIKE 'derived:%%'",
                payload,
            )
        return len(payload)
    except Exception as e:
        _log_err("bulk_upsert_derived_labels_failed", e)
        _drop_writer_conn()
        return 0


def read_account_label(address):
    """Single-address lookup. Returns dict or None. Used by per-address
    pages (whales, wallet detail) where one query per request is fine."""
    if not address or not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT name, category, source, confidence, extra, updated_at "
                    "FROM account_labels WHERE address = %s",
                    (address,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                return {
                    "address": address, "name": row[0], "category": row[1],
                    "source": row[2], "confidence": row[3], "extra": row[4],
                    "updated_at": int(row[5]),
                }
    except Exception:
        return None


def read_account_labels(addresses):
    """Bulk lookup. Returns dict keyed by address. Used by list pages
    where we'd otherwise do N round-trips. Missing addresses are simply
    absent from the result — caller decides how to render unlabeled rows."""
    if not addresses or not pg_available():
        return {}
    addrs = list({a for a in addresses if a})
    if not addrs:
        return {}
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT address, name, category, source, confidence, extra "
                    "FROM account_labels WHERE address = ANY(%s)",
                    (addrs,),
                )
                return {
                    r[0]: {
                        "address": r[0], "name": r[1], "category": r[2],
                        "source": r[3], "confidence": r[4], "extra": r[5],
                    }
                    for r in cur.fetchall()
                }
    except Exception:
        return {}


def count_account_labels_by_source():
    """Returns dict {source: count} for /admin/stats or the labels page.
    Cheap — one round trip, one GROUP BY."""
    if not pg_available():
        return {}
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT source, COUNT(*) FROM account_labels GROUP BY source"
                )
                return {r[0]: int(r[1]) for r in cur.fetchall()}
    except Exception:
        return {}


def write_amm_tvl_snapshot(rows, ts=None):
    """Append a batch of per-pool TVL rows to amm_tvl_history. `rows` is an
    iterable of dicts shaped like amm_ranked.json entries (amm_account,
    pair, tvl_usd, amount_a, amount_b). Skips rows without an amm_account
    or without a finite tvl_usd — we'd rather have a sparse series than
    a misleading 0. ON CONFLICT DO NOTHING so re-running at the same
    second is harmless. Silent no-op when PG isn't configured."""
    if not rows:
        return 0
    conn = _get_writer_conn()
    if conn is None:
        return 0
    ts = int(ts if ts is not None else time.time())
    payload = []
    for r in rows:
        acct = r.get("amm_account")
        tvl = r.get("tvl_usd")
        if not acct or tvl is None:
            continue
        payload.append((
            acct, ts, tvl,
            r.get("amount_a"), r.get("amount_b"),
            r.get("pair") or "?",
        ))
    if not payload:
        return 0
    try:
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO amm_tvl_history "
                "(amm_account, ts, tvl_usd, amount_a, amount_b, pair) "
                "VALUES (%s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (amm_account, ts) DO NOTHING",
                payload,
            )
        return len(payload)
    except Exception as e:
        _log_err("write_amm_tvl_snapshot_failed", e)
        _drop_writer_conn()
        return 0


def write_mpt_supply_history(rows, ts=None):
    """Append per-MPT supply + concentration rows to mpt_supply_history.

    `rows` is the issuance list from mpt_snapshot.fetch_mpt_data after the
    holders walk. We write one row per issuance whose holders walk
    completed cleanly — reason ∈ {complete, no_holders}. Pending /
    incomplete / skipped_test do NOT enter history; the next clean walk
    backfills. This keeps the time-series gap-free where it has data
    (gaps mean "walk was inconclusive that hour", not "issuance went
    dark"), which is documented on /methodology.

    top1/top3 share are computed inline so the renderer doesn't have to
    re-derive them on every read. Share = balance / outstanding * 100,
    using the same OutstandingAmount denominator the detail page uses.
    top3 is NULL when fewer than 3 positive-balance holders exist.

    ON CONFLICT DO NOTHING (idempotent on retry within the same second).
    Silent no-op when PG isn't configured."""
    if not rows:
        return 0
    conn = _get_writer_conn()
    if conn is None:
        return 0
    ts = int(ts if ts is not None else time.time())
    payload = []
    for r in rows:
        issuance_id = r.get("issuance_id")
        if not issuance_id:
            continue
        h = r.get("holders") or {}
        if h.get("reason") not in ("complete", "no_holders"):
            continue
        try:
            outstanding = int(r.get("outstanding_amount") or 0)
        except (TypeError, ValueError):
            outstanding = 0
        with_balance = h.get("with_balance")
        authorized = h.get("authorized")
        top1_share = None
        top3_share = None
        if outstanding > 0:
            top = h.get("top") or []
            amounts = []
            for entry in top:
                try:
                    a = int(entry.get("mpt_amount") or 0)
                except (TypeError, ValueError):
                    continue
                if a > 0:
                    amounts.append(a)
            if amounts:
                top1_share = round(amounts[0] / outstanding * 100, 3)
            if len(amounts) >= 3:
                top3_share = round(sum(amounts[:3]) / outstanding * 100, 3)
        payload.append((
            issuance_id, ts, outstanding,
            with_balance, authorized,
            top1_share, top3_share,
        ))
    if not payload:
        return 0
    try:
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO mpt_supply_history "
                "(mpt_issuance_id, snapshot_ts, outstanding_amount, "
                " holders_with_balance, holders_authorized, "
                " top1_share, top3_share) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (mpt_issuance_id, snapshot_ts) DO NOTHING",
                payload,
            )
        return len(payload)
    except Exception as e:
        _log_err("write_mpt_supply_history_failed", e)
        _drop_writer_conn()
        return 0


def read_mpt_supply_history(mpt_issuance_id, since_ts=None, limit=2160):
    """Return oldest-first history rows for one MPT. Default limit of 2160
    covers the full 90-day raw retention window at hourly cadence — beyond
    that the planned daily rollup table takes over. Returns [] on error /
    PG unavailable.

    Each row: (snapshot_ts, outstanding_amount, holders_with_balance,
    top1_share, top3_share). outstanding_amount is returned as int (XRPL
    raw units); shares as float pct or None."""
    if not pg_available():
        return []
    clauses = ["mpt_issuance_id = %s"]
    params = [mpt_issuance_id]
    if since_ts is not None:
        clauses.append("snapshot_ts >= %s")
        params.append(int(since_ts))
    where = " AND ".join(clauses)
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT snapshot_ts, outstanding_amount, holders_with_balance, "
                    f"       top1_share, top3_share "
                    f"FROM mpt_supply_history WHERE {where} "
                    f"ORDER BY snapshot_ts ASC LIMIT %s",
                    [*params, int(limit)],
                )
                out = []
                for r in cur.fetchall():
                    out.append((
                        int(r[0]),
                        int(r[1]) if r[1] is not None else None,
                        int(r[2]) if r[2] is not None else None,
                        float(r[3]) if r[3] is not None else None,
                        float(r[4]) if r[4] is not None else None,
                    ))
                return out
    except Exception:
        return []


def read_amm_tvl_history(amm_account, since_ts=None, limit=2880):
    """Return (ts, tvl_usd) rows for one pool, oldest-first. Default limit
    of 2880 covers 30 days at 15-min cadence. Returns [] on error or when
    PG is unavailable."""
    if not pg_available():
        return []
    clauses = ["amm_account = %s"]
    params = [amm_account]
    if since_ts is not None:
        clauses.append("ts >= %s")
        params.append(int(since_ts))
    where = " AND ".join(clauses)
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT ts, tvl_usd FROM amm_tvl_history "
                    f"WHERE {where} ORDER BY ts ASC LIMIT %s",
                    [*params, int(limit)],
                )
                return [(int(r[0]), float(r[1]) if r[1] is not None else None)
                        for r in cur.fetchall()]
    except Exception:
        return []


def prune_amm_pool_events(cap_rows):
    """Trim amm_pool_events to the most recent `cap_rows` entries.
    Mirrors the SQLite prune in xrpl_stream — call at the same cadence."""
    conn = _get_writer_conn()
    if conn is None:
        return
    try:
        with conn.cursor() as cur:
            cur.execute(
                "DELETE FROM amm_pool_events WHERE id <= "
                "(SELECT MAX(id) - %s FROM amm_pool_events)",
                (cap_rows,),
            )
    except Exception as e:
        _log_err("prune_amm_pool_events_failed", e)
        _drop_writer_conn()


# ─────────────────────────────────────────────────────────────────────
# Flask read helpers (request-scoped connections)
# ─────────────────────────────────────────────────────────────────────

def read_recent_events(limit=10, tagged_floor_drops=None):
    """Latest N rows from `events`, value-movement only. Mirrors the
    homepage SQLite query so the existing _resolve_event() resolver works
    unchanged. Excludes trustset (signal, not movement) so the homepage
    globe pulse and the institutional /api/whales/recent contract stay
    aligned with "large XRP transfer feed". Returns rows in column order:
    tx_hash, ledger_index, ts, type, from_addr, to_addr, amount_drops,
    currency, issuer, raw_json.

    tagged_floor_drops: if not None, tagged rows are only returned when
    amount_drops IS NULL (token-denominated) OR amount_drops >= this
    floor. Prevents sub-dollar watchlist activity from dominating the
    homepage card. Non-tagged types (large_xfer) pass regardless — they
    are already gated at capture time by xrpl_stream at its walker floor
    (default 50K XRP). Callers that need the higher /whales display
    floor (100K XRP) must filter downstream — see
    mcp_tools_value_flows.tool_get_whale_events for an example."""
    if tagged_floor_drops is None:
        sql = (
            "SELECT tx_hash, ledger_index, ts, type, from_addr, to_addr, "
            "amount_drops, currency, issuer, raw_json::text FROM events "
            "WHERE type != 'trustset' "
            "ORDER BY ts DESC LIMIT %s"
        )
        params = (limit,)
    else:
        sql = (
            "SELECT tx_hash, ledger_index, ts, type, from_addr, to_addr, "
            "amount_drops, currency, issuer, raw_json::text FROM events "
            "WHERE type != 'trustset' "
            "  AND (type != 'tagged' "
            "       OR amount_drops IS NULL "
            "       OR amount_drops >= %s) "
            "ORDER BY ts DESC LIMIT %s"
        )
        params = (tagged_floor_drops, limit)
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall()


def read_whale_events(tier_drops, filter_type=None, limit=100):
    """Return rows in the same column order as the SQLite query in
    app.whales: tx_hash, ledger_index, ts, type, from_addr, to_addr,
    amount_drops, currency, issuer, raw_json. raw_json is returned as a
    string so the existing _resolve_event() resolver works unchanged.

    Trustset rows are signal, not movement, so the default view excludes
    them; filter_type='trustset' short-circuits the tier gate and returns
    only trustset rows (which always have amount_drops=NULL). Tagged-token
    rows pass through unfiltered — app.whales prices them in Python via
    price_oracle."""
    if filter_type == "trustset":
        clauses = ["type = 'trustset'"]
        params = []
    else:
        clauses = [
            "((type = 'tagged' AND amount_drops IS NULL) "
            "OR amount_drops >= %s)"
        ]
        params = [tier_drops]
        if filter_type:
            clauses.append("type = %s")
            params.append(filter_type)
    where = "WHERE " + " AND ".join(clauses)
    sql = (
        "SELECT tx_hash, ledger_index, ts, type, from_addr, to_addr, "
        "amount_drops, currency, issuer, raw_json::text FROM events "
        f"{where} ORDER BY ts DESC LIMIT %s"
    )
    params.append(limit)
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall()


def read_whale_type_counts(tier_drops):
    """Return dict like {'large_xfer': N, 'tagged': N, 'trustset': N,
    '_total': N} for the /whales stat tiles. Counts here mirror the SQL
    pre-filter used by read_whale_events — token-denominated tagged events
    will still be Python-filtered downstream, so this count is an upper
    bound on what visitors actually see in the list. `_total` excludes
    trustset: it powers the "All" tile, which mirrors the default-view row
    list (value movement only)."""
    counts = {"large_xfer": 0, "tagged": 0, "trustset": 0, "_total": 0}
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT type, COUNT(*) FROM events "
                "WHERE type = 'trustset' "
                "   OR (type = 'tagged' AND amount_drops IS NULL) "
                "   OR amount_drops >= %s "
                "GROUP BY type",
                (tier_drops,),
            )
            for type_, n in cur.fetchall():
                if type_ in counts:
                    counts[type_] = n
                if type_ != "trustset":
                    counts["_total"] += n
    return counts


def read_whale_flag(address, window_days, tier_drops):
    """True if `address` appears as sender or recipient in any XRP-denominated
    whale-tier event in the last `window_days`. Powers the WHALE badge on
    /wallet — same tier threshold as the /whales page so the two surfaces
    stay consistent. XRP-denominated only (amount_drops NOT NULL); tagged
    token whales would need price_oracle pricing per row to match, which
    is too expensive for a per-render badge check."""
    if not pg_available():
        return False
    cutoff_ts = time.time() - window_days * 86400
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT 1 FROM events "
                    "WHERE (from_addr = %s OR to_addr = %s) "
                    "  AND amount_drops >= %s "
                    "  AND ts >= %s "
                    "LIMIT 1",
                    (address, address, tier_drops, cutoff_ts),
                )
                return cur.fetchone() is not None
    except Exception:
        return False


def read_whale_radar_stats(min_drops, hours_back=24):
    """Return the two HUD readouts on /whales radar: count of large_xfer
    events at-or-above min_drops in the last hours_back, and the most
    recent large_xfer's amount_drops (None if none in window). Single
    round-trip, no joins, cheap to call per page render."""
    cutoff_ts = time.time() - hours_back * 3600
    out = {"last_24h": 0, "last_amount_drops": None}
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) FROM events "
                "WHERE type = 'large_xfer' AND amount_drops >= %s "
                "AND ts >= %s",
                (min_drops, cutoff_ts),
            )
            row = cur.fetchone()
            if row:
                out["last_24h"] = int(row[0] or 0)
            cur.execute(
                "SELECT amount_drops FROM events "
                "WHERE type = 'large_xfer' AND amount_drops >= %s "
                "ORDER BY ts DESC LIMIT 1",
                (min_drops,),
            )
            row = cur.fetchone()
            if row and row[0]:
                out["last_amount_drops"] = int(row[0])
    return out


# ---------------------------------------------------------------------
# Trading-venue filter for token_volume (2026-12-06, Charlie ruling).
#
# token_volume rows are tagged by settlement venue. xrpl_stream.py's own
# docstring states the contract: "Any downstream floor-share computation
# should filter path_type IN ('AMM','CLOB','MIXED') to exclude non-trading
# rows (DIRECT transfers, AMM_LP liquidity ops)." No reader did. DIRECT is
# plain wallet-to-wallet / issuer-to-holder transfer with no routing, and it
# was 99.8% of RLUSD's advertised "XRP volume" (3.26B XRP against a pool
# holding 2.08M).
#
# Applied ONLY to readers whose output is labelled trades/volume. Freshness
# and enumeration readers are deliberately NOT filtered -- see the note on
# each one.
#
# NULL path_type is pre-2026-08-02 and untaggable. Measured 2026-12-06: the
# newest NULL bucket is 2026-08-03 00:00 and the last 7 days contain ZERO
# NULL rows, so this filter is unambiguous for every windowed metric. It does
# change all-time totals, which still carry 21,332,209 untagged legacy trades
# (42.26% of the table) -- see read_token_history for that caveat.
TRADING_PATH_TYPES = ("AMM", "CLOB", "MIXED")
_TRADING_PATH_SQL = "path_type IN ('AMM', 'CLOB', 'MIXED')"


def aggregate_hourly_rows(rows):
    """Collapse (hour_bucket, trade_count, volume_xrp) rows to per-hour totals.

    token_volume is uniquely keyed on
    (currency, issuer, hour_bucket, path_type), so one hour can carry several
    rows. This MUST sum them. The original code was a dict comprehension keyed
    on hour_bucket alone, so each path_type silently overwrote the previous and
    only one survived per hour -- the 7 daily bars summed to 13,769 under a
    heading of 680,300.

    Pure function so the conservation invariant (bars sum to the heading) is
    testable with no DB.
    """
    by_hour = {}
    vol_by_hour = {}
    for (bucket, trades, volume) in rows:
        by_hour[bucket] = by_hour.get(bucket, 0) + int(trades or 0)
        vol_by_hour[bucket] = vol_by_hour.get(bucket, 0.0) + float(volume or 0)
    return by_hour, vol_by_hour


def daily_bars_from_hours(by_hour, vol_by_hour, now_hour, days=7):
    """Build the labelled daily bars the /token chart renders.

    Day D is the trailing 24 hours ending at now_hour - (days-1-D)*24.
    Returns (daily_trades, daily_volume, daily_labels_hour).
    """
    daily_trades = []
    daily_volume = []
    daily_labels_hour = []
    for day_idx in range(days):
        day_start_hour = now_hour - (days - day_idx) * 24 + 1
        day_end_hour = day_start_hour + 23
        d_trades = 0
        d_vol = 0.0
        for h in range(day_start_hour, day_end_hour + 1):
            d_trades += by_hour.get(h, 0)
            d_vol += vol_by_hour.get(h, 0.0)
        daily_trades.append(int(d_trades))
        daily_volume.append(round(d_vol, 4))
        daily_labels_hour.append(day_end_hour)
    return daily_trades, daily_volume, daily_labels_hour


def read_token_volume_aggregates(hours_back=None, limit=50):
    """Aggregate token_volume rows for /tokens. Returns list of tuples
    (currency, issuer, total_trades, hours_active). When hours_back is
    None, aggregates all buckets.

    hours_active counts DISTINCT hour_bucket, not rows. token_volume is keyed
    (hour_bucket, currency, issuer, path_type), so a token that traded through
    several path types in the same hour has one row PER PATH TYPE for that
    hour. COUNT(*) counted those as separate active hours and inflated the
    figure by up to 5x -- the path_type domain is
    AMM / AMM_LP / CLOB / DIRECT / MIXED (plus NULL).

    Measured on production when this was first fixed: 302,592
    (currency, issuer, hour) groups had more than one path_type row, and RLUSD
    reported hours_active=14,420 against 4,840 real distinct hours. The
    template renders this as "{{ t.hours_active }}h active", so /tokens was
    publishing hour counts that exceeded the hours in the window -- a number
    no visitor could reconcile, and one that got worse the more venues a
    token traded on. The busiest tokens were the most wrong.

    PLAN: rank first, then count distinct hours for the ranked rows only.

    #215 put COUNT(DISTINCT hour_bucket) in the GROUP BY over every one of
    the ~28.5k (currency, issuer) groups and was reverted in #218: it cost
    7.66s on the walker's pooled connection against a 25s statement_timeout
    (set per-connection in pg_connect, not by any role), and died outright
    during the 22:00 pg_backup window, freezing the precomputed
    tokens_summary row that /tokens renders from.

    The ranking is driven by SUM(trade_count), which the path_type duplication
    does NOT affect, so the top-N selection is identical to the old query. We
    therefore rank with that cheap aggregate and then run the exact
    COUNT(DISTINCT hour_bucket) as a correlated subquery for AT MOST `limit`
    groups, each a (currency, issuer) prefix lookup on
    token_volume_path_uniq_idx (currency, issuer, hour_bucket, path_type).

    Measured 2026-12-02 on the pooled path, walker's 25s cap, range=all:

        COUNT(DISTINCT) over all groups (#215)   7.66s
        two-level pre-aggregate                  3.58s   (14.46s at 4x concurrency)
        rank-then-count (this query)             1.22s   ( 4.02s at 4x concurrency)
        COUNT(*) (the wrong one this replaces)   1.15s

    So correctness now costs ~0.07s over the wrong answer. Every caller's
    limit was timed; the worst real case (enrich_token_names, hours_back=None,
    limit=500) is 2.00s, and a degenerate limit covering all 28,569 groups is
    6.23s -- still inside the cap.

    EQUIVALENCE, proven before shipping (2026-12-02): inside ONE
    REPEATABLE READ snapshot, this query and the #215 query returned
    byte-identical (trades, hours_active) for all 28,569 (currency, issuer)
    groups -- 0 hours mismatches, 0 trades mismatches, 0 groups present on
    one side only -- and identical top-N output for ranges 24h/50, 7d/50,
    all/50 and all/500. Comparing ACROSS transactions does not prove
    anything here: the walker writes token_volume continuously, so `trades`
    legitimately drifts between two queries run seconds apart.

    The ORDER BY carries (currency, issuer) after trades DESC because ties on
    trades are common in the tail and an unordered tie makes "identical rows"
    untestable.

    read_token_warning_aggregates below uses the plain
    COUNT(DISTINCT hour_bucket) GROUP BY: it is a fixed 24h window (~10k
    rows), nowhere near the timeout, so it needs no such plan.
    """
    # 2026-12-06: trading venues only. DIRECT (plain transfers) and AMM_LP
    # (liquidity ops) are not trades -- xrpl_stream.py's own contract. Inlined
    # rather than parameterised so the placeholder order below is untouched.
    #
    # This DOES change the top-N selection (it now ranks by trading trades,
    # which is the intent) and it changes the plan of a query with timeout
    # history -- #215's COUNT(DISTINCT) took 7.66s against a 25s cap. Timing
    # re-measured on the pooled path for range=all; see the PR.
    where = "WHERE path_type IN ('AMM', 'CLOB', 'MIXED') "
    sub_where = "AND tv.path_type IN ('AMM', 'CLOB', 'MIXED') "
    params = []
    tail_params = []
    if hours_back is not None:
        cutoff = int(time.time() // 3600) - hours_back
        where += "AND hour_bucket >= %s "
        params.append(cutoff)
        # The correlated count MUST carry the same cutoff as the ranking, or
        # a windowed call would report hours from all of history.
        sub_where += "AND tv.hour_bucket >= %s "
        tail_params.append(cutoff)
    sql = (
        "WITH ranked AS ("
        "SELECT currency, issuer, SUM(trade_count) AS trades "
        f"FROM token_volume {where}"
        "GROUP BY currency, issuer "
        "ORDER BY trades DESC, currency, issuer "
        "LIMIT %s) "
        "SELECT r.currency, r.issuer, r.trades, "
        "(SELECT COUNT(DISTINCT tv.hour_bucket) FROM token_volume tv "
        "WHERE tv.currency = r.currency "
        "AND tv.issuer IS NOT DISTINCT FROM r.issuer "
        f"{sub_where}) AS hours_active "
        "FROM ranked r "
        "ORDER BY r.trades DESC, r.currency, r.issuer"
    )
    params.append(limit)
    params.extend(tail_params)
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall()

def read_token_warning_aggregates(hours_back=24, limit=50):
    """Aggregate token_volume rows for the /tokens?range=warnings filter
    (2026-09-11). Joins token_volume × token_facts, keeps only rows where
    the underlying token carries a warning flag (`ticker_collision` OR
    `non_standard_code`), ranks by 24h trades. hours_back = 24 by default
    per Charlie's spec — the warnings filter is fixed-window; range chips
    (24h/7d/all) reset when the user switches back to trade-count sort.

    Returns list of tuples (currency, issuer, total_trades, hours_active)
    matching read_token_volume_aggregates's shape so the template loop
    stays unchanged.

    hours_active counts DISTINCT hour_bucket here for the same reason as
    read_token_volume_aggregates: one row per path_type per hour would
    otherwise be counted as several active hours. This query is MORE exposed
    to the bug, not less -- it is the warnings filter, so every row it
    returns is a token already flagged for a ticker collision or a
    non-standard code, and an inflated "Nh active" made a suspicious token
    look more established than it was.
    """
    cutoff = int(time.time() // 3600) - hours_back
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT tv.currency, tv.issuer, "
                "       SUM(tv.trade_count) AS trades, "
                "       COUNT(DISTINCT tv.hour_bucket) AS hours_active "
                "FROM token_volume tv "
                "JOIN token_facts tf "
                "  ON tf.currency_hex = tv.currency AND tf.issuer = tv.issuer "
                "WHERE tv.hour_bucket >= %s "
                "AND tv.path_type IN ('AMM', 'CLOB', 'MIXED') "
                "  AND (tf.ticker_collision OR tf.non_standard_code) "
                "  AND tv.currency NOT LIKE '03%%' "
                "GROUP BY tv.currency, tv.issuer "
                "ORDER BY trades DESC LIMIT %s",
                (cutoff, limit),
            )
            return cur.fetchall()


def read_token_warnings_recent(hours_back=3, limit=15):
    """Recent per-hour activity on warning-flagged tokens for the
    /tokens rolling-warnings side panel (2026-09-11). One row per
    (hour_bucket, currency, issuer), ordered most-recent-first then
    trade-count-desc. Includes the warning flag bits so the panel
    can render "ticker collision" vs "non-standard code" per row.
    Returns list of tuples (hour_bucket, currency, issuer,
    trade_count, ticker_collision, non_standard_code).
    """
    cutoff = int(time.time() // 3600) - hours_back
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT tv.hour_bucket, tv.currency, tv.issuer, "
                "       SUM(tv.trade_count) AS trades, "
                "       BOOL_OR(tf.ticker_collision) AS is_collision, "
                "       BOOL_OR(tf.non_standard_code) AS is_non_standard "
                "FROM token_volume tv "
                "JOIN token_facts tf "
                "  ON tf.currency_hex = tv.currency AND tf.issuer = tv.issuer "
                "WHERE tv.hour_bucket >= %s "
                "AND tv.path_type IN ('AMM', 'CLOB', 'MIXED') "
                "  AND (tf.ticker_collision OR tf.non_standard_code) "
                "  AND tv.currency NOT LIKE '03%%' "
                "GROUP BY tv.hour_bucket, tv.currency, tv.issuer "
                "ORDER BY tv.hour_bucket DESC, trades DESC LIMIT %s",
                (cutoff, limit),
            )
            return cur.fetchall()


def read_token_history(currency, issuer, spark_hours=168):
    """Per-token trade history for /token/<cur>/<iss>. Mirrors the
    SQLite path in token_data._trade_history so the detail page renders
    real numbers on Render (where volumes.db is gitignored). Returns
    dict with totals, 24h/7d counts, first/last buckets, and an
    hourly sparkline aligned to now_hour."""
    now_hour = int(time.time() // 3600)
    # 2026-12-06 off-by-one: `hour_bucket >= now_hour - 24` spans 25 buckets,
    # not 24, and `>= now_hour - 168` spans 169. The daily bars span exactly
    # 168 (now_hour-167 .. now_hour), so the 7d heading counted ONE HOUR the
    # bars excluded and "bar sum == heading" could never hold even with the
    # path_type overwrite fixed. +1 makes each window its stated length and
    # makes the bars and the heading describe the same hours.
    cutoff_24h = now_hour - 24 + 1
    cutoff_7d = now_hour - 24 * 7 + 1
    # NOT +1: the sparkline indexes `cutoff_spark + 1 + i`, so this value
    # already yields exactly now_hour-167 .. now_hour. Adding one here would
    # shift the sparkline an hour PAST now_hour and drop its first hour. It
    # also fetches one extra bucket for the hourly rows, which the bars and
    # sparkline simply ignore.
    cutoff_spark = now_hour - spark_hours
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT COALESCE(SUM(trade_count), 0), "
                "       COALESCE(SUM(volume_xrp), 0), "
                "       COUNT(*), MIN(hour_bucket), MAX(hour_bucket) "
                "FROM token_volume WHERE currency = %s AND issuer = %s "
                "AND path_type IN ('AMM', 'CLOB', 'MIXED')",
                (currency, issuer),
            )
            row_all = cur.fetchone() or (0, 0, 0, None, None)
            trades_all, volume_all, hours_active, first_b, last_b = row_all

            cur.execute(
                "SELECT COALESCE(SUM(trade_count), 0) FROM token_volume "
                "WHERE currency = %s AND issuer = %s AND hour_bucket >= %s "
                "AND path_type IN ('AMM', 'CLOB', 'MIXED')",
                (currency, issuer, cutoff_24h),
            )
            trades_24h = (cur.fetchone() or (0,))[0]

            cur.execute(
                "SELECT COALESCE(SUM(trade_count), 0) FROM token_volume "
                "WHERE currency = %s AND issuer = %s AND hour_bucket >= %s "
                "AND path_type IN ('AMM', 'CLOB', 'MIXED')",
                (currency, issuer, cutoff_7d),
            )
            trades_7d = (cur.fetchone() or (0,))[0]

            # 2026-09-20: redesign per Charlie ruling — return daily
            # 7-bar trade counts + daily 7-bar XRP volumes so /token
            # can render the labeled bar chart with count/volume toggle.
            # We keep the hourly sparkline for backward compatibility
            # (other consumers may still want it) but the /token page
            # now shows daily bars, headline sentence, and (on flagged
            # tokens) a comparison count against the canonical issuer.
            cur.execute(
                "SELECT hour_bucket, trade_count, volume_xrp FROM token_volume "
                "WHERE currency = %s AND issuer = %s AND hour_bucket >= %s "
                "AND path_type IN ('AMM', 'CLOB', 'MIXED')"
                "ORDER BY hour_bucket ASC",
                (currency, issuer, cutoff_spark),
            )
            _hourly_rows = cur.fetchall()
            # 2026-12-06: this was two dict COMPREHENSIONS keyed on hour_bucket
            # alone -- but token_volume is uniquely keyed on
            # (currency, issuer, hour_bucket, path_type), so several rows share
            # one hour and each SILENTLY OVERWROTE the last. Only one
            # path_type per hour survived, which is why the 7 daily bars summed
            # to 13,769 under a heading of 680,300 (a 50x gap) and why Tue
            # 12-01 rendered as an 835-trade dip when it was the second-busiest
            # day of the week at 116,186.
            by_hour, vol_by_hour = aggregate_hourly_rows(_hourly_rows)

            cur.execute(
                "SELECT COALESCE(SUM(volume_xrp), 0) FROM token_volume "
                "WHERE currency = %s AND issuer = %s AND hour_bucket >= %s "
                "AND path_type IN ('AMM', 'CLOB', 'MIXED')",
                (currency, issuer, cutoff_7d),
            )
            volume_7d_xrp = float((cur.fetchone() or (0,))[0])

    sparkline = [by_hour.get(cutoff_spark + 1 + i, 0) for i in range(spark_hours)]
    # Daily aggregation for the labeled 7-bar chart. Day D = trailing 24
    # hours ending at now_hour - (6-D)*24. bar[0] = 6 days ago through 5
    # days ago; bar[6] = last 24 hours. Preserves the "some days empty"
    # signal Charlie wants visible (bar with 0 height + still a labeled
    # date underneath).
    # 2026-12-06: extracted to daily_bars_from_hours() so the conservation
    # invariant (bars sum to the heading) is testable without a DB. Same
    # arithmetic, same window boundaries -- production runs the tested code.
    daily_trades, daily_volume, daily_labels_hour = daily_bars_from_hours(
        by_hour, vol_by_hour, now_hour
    )
    # hours_active is rendered on the "last 7 days" sparkline card; derive
    # it from the sparkline result so the count is anchored to the same
    # window the card displays (cutoff_spark == cutoff_7d == now_hour - 168).
    # Previously this returned COUNT(*) across all buckets, producing values
    # > 168 under a "last 7 days" label.
    hours_active_7d = len(by_hour)
    return {
        "trades_all": int(trades_all or 0),
        "volume_all_xrp": float(volume_all or 0),
        "hours_active": hours_active_7d,
        "first_bucket": first_b,
        "last_bucket": last_b,
        "trades_24h": int(trades_24h or 0),
        "trades_7d": int(trades_7d or 0),
        "volume_7d_xrp": volume_7d_xrp,
        "sparkline": sparkline,
        "daily_trades": daily_trades,
        "daily_volume": daily_volume,
        "daily_labels_hour": daily_labels_hour,
    }


def read_token_volume_bucket_stats():
    """Return (min_bucket, max_bucket, distinct_buckets) — same shape as
    the SQLite stats query in app.tokens. Used for the latest-bucket
    label and freshness signal."""
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT MIN(hour_bucket), MAX(hour_bucket), "
                "COUNT(DISTINCT hour_bucket) FROM token_volume"
            )
            return cur.fetchone() or (None, None, 0)


def read_recent_amm_pool_events(seconds):
    """Recent AMM pool events for the /pools constellation poll.
    Returns list of dicts (id, ts, amm_account, event_type, magnitude_xrp_drops)
    ordered by id. magnitude_xrp_drops is None for IOU/IOU pool events and
    for rows written before the magnitude walker landed."""
    cutoff = int(time.time()) - seconds
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, ts, amm_account, event_type, magnitude_xrp_drops "
                "FROM amm_pool_events WHERE ts >= %s "
                "ORDER BY id ASC LIMIT 200",
                (cutoff,),
            )
            return [
                {"id": r[0], "ts": r[1], "amm_account": r[2],
                 "event_type": r[3], "magnitude_xrp_drops": r[4]}
                for r in cur.fetchall()
            ]


def read_max_event_ts():
    """Latest event timestamp in seconds, or None when empty/error."""
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT MAX(ts) FROM events")
            row = cur.fetchone()
            return int(row[0]) if row and row[0] is not None else None


def read_max_token_bucket():
    """Latest hour_bucket in token_volume, or None when empty/error."""
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT MAX(hour_bucket) FROM token_volume")
            row = cur.fetchone()
            return int(row[0]) if row and row[0] is not None else None


def count_table(table):
    """Row count for a known table. Used by /health on Render where the
    Mac-side SQLite files don't exist but Neon has the mirrored data.
    Allowlisted table names — never interpolate untrusted input here."""
    if table not in ("events", "token_volume", "amm_pool_events", "page_views"):
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(f"SELECT COUNT(*) FROM {table}")
                row = cur.fetchone()
                return int(row[0]) if row else None
    except Exception:
        return None


# ─────────────────────────────────────────────────────────────────────
# Page views (private analytics surface — see /admin/stats)
# ─────────────────────────────────────────────────────────────────────

# Path patterns that identify scanner/bot probes rather than human visits.
# Every public site gets these constantly — WordPress login attempts, env
# file leak probes, PHP fingerprinting. We're not WordPress and not PHP, so
# any hit on these is bot noise, not a real user. SQL LIKE patterns.
BOT_PATH_PATTERNS = (
    # 2026-09-25 (Charlie ruling): /health and every monitor/canary path
    # are self-probe traffic regardless of UA. Same source of truth as the
    # readers (public_analytics_filters.SELF_PROBE_PATHS / _PREFIXES);
    # rendered here as SQL LIKE patterns for the is_bot_writer predicate.
    *_SELF_PROBE_PATHS,
    *(f"{_p}%" for _p in _SELF_PROBE_PATH_PREFIXES),
    "%/.env%",
    "%wp-login%",
    "%wp-admin%",
    "%wp-includes%",
    "%wp-content%",
    "%wordpress%",
    "%wlwmanifest%",
    "%.php",
    "%.php?%",
    "%phpmyadmin%",
    "%/.git%",
    "%/.aws%",
    "%/.ssh%",
    "%cgi-bin%",
    "%admin.php",
    "%config.json",
    # NOTE: %backup% means any future route containing "backup" in its
    # path will be mis-bucketed as bot traffic. Avoid that substring.
    "%backup%",
    "%dump.sql",
    # Credential-probe scanner targets. Real visitors never request
    # these. Anchored on filenames + leading `/.` so a future legit
    # route like /credentials, /private/foo, or /idea-tracker can't
    # collide. Each line covers a behavior CLASS, not just one URL
    # from one observed scanner. Conservative bias: omit any pattern
    # whose substring could plausibly appear in a real product route.
    "%/.bash_history%",
    "%/.bashrc%",
    "%/.zshrc%",
    "%/.profile%",
    "%/.gitconfig%",
    "%/.netrc%",
    "%/.npmrc%",
    "%/.pypirc%",
    "%/.htpasswd%",
    "%/.htaccess%",
    "%/.user.ini%",
    "%/.idea/%",
    "%/.vscode/%",
    "%/.circleci/%",
    "%/.drone%",
    "%/.buildkite/%",
    "%/.docker/%",
    "%/.gcloud/%",
    "%/.config/gcloud%",
    "%/.kube/%",
    "%/.azure/%",
    "%/.github/workflows/%",
    "%/id_rsa%",
    "%/id_dsa%",
    "%/authorized_keys%",
    "%/credentials.json",
    "%/credentials.db",
    "%/credentials.yml",
    "%/credentials.yaml",
    "%/secrets.json",
    "%/secrets.yml",
    "%/secrets.yaml",
    "%/secrets.env",
    "%/private/credentials%",
    # Cloud / service-account credential blobs.
    "%/service-account.json",
    "%/serviceaccount.json",
    "%/firebase-adminsdk.json",
    "%-credentials.json",
    "%_credentials.json",
    "%/aws.json",
    "%/gcp.json",
    "%/azure.json",
    "%/cloud.json",
    "%/api-keys.json",
    "%/api_keys.json",
    "%/keys.json",
    "%/secret.json",
    "%/private.json",
    "%/private_key.pem",
    "%/server.key",
    "%/server.pem",
    # Web server config files.
    "%/nginx.conf",
    "%/nginx.config",
    "%/server.xml",
    "%/web.config",
    # JEE leaks — Flask never serves these directory roots.
    "%/META-INF/%",
    "%/WEB-INF/%",
    # Framework debug/management endpoints (Spring Boot, Symfony).
    "%/actuator/%",
    "%/_profiler%",
    "%/profiler/phpinfo%",
    "%/heapdump",
    "%/threaddump",
    "%/configprops",
    # DevOps/CI/Container/Terraform files.
    "%/Dockerfile",
    "%/Jenkinsfile",
    "%/docker-compose%",
    "%/k8s.yml",
    "%/k8s.yaml",
    "%/kubernetes.yml",
    "%/kubernetes.yaml",
    "%/helm/values%",
    "%/azure-pipelines.yml",
    "%/bitbucket-pipelines.yml",
    "%/.travis.yml",
    "%/terraform.tfstate%",
    "%/terraform.tfvars%",
    "%/.terraform/%",
    # Settings/config file names (anchored — won't match legit routes).
    "%/application.yml",
    "%/application.yaml",
    "%/application.properties",
    "%/appsettings.json",
    "%/appsettings.Development.json",
    "%/appsettings.Production.json",
    "%/database.yml",
    "%/database.yaml",
    "%/database.json",
    "%/database.ini",
    "%/database.sql",
    "%/parameters.yml",
    "%/parameters.yaml",
    "%/config.yml",
    "%/config.yaml",
    "%/config.ini",
    "%/config.env",
    "%/configuration.yml",
    "%/configuration.json",
    "%/settings.yml",
    "%/settings.ini",
    "%/settings.py",
    # Server / app log files at URL root.
    "%/access.log",
    "%/error.log",
    "%/debug.log",
    "%/trace.log",
    "%/app.log",
    "%/server.log",
    "%/application.log",
    "%/laravel.log",
    # DB / archive dumps probed at URL root.
    "%/db.sql",
    "%/db.sql.gz",
    "%/dump.sql.gz",
    "%/data.sql",
    "%/db.zip",
    "%/db.yml",
    "%/site.zip",
    "%/www.zip",
    "%/web.zip",
    "%/dump.zip",
    # WP backup variants that bypass the existing %wp-* path filter.
    "%/wp-config.bak",
    "%/wp-config.txt",
    "%/wp-config.php.bak",
    "%/wp-config.php.old",
    "%/wp-config.php~",
    # Bare /env (the /.env case is covered above).
    "%/env",
    # /trace as Spring management probe (not part of /actuator/ path).
    "%/trace",
    # WordPress JSON API + RSS/Atom feed paths. xrpldashboard serves no
    # /wp-json/ or /feed/ routes, so any hit is a recon scanner.
    "%/wp-json/%",
    "%/feed/rss%",
    "%/feed/atom%",
)


# User-Agent patterns that identify automated traffic — named SEO/AI
# crawlers and non-browser HTTP clients that hit otherwise-legitimate
# paths. Re-buckets these from human → bot in /analytics rollups.
# SQL ILIKE patterns (case-insensitive — crawlers don't always preserve
# UA casing). Three groups:
#  (1) Named crawlers — self-identifying, near-zero false-positive risk.
#  (2) Non-browser HTTP clients — real users don't browse with curl or
#      python-requests. Werkzeug was the /mpt/NOTREAL probe signal.
#  (3) Generic substrings — FALSE-POSITIVE RISK: any future product or
#      route whose UA contains "bot/", "spider", or "crawler" gets
#      mis-bucketed. The "bot/" form (slash forces version-string shape)
#      reduces matches on words like "robot" or "abbot".
# v6 rule 2 (approved 2026-09-06): growth-path-cluster predicate. A single
# visitor_hash that hits ≥5 DISTINCT paths from the growth/vanity path list
# in a single UTC day is a scanner, not a reader. Real visitors don't
# comparison-shop /affiliate + /affiliate-program + /affiliates + /ambassador
# + /partners in one sitting; that behavior is the SK scanner fingerprint
# from 2026-09-05 (15 distinct affiliate/ambassador paths from one vh).
# List anchored on `/` so a future product route that MERELY contains
# "affiliate" as a substring can't collide. Every entry is a growth or
# vanity path class we don't and won't ship, so any 5-of-N combination
# is diagnostic. Add cautiously — new entries reclassify visitors on the
# next writer cycle.
GROWTH_PATH_PATTERNS = (
    "%/affiliate%",
    "%/ambassador%",
    "%/creators%",
    "%/partners%",
    "%/referral%",
    "%/press%",
    "%/team%",
)
GROWTH_PATH_DISTINCT_THRESHOLD = 5
GROWTH_PATH_LOOKBACK_DAYS = 30

# ── v6 rule 3: /contact form-spam scanner (approved 2026-11-04) ──────────
# A visitor whose ENTIRE recorded history is a single no-referrer pageview
# of /contact is a form-spam scanner, not a reader. Sized against ALL-TIME
# before approval, as the analytics skill requires:
#
#   1,714 visitors match the shape across /contact + /check
#     = 4.2% of 40,717 all-time human visitors
#     = 1.6% of 104,726 all-time human pageviews
#   split: /contact 1,359 · /check 355
#   top countries: SG 598 · US 417 · DE 80 · BR 78 · FR 41
#   UA families: Mac OS X 718 · Windows NT 10.0 647 · iPhone 13_2 253
#
# SCOPED TO /contact ONLY (owner ruling). /check was deliberately LEFT OUT:
# a single no-referrer hit on /check is exactly what a person verifying one
# signed receipt looks like, so tagging those 355 would hide real
# verifications. Those 355 stay human.
#
# Note the UA families are all plausible browsers -- this is a
# spoofed-browser fetcher, so no UA fragment could express it. That is why
# it lives here as a per-visitor behavioural rule rather than in
# public_analytics_filters, which only carries UA fragments.
#
# The same shape also enumerates /.well-known/registry/ (observed
# 2026-11-03: SG+Mac and iPhone-13_2 fetching a 6-week-old dated snapshot),
# so 1.6% is a FLOOR on this actor's footprint, not its full extent. Not
# widened here -- /contact only, as scoped.
#
# Threshold is exact (=1), not >=: a visitor with any second pageview, any
# second path, or any referrer is excluded. An open tab is never a bot
# (standing rule 2026-10-14), and this rule cannot reach one because a
# polling tab accumulates pageviews.
CONTACT_SCANNER_PATH = "/contact"
CONTACT_SCANNER_LOOKBACK_DAYS = 400

# ── v6 rule 4: aocr.org spoofed-referrer /claims/* fetchers (2026-11-04) ──
# 18 DISTINCT visitors each fetched exactly ONE different /claims/<id> path,
# all carrying an aocr.org referrer, over Oct 27 - Nov 2. One real person
# auditing the claim register is ONE visitor hitting MANY claims; eighteen
# visitors hitting one claim each is a fleet spreading itself across the
# register. visitors == hits == distinct paths is the fetcher signature.
#
# Matching on referrer host + /claims/ prefix rather than UA, because the
# UAs are ordinary browser strings. The referrer is the tell: a genuine
# reader arriving from aocr.org would land on /verify (which 5 did, and
# those are NOT caught by this rule -- it is scoped to /claims/ only).
CLAIMS_REFERRER_HOSTS = ("aocr.org", "www.aocr.org")
CLAIMS_SCANNER_PATH_PREFIX = "/claims/"
CLAIMS_SCANNER_LOOKBACK_DAYS = 400


BOT_UA_PATTERNS = (
    "%AhrefsBot%",
    "%bingbot%",
    "%Googlebot%",
    "%GPTBot%",
    "%ChatGPT-User%",
    "%ClaudeBot%",
    "%anthropic-ai%",
    "%PerplexityBot%",
    "%MJ12bot%",
    "%Applebot%",
    "%Twitterbot%",
    "%SemrushBot%",
    "%DotBot%",
    "%YandexBot%",
    "%Baiduspider%",
    "%facebookexternalhit%",
    "%LinkedInBot%",
    "%Slackbot%",
    "%DuckDuckBot%",
    "%Go-http-client%",
    "%python-requests%",
    "%aiohttp%",
    "%Werkzeug%",
    "%curl/%",
    "%Wget%",
    "%Scrapy%",
    "%Java/%",
    "%bot/%",
    "%spider%",
    "%crawler%",
    "%WhaleFlowRadar%",
    "%Claude-User%",
    "%HeadlessChrome%",
    "%Python-urllib%",
    "%BuiltWith%",
    "%FACTANKER%",
    "%xrpld-%",
    # 2026-09-09 evening (Charlie ruling after evening analytics): the
    # existing %xrpld-% pattern DID NOT match our own route canary UA
    # "xrpldashboard-public-route-canary/1.0" because "xrpldashboard"
    # has no hyphen after "xrpld". Result: since Sun 09-06, ~3,600
    # canary probes/day were classified as HUMAN (writer only stamps
    # bots; NULL is treated as human by is_bot_canary's predicate),
    # inflating human counts by an order of magnitude and mislocating
    # traffic to Indiana (canary origin). This adds the broader
    # xrpldashboard-* self-probe pattern + Charlie's PROOF-* curl
    # pattern to close the class. Reclassification of historical rows
    # since 2026-09-06 00:00 UTC done in a targeted UPDATE alongside
    # this change; site_totals recomputed same-window (decrease-guard
    # will page — expected).
    "%xrpldashboard-%",
    "%PROOF-%",
    "%Palo Alto Networks%",
    # 2026-09-06 — leaked-header UA pattern (one of two approved v6 rules;
    # the growth-path-cluster predicate is the other, filed for a
    # coordinated v6 bump with proper full-resync). This catches the
    # curl/python-requests scripter bug where the client accidentally
    # emits the HTTP header NAME as part of the header VALUE — e.g.
    # `User-Agent: User-Agent:Mozilla/5.0…`. Real browsers never do this.
    # Killed 3 of the 10 CN /contact form-farmer rows in Sat's report.
    # Additions-only. First shipped 2026-09-06 with no version bump so
    # only new rows were caught; the v6 bump (below) now backfills.
    "%User-Agent:%Mozilla%",
    # 2026-09-25 (Charlie ruling): every SELF_PROBE_UA_FRAGMENTS entry from
    # public_analytics_filters — the ONE self-probe definition — so the
    # is_bot_writer stamps our own canaries/monitors TRUE with the same
    # list the readers exclude by. Appended below, not duplicated here.
) + tuple(f"%{_f}%" for _f in _SELF_PROBE_UA_FRAGMENTS)

# Increment whenever BOT_PATH_PATTERNS, BOT_UA_PATTERNS, scanner thresholds,
# or any other _bot_filter_sql input changes. The is_bot writer detects a
# mismatch vs the last stored version and triggers a full resync pass.
# v2 (2026-07-26): scanner arm switched from trailing-7d snapshot
# (page_view_scanner_combos) to persistent confirmed ledger
# (page_view_scanner_combos_confirmed). Full resync required so historical
# rows are re-stamped against the confirmed combo set — otherwise the canary
# reports positive delta on all historical rows for combos that qualified
# once but no longer show in the trailing 7d snapshot. See
# docs/IS_BOT_SCANNER_MEMORY_FIX_2026-07-26.md §2 deploy-order.
# v3 (2026-07-28): one-time hammer to clear the +25 canary residue after
# fix 12f2c94 revived the dead cohort trigger and added the scanner
# sibling. The 26 disputed rows attributed almost entirely to the
# ip_day_hash arm — page_view_bot_hashes has no advance-trigger (yet;
# design law + implementation to follow). Bidirectional full-resync
# clears this instance; the bot_hashes-advance trigger closes the class.
# v4 (2026-09-02): added 6 UA patterns to BOT_UA_PATTERNS that were
# leaking through as is_bot=NULL and polluting human-only counts:
# %WhaleFlowRadar% (scraper hitting /cold-storage from ZA — put ZA at
# #1 in "human" traffic overnight), %Claude-User% (Anthropic on-demand
# fetch, sibling to already-listed ChatGPT-User), %HeadlessChrome%
# (standard automation signature), %Python-urllib% (stdlib script),
# %BuiltWith% (tech-detection scraper), %FACTANKER% (named
# robots-observatory tool). Additions-only — no existing TRUE rows can
# be un-matched. Full bidirectional resync via version bump is safe
# under this constraint.
# v5 (2026-09-02): two more UA patterns after midday analytics flagged
# both surviving in the "human" bucket:
# %xrpld-% (contains-match, ILIKE case-insensitive) — Charlie's own
#   internal automated verifiers (xrpld-l2-inspector, xrpld-anchor-canary,
#   any future xrpld-* named tool). Not readers.
# %Palo Alto Networks% — Cortex XDR security scanner UA, showed up
#   fresh at low volume. Not a browser.
# Same additions-only property as v4 → bidirectional full-resync safe.
# v6 (2026-09-06): two approved rules landed together for one full-resync
# backfill. Both are additions-only (no existing TRUE row can be un-
# matched), so bidirectional full-resync is safe.
#   Rule 1: %User-Agent:%Mozilla% UA pattern (added 2026-09-06 without a
#     version bump on first ship — the v6 bump now backfills historical
#     rows that matched but weren't stamped). Catches curl/python-requests
#     scripters that emit the header NAME as part of the header VALUE.
#   Rule 2: growth-path-cluster (GROWTH_PATH_PATTERNS + threshold 5, 30d
#     lookback). refresh_bot_hash_tables() computes visitor_hashes that
#     hit ≥5 distinct growth paths in any single UTC day and inserts them
#     into page_view_bot_hashes under hash_type='visitor' — the existing
#     visitor-arm in _bot_filter_sql then flags every row from that
#     visitor. Catches the SK-scanner class (15 distinct /affiliate*
#     paths from one vh in one day, 2026-09-05 reference incident).
BOT_CLASSIFIER_VERSION = 6

# ── Burst-cohort classifier ───────────────────────────────────────────────────
# Catches rotating-IP fleet attacks where each IP hits a *real* page exactly
# once with a stock browser UA — invisible to the session-key linker (no bot
# paths) and to the (path, ua)-volume classifier (real humans also visit those
# pages repeatedly, lifting the ratio above the ≤1.10 floor).
#
# Signal: a spike in unique IPs for a (country, path) pair far above that
# combination's 30-day baseline. The IL/whales burst (July 2026 founding
# example: ~2/day baseline → 774/day peak) is the reference case.
#
# Methodology disclosure: the rule classifies by COHORT (day + country + path),
# not by individual history. A genuine visitor from IL who visited /whales on a
# burst day is retrospectively classified as bot. We accept this false-positive
# at the current traffic scale; the review trigger (daily_human_traffic > 1,000)
# flags when IL/whales genuine single-visits become frequent enough to recheck
# the threshold. See /methodology#burst-cohort-classifier.
#
# Three-audience gate: this rule passes all three tests —
#   humans: only burst-day cohorts are affected; normal-day IL /whales hits are
#           unaffected (the cohort entry isn't inserted for normal days).
#   AI crawlers: they identify themselves in UA and match BOT_UA_PATTERNS first,
#                so they never reach the cohort predicate. The cohort predicate
#                can only match declared-browser UAs (Chrome, Safari, etc.),
#                which is structurally the fleet fingerprint.
#   scraper fleets: correctly reclassified.

_BURST_COHORT_SPIKE_MULTIPLE = 10   # >10× trailing-30d median fires
_BURST_COHORT_SPIKE_FLOOR = 50      # absolute minimum unique-IPs to trigger —
                                    # prevents tiny-baseline countries false-
                                    # firing (e.g. 1/day baseline → 11 = trigger)

# Module-level flag: True once burst_cohort_days table exists and the initial
# scan has run. _bot_filter_sql skips the cohort predicate until then so the
# filter can't error on a missing table at startup.
_burst_cohort_table_ready = False
_bot_hash_table_ready = False
# Set True by the is_bot writer after the backfill completes and the
# canary has soaked for 3 days. Flip is a separate deploy step; this
# stays False until that confirmation lands.
# FLIPPED 2026-07-31 after 3-day soak PASS (07-29/07-30/07-31 all delta=0,
# trailing-7d + historical-week windows). Analytics reads switch from the
# hash-tables path to the stamped is_bot column + partial index.
# Rollback: flip back to False, deploy — no schema change, minutes.
# Post-flip drift guard: is_bot_canary at 06:00 daily.
_is_bot_column_ready = True


def scan_burst_cohorts(lookback_days=90, min_interval_seconds=3600):
    """Scan page_views history for burst-cohort days and upsert into
    burst_cohort_days. Idempotent: re-running updates multiplier/baseline
    in place, safe to call daily.

    Algorithm:
    1. For each (country, path) pair seen in lookback_days, compute
       daily unique-IP counts (using visitor_hash as the IP proxy).
    2. For each candidate day, compute the trailing-30-day median of
       unique-IP counts for that (country, path) *excluding* the candidate.
    3. Flag days where unique_ips > max(MULTIPLE × median, FLOOR).
    4. Upsert into burst_cohort_days.

    Sets _burst_cohort_table_ready = True on success.

    `min_interval_seconds` (default 3600): if a scan already completed
    less than this long ago, return that scan's receipts with
    skipped=True instead of re-running. See the guard below for why.

    Returns dict: {"inserted": N, "total_cohort_days": M, "reclassified_rows": R}
    """
    global _burst_cohort_table_ready
    conn = _get_writer_conn()
    if conn is None:
        return {"error": "no_writer_conn"}
    try:
        # Create table on first call.
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS burst_cohort_days (
                    country      TEXT        NOT NULL,
                    path         TEXT        NOT NULL,
                    burst_day    DATE        NOT NULL,
                    unique_ips   INTEGER     NOT NULL,
                    baseline_med NUMERIC,
                    multiplier   NUMERIC,
                    classified_at TIMESTAMPTZ DEFAULT NOW(),
                    PRIMARY KEY (country, path, burst_day)
                )
            """)
        _burst_cohort_table_ready = True

        # Durable min-interval guard (2026-10-29).
        #
        # _burst_cohort_scanner_loop (app.py) sleeps 86400s between scans,
        # but that timer only ever elapses in a long-lived process. app.py
        # started that daemon at MODULE SCOPE, and signed_snapshot.py does
        # `import app as _app`, so all 16 launchd entrypoints reaching app
        # transitively spawned the scanner on every walker tick: it slept
        # 15s, ran the two heaviest statements in this function, and the
        # process exited before the 86400s sleep was ever reached.
        #
        # Owner-side pg_stat_statements over the window opening 2026-10-27
        # 03:12 ET counted 1,576 calls on the reclassified-rows COUNT(*)
        # and 1,617 on the daily_counts CTE, against a 24h loop that should
        # have fired ~3 times. Proof of the mechanism: this scan's own INFO
        # line appears 28,520 times across four walker .err.log files,
        # stamped with app.py as its source.
        #
        # NOT worker recycle -- that earlier diagnosis was wrong and is
        # disproven (3 "Booting worker" lines, 0 "WORKER TIMEOUT" in 24h).
        # The primary fix is the web-tier gate in app.py; this guard is
        # defence in depth for any future importer.
        #
        # The guard lives in Postgres rather than in the process because
        # process state is exactly what failed. It returns the previous
        # scan's receipts with skipped=True so the caller's INFO log still
        # reports real numbers.
        with conn.cursor() as cur:
            _ensure_rollup_cache_table(cur)
            cur.execute(
                "SELECT payload, computed_at FROM analytics_rollup_cache "
                "WHERE cache_key = %s",
                ("burst_cohort_scan",),
            )
            guard_row = cur.fetchone()
        conn.commit()
        if guard_row and guard_row[1] is not None:
            age = int(time.time()) - int(guard_row[1])
            if age < int(min_interval_seconds):
                prev = dict(guard_row[0] or {})
                prev["skipped"] = True
                prev["age_seconds"] = age
                return prev

        cutoff_ts = int(time.time()) - lookback_days * 86400

        # Step 1+2+3: compute daily unique-IP counts per (country, path),
        # then for each (country, path, day) compute the trailing-30d median
        # of the *other* days in the window.  We do this in one pass via a
        # window function: median of all days in ±30d around the candidate
        # that are NOT the candidate day itself.
        with conn.cursor() as cur:
            cur.execute("""
                WITH daily_counts AS (
                    SELECT
                        country,
                        path,
                        date_trunc('day', to_timestamp(ts))::DATE AS day,
                        COUNT(DISTINCT visitor_hash)              AS unique_ips
                    FROM page_views
                    WHERE ts >= %s
                      AND country IS NOT NULL
                      AND path IS NOT NULL
                    GROUP BY 1, 2, 3
                ),
                with_baseline AS (
                    SELECT
                        d.country,
                        d.path,
                        d.day,
                        d.unique_ips,
                        PERCENTILE_CONT(0.5) WITHIN GROUP (
                            ORDER BY b.unique_ips
                        ) AS baseline_med
                    FROM daily_counts d
                    LEFT JOIN daily_counts b
                        ON  b.country = d.country
                        AND b.path    = d.path
                        AND b.day    != d.day
                        AND b.day BETWEEN d.day - INTERVAL '30 days'
                                      AND d.day + INTERVAL '30 days'
                    GROUP BY d.country, d.path, d.day, d.unique_ips
                )
                SELECT
                    country, path, day, unique_ips, baseline_med,
                    CASE WHEN baseline_med > 0
                         THEN ROUND(unique_ips::NUMERIC / baseline_med::NUMERIC, 1)
                         ELSE NULL END AS multiplier
                FROM with_baseline
                WHERE unique_ips >= %s
                  AND (
                      baseline_med IS NULL
                      OR unique_ips > baseline_med * %s
                  )
                  AND unique_ips >= %s
                ORDER BY multiplier DESC NULLS FIRST
            """, (
                cutoff_ts,
                _BURST_COHORT_SPIKE_FLOOR,
                _BURST_COHORT_SPIKE_MULTIPLE,
                _BURST_COHORT_SPIKE_FLOOR,
            ))
            burst_rows = cur.fetchall()

        if not burst_rows:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM burst_cohort_days")
                total = cur.fetchone()[0]
            return {"inserted": 0, "total_cohort_days": total, "reclassified_rows": 0}

        # Upsert cohort days.
        with conn.cursor() as cur:
            cur.executemany("""
                INSERT INTO burst_cohort_days
                    (country, path, burst_day, unique_ips, baseline_med, multiplier,
                     classified_at)
                VALUES (%s, %s, %s, %s, %s, %s, NOW())
                ON CONFLICT (country, path, burst_day) DO UPDATE SET
                    unique_ips    = EXCLUDED.unique_ips,
                    baseline_med  = EXCLUDED.baseline_med,
                    multiplier    = EXCLUDED.multiplier,
                    classified_at = EXCLUDED.classified_at
            """, [
                (r[0], r[1], r[2], r[3], r[4], r[5])
                for r in burst_rows
            ])
            inserted = cur.rowcount

        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM burst_cohort_days")
            total = cur.fetchone()[0]

        # Count rows that will now be reclassified (for receipts).
        with conn.cursor() as cur:
            cur.execute("""
                SELECT COUNT(*)
                FROM page_views p
                WHERE p.country IS NOT NULL
                  AND (p.country, p.path,
                       date_trunc('day', to_timestamp(p.ts))::DATE)
                       IN (SELECT country, path, burst_day
                           FROM burst_cohort_days)
            """)
            reclassified = cur.fetchone()[0]

        result = {
            "inserted": inserted,
            "total_cohort_days": total,
            "reclassified_rows": reclassified,
        }

        # Stamp the guard so any later import of app -- on any host, in
        # any process -- cannot re-run the scan above inside the next
        # min_interval_seconds.
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO analytics_rollup_cache "
                "  (cache_key, hour_bucket, payload, computed_at) "
                "VALUES (%s, %s, %s::jsonb, %s) "
                "ON CONFLICT (cache_key) DO UPDATE SET "
                "  hour_bucket = EXCLUDED.hour_bucket, "
                "  payload     = EXCLUDED.payload, "
                "  computed_at = EXCLUDED.computed_at",
                ("burst_cohort_scan", _hour_bucket(),
                 json.dumps(result), int(time.time())),
            )
        conn.commit()

        return result
    except Exception as e:
        _log_err("scan_burst_cohorts", e)
        return {"error": str(e)}


# ─── Layer 2 (Answer Plausibility) storage helpers ───────────────────────
# See migrations/2026_07_21_answer_plausibility.sql for the schema.
# The alarms table is append-only; watermarks are upserted per metric.

def write_plausibility_alarm(
    metric,
    rule,
    observed,
    expected_behavior,
    consecutive_cycles=None,
    last_change_at=None,
    note=None,
):
    """Append one alarm row. Named-failure format per TRUTH_AUDIT_DESIGN.md."""
    conn = _get_writer_conn()
    if conn is None:
        return False
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO answer_plausibility_alarms "
                "  (metric, rule, observed, expected_behavior, "
                "   consecutive_cycles, last_change_at, note) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (metric, rule, str(observed), expected_behavior,
                 consecutive_cycles, last_change_at, note),
            )
        return True
    except Exception as e:
        _log_err(f"write_plausibility_alarm[{metric}/{rule}]", e)
        _drop_writer_conn()
        return False


def read_plausibility_watermark(metric):
    """Return (last_value, last_seen_at, extra) or (None, None, None)."""
    if not pg_available():
        return (None, None, None)
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT last_value, last_seen_at, extra "
                "FROM answer_plausibility_watermarks WHERE metric=%s",
                (metric,),
            )
            row = cur.fetchone()
            if row is None:
                return (None, None, None)
            return (row[0], row[1], row[2])
    except Exception:
        return (None, None, None)


def write_plausibility_watermark(metric, value, extra=None):
    """Upsert the watermark for one metric."""
    import json
    conn = _get_writer_conn()
    if conn is None:
        return False
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO answer_plausibility_watermarks "
                "  (metric, last_value, last_seen_at, extra) "
                "VALUES (%s, %s, NOW(), %s) "
                "ON CONFLICT (metric) DO UPDATE SET "
                "  last_value = EXCLUDED.last_value, "
                "  last_seen_at = EXCLUDED.last_seen_at, "
                "  extra = EXCLUDED.extra",
                (metric, value,
                 json.dumps(extra) if extra is not None else None),
            )
        return True
    except Exception as e:
        _log_err(f"write_plausibility_watermark[{metric}]", e)
        _drop_writer_conn()
        return False


def require_write(ok, label):
    """Walker-success hardening (Truth Audit Layer 1): a write helper
    returning False / 0 rows is a FAILURE, not a silent success.

    Callers wrap their write path so this raises into the walker's outer
    try/except, which records ok=False in walker_health — the fix for
    the lending_snapshot silent no-op class (walker reported success
    while pg_available() was False and nothing was written).
    """
    if not ok:
        raise WriterConnUnavailable(
            f"{label}: write did not land (pg_available={pg_available()})"
        )
    return ok


# ─── Truth Audit Phase 1: metric cycle history ───────────────────────────
# See migrations/2026_12_17_metric_cycle_history.sql for the schema.
# One row per metric per walker cycle; R1/R3 evaluate previous N values.

def write_metric_cycle(metric, value, observed_at=None):
    """Append one cycle observation. Returns True only if a row landed."""
    conn = _get_writer_conn()
    if conn is None:
        return False
    try:
        with conn.cursor() as cur:
            if observed_at is None:
                cur.execute(
                    "INSERT INTO metric_cycle_history (metric, value) "
                    "VALUES (%s, %s)",
                    (metric, value),
                )
            else:
                cur.execute(
                    "INSERT INTO metric_cycle_history "
                    "  (metric, value, observed_at) VALUES (%s, %s, %s)",
                    (metric, value, observed_at),
                )
            return cur.rowcount > 0
    except Exception as e:
        _log_err(f"write_metric_cycle[{metric}]", e)
        _drop_writer_conn()
        return False


def read_metric_cycle_history(metric, limit=50):
    """Last `limit` observations for a metric, chronological order.

    Returns [(observed_at, value), ...] oldest first — the shape
    truth_audit.evaluate_metric consumes. Empty list when PG is
    unavailable or the metric has no history yet.
    """
    if not pg_available():
        return []
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT observed_at, value FROM metric_cycle_history "
                "WHERE metric=%s ORDER BY observed_at DESC, id DESC "
                "LIMIT %s",
                (metric, limit),
            )
            rows = cur.fetchall()
            return [(r[0], float(r[1]) if r[1] is not None else None)
                    for r in reversed(rows)]
    except Exception:
        return []


# ── Layer 3 (External Legitimacy) ────────────────────────────────────────────
# See migrations/2026_07_22_cross_check.sql for the schema.

def write_cross_check_result(
    pair_key, check_type, external_source,
    local_value=None, external_value=None,
    tolerance=None, delta=None, status="agree", note=None,
):
    """Append one cross-check result row. Append-only per design doc."""
    conn = _get_writer_conn()
    if conn is None:
        return False
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO cross_check_results "
                "  (pair_key, check_type, local_value, external_value, "
                "   external_source, tolerance, delta, status, note) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (pair_key, check_type, local_value, external_value,
                 external_source, tolerance, delta, status, note),
            )
        return True
    except Exception as e:
        _log_err(f"write_cross_check_result[{pair_key}]", e)
        _drop_writer_conn()
        return False


def read_recent_cross_check_results(hours=48, status_filter=None):
    """Return rows from cross_check_results ordered newest first.

    When status_filter is provided (e.g. 'disagree'), only those rows are
    returned. Covers the Sunday queue audit opening act and /health surface.
    """
    import datetime
    if not pg_available():
        return []
    try:
        cutoff = (datetime.datetime.now(datetime.timezone.utc)
                  - datetime.timedelta(hours=hours))
        with pg_connect() as conn, conn.cursor() as cur:
            if status_filter:
                cur.execute(
                    "SELECT id, run_at, pair_key, check_type, local_value, "
                    "  external_value, external_source, tolerance, delta, "
                    "  status, note "
                    "FROM cross_check_results "
                    "WHERE status = %s AND run_at > %s "
                    "ORDER BY run_at DESC",
                    (status_filter, cutoff),
                )
            else:
                cur.execute(
                    "SELECT id, run_at, pair_key, check_type, local_value, "
                    "  external_value, external_source, tolerance, delta, "
                    "  status, note "
                    "FROM cross_check_results "
                    "WHERE run_at > %s "
                    "ORDER BY run_at DESC",
                    (cutoff,),
                )
            rows = cur.fetchall()
        cols = ("row_id", "run_at", "pair_key", "check_type", "local_value",
                "external_value", "external_source", "tolerance", "delta",
                "status", "note")
        return [dict(zip(cols, r)) for r in rows]
    except Exception as e:
        _log_err("read_recent_cross_check_results_failed", e)
        return []


def read_rlusd_supply_history(days=30):
    """Return list of dicts with the fields R1/R2 evaluate against, most-
    recent first. Bounded by ``days`` (most recent N calendar rows).
    Empty list if PG unreachable or table empty."""
    if not pg_available():
        return []
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT snapshot_date, xrpl_supply, eth_supply, "
                "       xrpl_net_change_24h "
                "FROM rlusd_supply_history "
                "ORDER BY snapshot_date DESC "
                "LIMIT %s",
                (int(days),),
            )
            rows = cur.fetchall()
        return [
            {
                "snapshot_date": r[0],
                "xrpl_supply": r[1],
                "eth_supply": r[2],
                "xrpl_net_change_24h": r[3],
            }
            for r in rows
        ]
    except Exception:
        return []


def count_burst_cohort_reclassified_rows():
    """Total page_view rows currently reclassified as bot by burst-cohort
    membership. Retained for callers that specifically want the
    burst-cohort surface (analytics detail views, docs). NOT the right
    denominator for R4's accepted-drop budget — see
    count_is_bot_true_page_views for that."""
    if not pg_available():
        return 0
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT COALESCE(SUM(unique_ips), 0) "
                "FROM burst_cohort_days"
            )
            row = cur.fetchone()
            return int(row[0] or 0)
    except Exception:
        return 0


def count_is_bot_true_page_views():
    """Total page_view rows currently marked is_bot=TRUE. This is the
    ground-truth surface the live classifier reads (page_view_stats
    counts humans as `is_bot IS NOT TRUE`), so its delta since the last
    R4 watermark is the correct accepted-drop budget: every classifier
    that promotes a row to bot — burst_cohort_days trigger,
    page_view_bot_hashes trigger, scanner_combos_confirmed trigger, or
    the mainline is_bot_writer — increments this count by one.

    Founding case 2026-07-30: R4 was scoped to burst_cohort_days only
    (5,636 rows) while the live is_bot=TRUE pool was 77,739 rows across
    four surfaces. Eight overnight false alarms every one carrying the
    note "burst-cohort delta since watermark = 0 (accepted drop
    budget)" while a legitimate reclassifier had promoted 297+ rows via
    a sibling surface R4 couldn't see."""
    if not pg_available():
        return 0
    try:
        with pg_connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM page_views WHERE is_bot=TRUE")
            row = cur.fetchone()
            return int(row[0] or 0)
    except Exception:
        return 0


def ensure_is_bot_schema():
    """Idempotent: add is_bot column + partial index + classification meta
    table if they don't exist. Safe to call on every writer run.
    CREATE INDEX CONCURRENTLY requires autocommit — handled separately.

    Also ensures page_view_scanner_combos_confirmed exists (see
    migrations/2026_07_26_scanner_combos_confirmed.sql). Same call-site
    ownership as the rest of the is_bot schema — one function, one place
    a future reader looks for classification-related DDL."""
    if not pg_available():
        return
    try:
        with rpc_loop_safe_pg_connect() as conn:
            with conn.cursor() as cur:
                # information_schema pre-check on page_views.is_bot: Postgres'
                # `ADD COLUMN IF NOT EXISTS` still requires ACCESS EXCLUSIVE on
                # the target table to check existence. On the high-write
                # page_views table, this blocks under any concurrent lock
                # holder (autovacuum in particular) until the pooler-side
                # statement_timeout cancels the DDL. That was the root cause
                # of the nightly ~22:00 EDT is_bot_writer flap observed
                # 2026-09-10 → 2026-09-13 — a lock, not compute. The
                # information_schema lookup is a millisecond catalog read
                # that takes no lock on page_views; the ALTER only fires
                # on true bootstrap.
                cur.execute(
                    "SELECT 1 FROM information_schema.columns "
                    "WHERE table_schema = 'public' "
                    "  AND table_name = 'page_views' "
                    "  AND column_name = 'is_bot'"
                )
                if cur.fetchone() is None:
                    cur.execute(
                        "ALTER TABLE page_views "
                        "ADD COLUMN IF NOT EXISTS is_bot BOOLEAN DEFAULT NULL"
                    )
                cur.execute(
                    "CREATE TABLE IF NOT EXISTS page_view_classification_meta ("
                    "  key TEXT PRIMARY KEY,"
                    "  value TEXT NOT NULL,"
                    "  updated_at TIMESTAMPTZ DEFAULT NOW()"
                    ")"
                )
                cur.execute(
                    "CREATE TABLE IF NOT EXISTS page_view_scanner_combos_confirmed ("
                    "  path                  TEXT        NOT NULL,"
                    "  user_agent            TEXT        NOT NULL,"
                    "  confirmed_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),"
                    "  confirmed_by          TEXT        NOT NULL,"
                    "  evidence_ratio        NUMERIC,"
                    "  evidence_row_count    INTEGER,"
                    "  evidence_window_start BIGINT,"
                    "  evidence_window_end   BIGINT,"
                    "  last_seen_at          TIMESTAMPTZ,"
                    "  notes                 TEXT,"
                    "  PRIMARY KEY (path, user_agent),"
                    "  CHECK (confirmed_by IN ('auto', 'reviewed', 'manual'))"
                    ")"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS "
                    "page_view_scanner_combos_confirmed_by_idx "
                    "ON page_view_scanner_combos_confirmed "
                    "(confirmed_by, confirmed_at DESC)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS "
                    "page_view_scanner_combos_confirmed_last_seen_idx "
                    "ON page_view_scanner_combos_confirmed "
                    "(last_seen_at DESC NULLS LAST)"
                )
        # CREATE INDEX CONCURRENTLY needs autocommit (outside transaction)
        dsn = pg_url()
        idx_conn = psycopg.connect(
            dsn,
            autocommit=True,
            connect_timeout=15,
            keepalives=1,
            keepalives_idle=30,
            keepalives_interval=10,
            keepalives_count=3,
        )
        apply_pytest_write_guard(idx_conn, dsn)
        try:
            with idx_conn.cursor() as cur:
                cur.execute(
                    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_page_views_human "
                    "ON page_views (ts) WHERE is_bot IS NOT TRUE"
                )
        finally:
            idx_conn.close()
    except Exception as e:
        _log_err_and_raise("ensure_is_bot_schema_failed", e)


def get_classification_meta(keys=None):
    """Read page_view_classification_meta rows. Returns dict of key→value.
    If keys is provided, filters to those keys only."""
    if not pg_available():
        return {}
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                if keys:
                    ph = ",".join(["%s"] * len(keys))
                    cur.execute(
                        f"SELECT key, value FROM page_view_classification_meta "
                        f"WHERE key IN ({ph})",
                        list(keys),
                    )
                else:
                    cur.execute(
                        "SELECT key, value FROM page_view_classification_meta"
                    )
                return dict(cur.fetchall())
    except Exception:
        return {}


def set_classification_meta(updates):
    """Upsert key→value pairs into page_view_classification_meta.
    `updates` is a dict of {key: value} (all values stored as text)."""
    if not pg_available() or not updates:
        return
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                for key, value in updates.items():
                    cur.execute(
                        "INSERT INTO page_view_classification_meta (key, value) "
                        "VALUES (%s, %s) "
                        "ON CONFLICT (key) DO UPDATE SET "
                        "  value = EXCLUDED.value, updated_at = NOW()",
                        (key, str(value)),
                    )
            conn.commit()
    except Exception as e:
        _log_err("set_classification_meta_failed", e)


#: Ceiling on rows per INSERT/DELETE batch in _sync_key_table.
#: A single-statement INSERT VALUES is bounded by the Postgres wire
#: protocol's int16 parameter count (65535); at 2 params/tuple that caps one
#: statement at 32767 tuples. Exceeding it raised an OperationalError that
#: _log_err swallowed, so the entire refresh silently no-opped — incident
#: 2026-09-05: 33091 tuples, writer walker_health stayed green, the canary
#: only flagged a +22 delta 3h later. 10000 keeps 3x headroom. Under
#: diff-sync the batches are normally single digits, so this is a ceiling
#: that should no longer be approached — but it stays, because the failure
#: mode it guards is silent.
_SYNC_CHUNK = 10000


def _sync_key_table(cur, table, cols, desired):
    """Make `table` hold exactly `desired`, writing ONLY the difference.

    `cols` is the (col_a, col_b) pair forming the table's full primary key;
    `desired` is a set of 2-tuples. Returns (added, removed) counts.

    Replaces the previous DELETE-everything + INSERT-everything rebuild,
    which rewrote every row every cycle regardless of whether anything
    changed. Measured on prod 2026-10-10: page_view_bot_hashes held 79,901
    rows and exactly 6 of them changed per cycle (0.008% — 6 added, 0
    removed). At the writer's 5-minute cadence (288 cycles/day) the rebuild
    burned ~46.0M row-writes/day to apply ~1,700 real ones.
    pg_stat_statements showed ~360M inserts / ~355M deletes, consistent with
    ~15.5 days at that rate. It also kept autovacuum clearing ~80k dead
    tuples every 5 minutes and left the table at 47 MB for ~80k rows of two
    short text columns (~10x bloat).

    Properties preserved from the rebuild, all load-bearing:

    * **Caller's transaction.** This function is NOT atomic on its own; it
      relies on the caller holding one transaction so readers never see a
      half-synced table. Same guarantee the DELETE+INSERT pair had.
    * **No TRUNCATE.** TRUNCATE takes AccessExclusive, which queues behind
      any concurrent reader and then dies at statement_timeout; the
      analytics render reads these tables. INSERT/DELETE take RowExclusive
      and coexist with concurrent SELECTs.
    * **Sole-writer invariant.** Only scripts/is_bot_writer.py drives the
      refresh; app.py stopped after the cross-host contention deadlock storm
      in docs/WALKER_WOUNDS_2026-08-22.md.
    * **ON CONFLICT DO NOTHING** makes the insert arm idempotent, so a
      retried or overlapping cycle cannot raise on the primary key.

    `table` and `cols` are interpolated into SQL. They are internal
    constants from this module's own call sites, never caller or request
    input; `desired` is the only parameterised data.
    """
    col_a, col_b = cols
    cur.execute(f"SELECT {col_a}, {col_b} FROM {table}")
    current = {(r[0], r[1]) for r in cur.fetchall()}
    to_add = sorted(desired - current)
    to_del = sorted(current - desired)

    for i in range(0, len(to_add), _SYNC_CHUNK):
        chunk = to_add[i:i + _SYNC_CHUNK]
        ph = ",".join(["(%s,%s)"] * len(chunk))
        cur.execute(
            f"INSERT INTO {table} ({col_a}, {col_b}) VALUES {ph} "
            f"ON CONFLICT ({col_a}, {col_b}) DO NOTHING",
            [v for row in chunk for v in row],
        )

    for i in range(0, len(to_del), _SYNC_CHUNK):
        chunk = to_del[i:i + _SYNC_CHUNK]
        ph = ",".join(["(%s,%s)"] * len(chunk))
        cur.execute(
            f"DELETE FROM {table} WHERE ({col_a}, {col_b}) IN ({ph})",
            [v for row in chunk for v in row],
        )

    return len(to_add), len(to_del)


# ── Incremental pattern arms: watermark keys + full-rescan budget ─────────
# (2026-11-14) The watermark is only ever valid for the pattern list that
# produced it, so it is stored next to a signature of that list.
BOT_HASH_PATTERN_SIG_KEY = "bot_hash_pattern_sig"
BOT_HASH_PATTERN_WATERMARK_KEY = "bot_hash_pattern_watermark_ts"

# Ceiling for the ONE full rescan a pattern change forces. Applied with
# SET LOCAL so it dies with that transaction -- it raises the limit for that
# run only and can never become the 5-minute norm. The normal cap (~25 s) is
# what the unbounded scan was tripping; a full rescan of 1.02M rows measured
# ~25-26 s, so 10 min is generous headroom as page_views grows.
BOT_HASH_FULL_RESCAN_TIMEOUT_MS = 600_000


def bot_pattern_signature():
    """Stable short hash of the exact pattern lists the pattern arms scan with.

    Why the watermark is keyed to this: a ts window only ever looks FORWARD,
    but adding a pattern changes the verdict on rows already behind the
    watermark, which an incremental run would never revisit. Keying the
    watermark to the pattern list makes that self-correcting -- a changed list
    no longer matches the stored signature, which invalidates the watermark
    and forces one full rescan before incremental resumes.

    Sorted, so reordering a list (cosmetic) does not force a rescan, while
    adding, removing or editing a pattern (semantic) does.
    """
    h = hashlib.sha256()
    for pat in sorted(BOT_PATH_PATTERNS):
        h.update(b"path\x00" + pat.encode("utf-8") + b"\x00")
    for pat in sorted(BOT_UA_PATTERNS):
        h.update(b"ua\x00" + pat.encode("utf-8") + b"\x00")
    return h.hexdigest()[:16]


def refresh_bot_hash_tables():
    """Materialise bot classification data into two small Postgres tables so
    every analytics() render can filter against an indexed join instead of
    binding ~11k literal params or scanning page_views twice per query.

    Table 1 — page_view_bot_hashes (hash_type TEXT, hash TEXT PK):
      Stores visitor_hash and ip_day_hash values of rows that match
      BOT_PATH_PATTERNS / BOT_UA_PATTERNS (row_pred). Mirrors exactly what
      the legacy session_pred IN-subqueries select against, so classification
      is identical to the legacy path.

    Table 2 — page_view_scanner_combos (path TEXT, user_agent TEXT PK):
      Stores (path, user_agent) pairs that meet the scanner-fleet criteria
      (≥30 hits, hits ≈ visitors in the last 7d). Replaces the per-query
      GROUP BY / HAVING subquery with a single indexed lookup.

    Both tables are truncated + reinserted on each call (full refresh).
    Creates the tables on first run — no separate migration needed.

    Sets _bot_hash_table_ready = True on success so _bot_filter_sql can
    switch to the table path. Safe to call from a background thread.
    """
    global _bot_hash_table_ready
    if not pg_available():
        return
    path_likes = " OR ".join("path LIKE %s" for _ in BOT_PATH_PATTERNS)
    ua_likes = " OR ".join(
        "COALESCE(user_agent, '') ILIKE %s" for _ in BOT_UA_PATTERNS
    )
    row_pred = f"(({path_likes}) OR ({ua_likes}))"
    row_params = list(BOT_PATH_PATTERNS) + list(BOT_UA_PATTERNS)
    scanner_ts = int(time.time()) - 7 * 86400
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                # Create tables idempotently
                cur.execute(
                    "CREATE TABLE IF NOT EXISTS page_view_bot_hashes ("
                    "  hash_type TEXT NOT NULL,"
                    "  hash TEXT NOT NULL,"
                    "  PRIMARY KEY (hash_type, hash)"
                    ")"
                )
                # No secondary index here on purpose: the PRIMARY KEY
                # (hash_type, hash) btree already serves every lookup this
                # table gets. idx_pvbh_lookup duplicated that key exactly,
                # so it doubled index write amplification for zero read
                # benefit. Dropped 2026-10-10 — do not re-add.
                cur.execute(
                    "CREATE TABLE IF NOT EXISTS page_view_scanner_combos ("
                    "  path TEXT NOT NULL,"
                    "  user_agent TEXT NOT NULL,"
                    "  PRIMARY KEY (path, user_agent)"
                    ")"
                )

                # D (2026-10-24, Neon egress): the desired hash set is built
                # and diffed ENTIRELY in SQL. Until today this pulled every
                # distinct visitor_hash (~56k) and ip_day_hash (~48k) to the
                # client, then _sync_key_table pulled the whole existing table
                # (~115k rows) to diff against -- ~9.3 MB per run, 288 runs a
                # day = 2.35 GB/day of egress to apply ~6 real changes. Now
                # the only bytes that leave Neon are two rowcounts. Same
                # predicates, same growth-path rule, same diff semantics (add
                # what's missing, delete what's gone), same single transaction.
                # ── Provenance + incremental pattern arms (2026-11-14) ──────
                # The two PATTERN arms (row_pred over path/UA) used to rescan
                # ALL of page_views every 5 minutes: a Parallel Seq Scan over
                # 1.02M rows / 626 MB with 207 OR'd LIKE/ILIKE predicates and
                # no ts bound whatsoever. It crossed the statement_timeout as
                # a one-off on 2026-11-10 and then 3 times consecutively on
                # 2026-11-14 (~25-26 s against a ~25 s cap), flapping as the
                # table grew past the limit.
                #
                # row_pred is MONOTONIC: it is a per-row predicate, and
                # page_views rows are never updated or deleted, so once a hash
                # has one matching row it matches forever. That is what makes
                # a ts window EXACT here rather than approximate -- nothing
                # already derived can stop being true, so a forward-only scan
                # misses nothing.
                #
                # The WINDOWED arms (growth 30 d, contact 400 d, claims 400 d)
                # are NOT monotonic: their HAVING clauses use exact equality,
                # so a visitor who gains a second pageview must be un-flagged.
                # They keep their full recompute + diff.
                #
                # Provenance is what lets the two share one table: the DELETE
                # may only remove a row the windowed arms own and the pattern
                # arms do not. Both columns are constant-default FALSE, which
                # is metadata-only in PG11+ (no table rewrite, no index
                # build), so the migration is cheap -- and until the first run
                # marks rows, the DELETE owns nothing and removes nothing.
                # CHECK THE CATALOG FIRST (owner ruling 2026-11-02, applied
                # here 2026-11-14). The first cut of this change fired two
                # bare ADD COLUMN IF NOT EXISTS on EVERY tick -- the exact
                # defect amendment_majority_walker was fixed for. ADD COLUMN
                # takes ACCESS EXCLUSIVE even when the column already exists,
                # because Postgres must lock the relation to decide there is
                # nothing to do. This writer runs every 5 min (288x/day), so
                # ticks land inside the 22:00 ET pg_backup window most nights;
                # pg_dump holds ACCESS SHARE on every table for its whole run
                # (~19 min on 2026-11-01) and the lock queue is FIFO, so the
                # ALTER would not merely wait -- every reader arriving after
                # it queues BEHIND it. That cost the majority walker 126
                # aborted ticks before the catalog pre-check went in.
                #
                # information_schema.columns takes no lock on the table, so
                # the steady state (both columns present, which is production
                # from the first run onward) costs one catalog read and cannot
                # enter a lock queue at all.
                cur.execute(
                    "SELECT column_name FROM information_schema.columns "
                    " WHERE table_schema = 'public' "
                    "   AND table_name = 'page_view_bot_hashes' "
                    "   AND column_name IN ('pattern_owned', 'window_owned')"
                )
                _present = {r[0] for r in cur.fetchall()}
                _missing = [c for c in ("pattern_owned", "window_owned")
                            if c not in _present]
                if _missing:
                    # Genuinely missing, so the DDL has to run -- but it must
                    # never park an ACCESS EXCLUSIVE lock in front of the
                    # analytics readers. lock_timeout turns a collision into
                    # "deferred, retries in 5 minutes". SET LOCAL keeps it
                    # scoped to this transaction instead of leaking onto a
                    # pooled session.
                    try:
                        cur.execute("SET LOCAL lock_timeout = '2s'")
                        for _col in _missing:
                            cur.execute(
                                "ALTER TABLE page_view_bot_hashes "
                                f"ADD COLUMN IF NOT EXISTS {_col} "
                                "BOOLEAN NOT NULL DEFAULT FALSE"
                            )
                    except Exception as e:  # noqa: BLE001 -- deferred, not broken
                        # Unlike the majority walker, this tick's real work
                        # READS these columns, so it cannot carry on without
                        # them. Abort the refresh cleanly and let the next
                        # tick retry: returning (not raising) keeps the
                        # walker's forward pass alive, and leaving
                        # _bot_hash_table_ready False makes _bot_filter_sql
                        # fall back to the legacy predicate meanwhile.
                        conn.rollback()
                        _bot_hash_table_ready = False
                        if _is_lock_timeout(e):
                            _log_err("bot_hash_provenance_ddl_lock_timeout", e)
                        else:
                            _log_err("bot_hash_provenance_ddl_failed", e)
                        print(
                            "[db] bot_hash_provenance_ddl deferred "
                            f"missing={','.join(_missing)} -- retrying next tick",
                            file=sys.stderr,
                        )
                        return

                pattern_sig = bot_pattern_signature()
                cur.execute(
                    "SELECT key, value FROM page_view_classification_meta "
                    " WHERE key IN (%s, %s)",
                    (BOT_HASH_PATTERN_SIG_KEY, BOT_HASH_PATTERN_WATERMARK_KEY),
                )
                _meta = dict(cur.fetchall())
                try:
                    watermark = int(_meta[BOT_HASH_PATTERN_WATERMARK_KEY])
                except (KeyError, TypeError, ValueError):
                    watermark = None
                # A changed pattern list invalidates the watermark: the new
                # pattern's verdict on older rows was never computed.
                full_rescan = (
                    _meta.get(BOT_HASH_PATTERN_SIG_KEY) != pattern_sig
                    or watermark is None
                )

                # Ceiling comes off page_views_ts_idx (ts DESC) -- an
                # index-only read, not a scan. Bounding the arms by it and
                # storing exactly it means a row ingested mid-transaction is
                # picked up next run, instead of being skipped by a watermark
                # that claimed to cover it.
                cur.execute("SELECT COALESCE(MAX(ts), 0) FROM page_views")
                scan_ceiling = int(cur.fetchone()[0] or 0)

                if full_rescan:
                    # SET LOCAL dies with this transaction, so the raised
                    # ceiling covers THIS run only and can never silently
                    # become the 5-minute norm.
                    # SET takes no bound parameters -- Postgres parses it
                    # before the extended-protocol bind, so "= %s" fails with
                    # `syntax error at or near "$1"`. Shipped that way in
                    # a41d445 and it took is_bot_writer down on every tick
                    # (the rescan branch runs until a watermark is stored, so
                    # there was no self-recovery). The value is a module-level
                    # int constant, so interpolating it is injection-free --
                    # int() is belt-and-braces to keep it that way if the
                    # constant is ever edited into a string.
                    cur.execute(
                        "SET LOCAL statement_timeout = "
                        f"{int(BOT_HASH_FULL_RESCAN_TIMEOUT_MS)}"
                    )
                    pattern_window_sql = ""
                    pattern_window_params = []
                else:
                    pattern_window_sql = " AND ts > %s AND ts <= %s "
                    pattern_window_params = [watermark, scan_ceiling]
                print(
                    "[db] bot_hashes_pattern_arms mode=%s sig=%s watermark=%s "
                    "ceiling=%s" % (
                        "full-rescan" if full_rescan else "incremental",
                        pattern_sig, watermark, scan_ceiling),
                    file=sys.stderr,
                )

                # Pattern arms write straight to the real table: monotonic and
                # insert-only, so they never join the diff. DO UPDATE fires
                # only for a row no pattern arm has claimed yet, so a steady
                # state writes no new row versions.
                for _hash_type, _column in (
                    ("visitor", "visitor_hash"), ("ip_day", "ip_day_hash"),
                ):
                    cur.execute(
                        "INSERT INTO page_view_bot_hashes "
                        "            (hash_type, hash, pattern_owned) "
                        f"SELECT DISTINCT %s, {_column}, TRUE FROM page_views "
                        f" WHERE {_column} IS NOT NULL AND {row_pred} "
                        f"       {pattern_window_sql} "
                        "ON CONFLICT (hash_type, hash) DO UPDATE "
                        "   SET pattern_owned = TRUE "
                        " WHERE page_view_bot_hashes.pattern_owned IS NOT TRUE",
                        [_hash_type] + row_params + pattern_window_params,
                    )
                    print(
                        f"[db] bot_hashes_pattern_arm {_hash_type} "
                        f"touched={cur.rowcount}", file=sys.stderr,
                    )

                growth_ts = int(time.time()) - GROWTH_PATH_LOOKBACK_DAYS * 86400
                growth_path_likes = " OR ".join(
                    "path LIKE %s" for _ in GROWTH_PATH_PATTERNS
                )
                # _desired_bot_hashes now carries the WINDOWED arms only --
                # it is the diff set, and the pattern arms are not in it.
                cur.execute(
                    "CREATE TEMP TABLE IF NOT EXISTS _desired_bot_hashes ("
                    "  hash_type TEXT NOT NULL, hash TEXT NOT NULL,"
                    "  PRIMARY KEY (hash_type, hash)) ON COMMIT DROP"
                )
                cur.execute("DELETE FROM _desired_bot_hashes")
                # v6 rule 2 -- growth-path-cluster (approved 2026-09-06). Any
                # visitor_hash that hit >=5 DISTINCT growth paths in a single
                # UTC day in the last 30 days is a scanner; folded into the
                # visitor arm so no new table/trigger is needed.
                cur.execute(
                    "INSERT INTO _desired_bot_hashes (hash_type, hash) "
                    "SELECT DISTINCT 'visitor', visitor_hash FROM ("
                    "  SELECT visitor_hash FROM page_views "
                    "   WHERE visitor_hash IS NOT NULL AND ts > %s "
                    f"    AND ({growth_path_likes}) "
                    "   GROUP BY visitor_hash, date_trunc('day', to_timestamp(ts))::DATE "
                    "  HAVING COUNT(DISTINCT path) >= %s) g "
                    "ON CONFLICT DO NOTHING",
                    [growth_ts] + list(GROWTH_PATH_PATTERNS) + [GROWTH_PATH_DISTINCT_THRESHOLD],
                )
                # v6 rule 3 -- /contact form-spam scanner (approved
                # 2026-11-04). A visitor whose ENTIRE history is one
                # no-referrer pageview of /contact. See the sizing block at
                # CONTACT_SCANNER_PATH. HAVING uses exact equality so any
                # second pageview, second path, or referrer excludes the
                # visitor -- an open tab can never be caught.
                contact_ts = int(time.time()) - CONTACT_SCANNER_LOOKBACK_DAYS * 86400
                cur.execute(
                    "INSERT INTO _desired_bot_hashes (hash_type, hash) "
                    "SELECT 'visitor', visitor_hash FROM page_views "
                    " WHERE visitor_hash IS NOT NULL AND ts > %s "
                    " GROUP BY visitor_hash "
                    "HAVING COUNT(*) = 1 "
                    "   AND COUNT(DISTINCT path) = 1 "
                    "   AND MIN(path) = %s "
                    "   AND COUNT(*) FILTER ("
                    "         WHERE referrer IS NOT NULL AND referrer <> ''"
                    "       ) = 0 "
                    "ON CONFLICT DO NOTHING",
                    [contact_ts, CONTACT_SCANNER_PATH],
                )
                # v6 rule 4 -- aocr.org spoofed-referrer /claims/* fetchers.
                # Scoped to /claims/ only: the 5 visitors who arrived from
                # aocr.org and landed on /verify are left human.
                claims_ts = int(time.time()) - CLAIMS_SCANNER_LOOKBACK_DAYS * 86400
                claims_host_clause = " OR ".join(
                    "SUBSTRING(referrer FROM 'https?://([^/]+)') = %s"
                    for _ in CLAIMS_REFERRER_HOSTS
                )
                cur.execute(
                    # NB: 'visitor' literal first, matching every other arm.
                    # _desired_bot_hashes is (hash_type, hash), so a bare
                    # SELECT visitor_hash would insert one value into two
                    # columns. It also keeps the egress guard in
                    # tests/test_bot_hashes_upsert.py satisfied: this is an
                    # INSERT..SELECT executed server-side, so no hash crosses
                    # the wire, but that guard is a string test and the bare
                    # form reads identical to the 2026-10-24 egress bug.
                    "INSERT INTO _desired_bot_hashes (hash_type, hash) "
                    "SELECT DISTINCT 'visitor', visitor_hash FROM page_views "
                    " WHERE visitor_hash IS NOT NULL AND ts > %s "
                    "   AND path LIKE %s "
                    f"   AND ({claims_host_clause}) "
                    "ON CONFLICT DO NOTHING",
                    [claims_ts, CLAIMS_SCANNER_PATH_PREFIX + "%"]
                    + list(CLAIMS_REFERRER_HOSTS),
                )
                # Diff the WINDOWED arms only. No TRUNCATE (would take
                # AccessExclusive against the analytics readers).
                cur.execute(
                    "INSERT INTO page_view_bot_hashes "
                    "            (hash_type, hash, window_owned) "
                    "SELECT d.hash_type, d.hash, TRUE FROM _desired_bot_hashes d "
                    "ON CONFLICT (hash_type, hash) DO UPDATE "
                    "   SET window_owned = TRUE "
                    " WHERE page_view_bot_hashes.window_owned IS NOT TRUE"
                )
                bot_hashes_added = cur.rowcount
                # Leaving the window clears the marker but KEEPS the row when a
                # pattern arm also owns it, so the marker stays truthful and
                # the row stays classified.
                cur.execute(
                    "UPDATE page_view_bot_hashes p SET window_owned = FALSE "
                    " WHERE p.window_owned AND p.pattern_owned "
                    "   AND NOT EXISTS (SELECT 1 FROM _desired_bot_hashes d "
                    "                   WHERE d.hash_type = p.hash_type "
                    "                     AND d.hash = p.hash)"
                )
                # Removal is scoped by provenance: a pattern-owned row is
                # never deleted here. This is what stops the forward-only
                # window from un-tagging anything already derived.
                cur.execute(
                    "DELETE FROM page_view_bot_hashes p "
                    " WHERE p.window_owned AND NOT p.pattern_owned "
                    "   AND NOT EXISTS (SELECT 1 FROM _desired_bot_hashes d "
                    "                   WHERE d.hash_type = p.hash_type "
                    "                     AND d.hash = p.hash)"
                )
                bot_hashes_removed = cur.rowcount
                print(f"[db] bot_hashes_sync added={bot_hashes_added} removed={bot_hashes_removed}", file=sys.stderr)

                # Advance the watermark only after every arm succeeded, and
                # only to the ceiling the arms actually scanned. A failure
                # anywhere above rolls this back with the transaction, so the
                # next run re-covers the same span rather than skipping it.
                cur.execute(
                    "INSERT INTO page_view_classification_meta (key, value) "
                    "VALUES (%s, %s), (%s, %s) "
                    "ON CONFLICT (key) DO UPDATE "
                    "  SET value = EXCLUDED.value, updated_at = NOW()",
                    (BOT_HASH_PATTERN_SIG_KEY, pattern_sig,
                     BOT_HASH_PATTERN_WATERMARK_KEY, str(scan_ceiling)),
                )

                # Scanner (path, ua) combos -- capture hits + distinct_visitors
                # so we can auto-ratchet into page_view_scanner_combos_confirmed
                # with evidence fields (see block below). Small result set.
                cur.execute(
                    "SELECT path, user_agent, COUNT(*)::int AS hits, "
                    "       COUNT(DISTINCT visitor_hash)::int AS dv "
                    "  FROM page_views "
                    " WHERE user_agent IS NOT NULL AND ts > %s "
                    " GROUP BY path, user_agent "
                    "HAVING COUNT(*) >= 30 "
                    "   AND COUNT(*) <= COUNT(DISTINCT visitor_hash) * 1.10",
                    [scanner_ts],
                )
                scanner_combos_full = cur.fetchall()
                scanner_combos = [(p, u) for p, u, h, d in scanner_combos_full]

                _sync_key_table(
                    cur,
                    "page_view_scanner_combos",
                    ("path", "user_agent"),
                    set(scanner_combos),
                )

                # Auto-ratchet into page_view_scanner_combos_confirmed.
                # Detection is transient; conviction is permanent. Any combo
                # that meets the scanner rule gets a confirmed_by='auto' row
                # on first detection; original evidence is preserved on
                # conflict (only last_seen_at advances). Reversal is a
                # governance decision, not automatic. See
                # docs/IS_BOT_SCANNER_MEMORY_FIX_2026-07-26.md §4c.
                if scanner_combos_full:
                    window_end_ts = int(time.time())
                    window_start_ts = scanner_ts
                    ratchet_rows = [
                        (
                            p, u,
                            round(hits / max(dv, 1), 4),  # evidence_ratio
                            hits,                          # evidence_row_count
                            window_start_ts,
                            window_end_ts,
                        )
                        for p, u, hits, dv in scanner_combos_full
                    ]
                    # 6 params/row → 10924 rows per statement max under
                    # int16 param cap. Chunk at 5000 for headroom parity
                    # with the other two INSERTs.
                    _RATCHET_CHUNK = 5000
                    for i in range(0, len(ratchet_rows), _RATCHET_CHUNK):
                        chunk = ratchet_rows[i:i + _RATCHET_CHUNK]
                        r_ph = ",".join(
                            ["(%s,%s,'auto',%s,%s,%s,%s,NOW())"] * len(chunk)
                        )
                        r_flat = [v for row in chunk for v in row]
                        cur.execute(
                            f"INSERT INTO page_view_scanner_combos_confirmed "
                            f"(path, user_agent, confirmed_by, evidence_ratio, "
                            f" evidence_row_count, evidence_window_start, "
                            f" evidence_window_end, last_seen_at) "
                            f"VALUES {r_ph} "
                            f"ON CONFLICT (path, user_agent) DO UPDATE "
                            f"  SET last_seen_at = NOW()",
                            r_flat,
                        )

            conn.commit()
        _bot_hash_table_ready = True
    except Exception as e:
        # telemetry_fail_loud: re-raise so the caller (is_bot_writer)
        # sees the failure and its walker_health row goes red. Prior
        # silent-catch masked the 2026-09-05 param-cap incident for
        # ~3h before the canary caught the downstream drift.
        _log_err("refresh_bot_hash_tables_failed", e)
        _bot_hash_table_ready = False
        raise


def compute_bot_hash_sets(conn):
    """Materialize the visitor_hash and ip_day_hash sets that _bot_filter_sql's
    session_pred IN-subqueries would otherwise re-evaluate on every call.
    Two queries over page_views instead of the 44 a full analytics render fires
    (22 downstream reads × 2 IN-subqueries each).

    Uses row_pred only (path + UA patterns) — mirroring exactly what the legacy
    session_pred subqueries select against. scanner_pred and cohort_pred stay as
    per-query predicates in the fast path: scanner uses an IN-materialized
    subquery Postgres hashes once per query (fast, and needs a fresh ts
    threshold each render); cohort is a tiny table.

    Returns (visitor_hashes: frozenset, ip_day_hashes: frozenset).
    """
    path_likes = " OR ".join("path LIKE %s" for _ in BOT_PATH_PATTERNS)
    ua_likes = " OR ".join(
        "COALESCE(user_agent, '') ILIKE %s" for _ in BOT_UA_PATTERNS
    )
    row_pred = f"(({path_likes}) OR ({ua_likes}))"
    params = list(BOT_PATH_PATTERNS) + list(BOT_UA_PATTERNS)
    vh, ih = set(), set()
    try:
        with conn.cursor() as cur:
            cur.execute(
                f"SELECT DISTINCT visitor_hash FROM page_views "
                f"WHERE visitor_hash IS NOT NULL AND {row_pred}",
                params,
            )
            for (v,) in cur.fetchall():
                vh.add(v)
            cur.execute(
                f"SELECT DISTINCT ip_day_hash FROM page_views "
                f"WHERE ip_day_hash IS NOT NULL AND {row_pred}",
                params,
            )
            for (i,) in cur.fetchall():
                ih.add(i)
    except Exception:
        pass
    return frozenset(vh), frozenset(ih)


def _bot_filter_sql(kind, precomputed=None):
    """Builds a WHERE-clause fragment that selects human / bot / all rows.
    Returns (fragment, params). Fragment starts with `AND ` so it can be
    appended to an existing WHERE. `kind` is "human", "bot", or "all".

    `precomputed`: optional (visitor_hashes, ip_day_hashes) frozensets from
    compute_bot_hash_sets(). When passed, the two IN-subqueries collapse
    to literal IN lists — a ~3.5× per-query speedup at prod Neon on ~100k
    page_views (measured 2026-07-23: 2.4s subquery form → 0.7s literal form).

    A row counts as bot if EITHER (a) the row itself matches the path or
    user_agent patterns, or (b) its visitor_hash OR ip_day_hash appears on
    ANY bot-shaped row anywhere in page_views. Clause (b)'s two-key form
    catches both rotating-IP scanners (same UA, many IPs → linked by
    visitor_hash) and rotating-UA scanners (same IP, many UAs → linked by
    ip_day_hash). Pre-rollout rows have NULL ip_day_hash; COALESCE keeps
    them out of the join entirely rather than collapsing to '' which would
    falsely link unrelated NULL-hash rows."""
    if kind == "all":
        return "", []
    path_likes = " OR ".join("path LIKE %s" for _ in BOT_PATH_PATTERNS)
    # COALESCE collapses NULL UA to '' so ILIKE returns FALSE rather than
    # NULL; otherwise three-valued logic drops NULL-UA rows from BOTH the
    # human and bot buckets (NOT NULL is NULL, not TRUE).
    ua_likes = " OR ".join(
        "COALESCE(user_agent, '') ILIKE %s" for _ in BOT_UA_PATTERNS
    )
    row_pred = f"(({path_likes}) OR ({ua_likes}))"
    if _is_bot_column_ready:
        # Fastest path: is_bot column + partial index on page_views.
        # Each query is a simple index scan — no filter evaluation per row.
        # The column is maintained by the is_bot writer and canary-verified.
        if kind == "bot":
            return "AND is_bot = TRUE", []
        return "AND is_bot IS NOT TRUE", []
    if _bot_hash_table_ready:
        # Fastest path: all session/scanner state lives in small Postgres
        # tables refreshed every warmer cycle (~30s). Postgres materialises
        # each as a hash-set — O(1) per page_views row, no param binding.
        # No Python-side params needed beyond row_pred + cohort_pred.
        parts = [row_pred]
        params = list(BOT_PATH_PATTERNS) + list(BOT_UA_PATTERNS)
        parts.append(
            "(visitor_hash IS NOT NULL AND visitor_hash IN ("
            "  SELECT hash FROM page_view_bot_hashes"
            "  WHERE hash_type = 'visitor'"
            "))"
        )
        parts.append(
            "(ip_day_hash IS NOT NULL AND ip_day_hash IN ("
            "  SELECT hash FROM page_view_bot_hashes"
            "  WHERE hash_type = 'ip_day'"
            "))"
        )
        parts.append(
            "(user_agent IS NOT NULL AND (path, user_agent) IN ("
            "  SELECT path, user_agent FROM page_view_scanner_combos"
            "))"
        )
        if _burst_cohort_table_ready:
            parts.append(
                "(country IS NOT NULL "
                " AND (country, path, date_trunc('day', to_timestamp(ts))::DATE)"
                "     IN (SELECT country, path, burst_day FROM burst_cohort_days))"
            )
        full_pred = "(" + " OR ".join(parts) + ")"
        if kind == "bot":
            return f"AND {full_pred}", params
        return f"AND NOT {full_pred}", params
    if precomputed is not None:
        # Mid-tier: session_pred subqueries replaced with literal IN lists
        # from compute_bot_hash_sets(). scanner_pred stays per-query.
        # Active during the window between worker start and first warmer cycle.
        visitor_hashes, ip_day_hashes = precomputed
        parts = [row_pred]
        params = list(BOT_PATH_PATTERNS) + list(BOT_UA_PATTERNS)
        if visitor_hashes:
            placeholders = ",".join(["%s"] * len(visitor_hashes))
            parts.append(
                f"(visitor_hash IS NOT NULL AND visitor_hash IN ({placeholders}))"
            )
            params.extend(visitor_hashes)
        if ip_day_hashes:
            placeholders = ",".join(["%s"] * len(ip_day_hashes))
            parts.append(
                f"(ip_day_hash IS NOT NULL AND ip_day_hash IN ({placeholders}))"
            )
            params.extend(ip_day_hashes)
        parts.append(
            "(user_agent IS NOT NULL AND (path, user_agent) IN ("
            "  SELECT path, user_agent FROM page_views "
            "  WHERE user_agent IS NOT NULL AND ts > %s "
            "  GROUP BY path, user_agent "
            "  HAVING COUNT(*) >= 30 "
            "     AND COUNT(*) <= COUNT(DISTINCT visitor_hash) * 1.10"
            "))"
        )
        params.append(int(time.time()) - 7 * 86400)
        if _burst_cohort_table_ready:
            parts.append(
                "(country IS NOT NULL "
                " AND (country, path, date_trunc('day', to_timestamp(ts))::DATE)"
                "     IN (SELECT country, path, burst_day FROM burst_cohort_days))"
            )
        full_pred = "(" + " OR ".join(parts) + ")"
        if kind == "bot":
            return f"AND {full_pred}", params
        return f"AND NOT {full_pred}", params
    # Two separate IN subqueries, one per session key. Each only links rows
    # whose key is NOT NULL on both sides — so NULL ip_day_hash rows (the
    # entire pre-rollout history) can't collapse into one mega-session.
    #
    # SELECT DISTINCT is semantics-free here — `x IN (subquery)` tests
    # membership, so duplicate rows in the subquery cannot change which
    # outer rows match — but it is load-bearing for the planner. Undeduped,
    # Postgres materialises every matching hash ROW (~150k visitor / ~134k
    # ip_day at 2026-10-10) and rescans that list per outer row. The
    # identical pattern in scripts/is_bot_canary.py drove a trailing-7d
    # count to a 716,462,641 plan cost and blew the 25s statement_timeout
    # on 2026-10-09 (BetterStack incident); deduping dropped the same plan
    # to 484,683 (~1,477x). This tier-4 twin is currently DORMANT — tier 1
    # (_is_bot_column_ready, hardcoded True) serves prod — so the cost was
    # never observed on a live page, but any flip of that flag would hand
    # the site the 716M plan. Fixed here pre-emptively.
    #
    # Do NOT add a ts bound to these subqueries instead: the unbounded
    # window is deliberate — a visitor seen botting at ANY time taints the
    # session (see the clause-(b) contract in this function's docstring).
    session_pred = (
        f"(visitor_hash IS NOT NULL AND visitor_hash IN ("
        f"  SELECT DISTINCT visitor_hash FROM page_views "
        f"  WHERE visitor_hash IS NOT NULL AND {row_pred}"
        f"))"
        f" OR "
        f"(ip_day_hash IS NOT NULL AND ip_day_hash IN ("
        f"  SELECT DISTINCT ip_day_hash FROM page_views "
        f"  WHERE ip_day_hash IS NOT NULL AND {row_pred}"
        f"))"
    )
    # Catches rotating-IP scanners that share one UA: any (path, user_agent)
    # combo where the SAME ua dominated the SAME path with >=30 distinct
    # visitors in the last 7d AND hits ≈ visitors (mean ≤ 1.10 hits/visitor).
    # Real shared links produce repeat visits; scanner farms hit each
    # rotated IP exactly once. Inverse of the ip_day_hash signal, which
    # catches same-IP rotating-UA scanners.
    scanner_pred = (
        "(user_agent IS NOT NULL AND (path, user_agent) IN ("
        "  SELECT path, user_agent FROM page_views "
        "  WHERE user_agent IS NOT NULL AND ts > %s "
        "  GROUP BY path, user_agent "
        "  HAVING COUNT(*) >= 30 "
        "     AND COUNT(*) <= COUNT(DISTINCT visitor_hash) * 1.10"
        "))"
    )
    # Burst-cohort predicate: classify all rows whose (country, path, day)
    # appears in burst_cohort_days as bot. The table is tiny (≤50 rows
    # typical), so Postgres materialises it as a hash-set — no seq-scan
    # cost on page_views beyond what's already happening. Only active when
    # _burst_cohort_table_ready is True (set after the first successful scan
    # so the filter can't error at startup before the table exists).
    if _burst_cohort_table_ready:
        cohort_pred = (
            "(country IS NOT NULL "
            " AND (country, path, date_trunc('day', to_timestamp(ts))::DATE)"
            "     IN (SELECT country, path, burst_day FROM burst_cohort_days))"
        )
        full_pred = f"({row_pred} OR {session_pred} OR {scanner_pred} OR {cohort_pred})"
    else:
        full_pred = f"({row_pred} OR {session_pred} OR {scanner_pred})"
    # Params: once for row_pred, once for each of the two session subqueries,
    # plus the scanner_pred ts threshold (7d ago). cohort_pred has no params
    # (the subquery is parameter-free; the table holds the values).
    params = list(BOT_PATH_PATTERNS) + list(BOT_UA_PATTERNS)
    params += list(BOT_PATH_PATTERNS) + list(BOT_UA_PATTERNS)
    params += list(BOT_PATH_PATTERNS) + list(BOT_UA_PATTERNS)
    params.append(int(time.time()) - 7 * 86400)
    if kind == "bot":
        return f"AND {full_pred}", params
    return f"AND NOT {full_pred}", params


def _bot_filter_sql_lite(kind):
    """Row-level-only bot filter — path LIKE + UA ILIKE, NO session-key
    subqueries and NO scanner-detection subquery. Used by the /analytics/live
    delta endpoint where we need sub-100ms latency and can accept a slight
    undercount (a scanner whose row-level heuristics don't fire may register
    as human for 5-min purposes until it's classified retrospectively).

    The full filter's IN-subqueries scan the whole page_views table per
    query (~100k rows). At 15s polling cadence per open tab, that turns
    /analytics/live into the same DB-hammering shape we're solving here.
    The lite filter costs microseconds against the row set already narrowed
    by the ts-DESC index.

    Same interface as _bot_filter_sql: returns (fragment, params). Fragment
    starts with `AND ` so it appends to an existing WHERE."""
    if kind == "all":
        return "", []
    path_likes = " OR ".join("path LIKE %s" for _ in BOT_PATH_PATTERNS)
    ua_likes = " OR ".join(
        "COALESCE(user_agent, '') ILIKE %s" for _ in BOT_UA_PATTERNS
    )
    row_pred = f"(({path_likes}) OR ({ua_likes}))"
    params = list(BOT_PATH_PATTERNS) + list(BOT_UA_PATTERNS)
    if kind == "bot":
        return f"AND {row_pred}", params
    return f"AND NOT {row_pred}", params


def log_page_view(path, visitor_hash=None, referrer=None,
                  user_agent=None, country=None, utm_source=None,
                  ip_day_hash=None, region_code=None, status=None,
                  is_bot=None, is_poll=None):
    """Insert one page-view row. Best-effort: never raises. Uses the
    cached writer connection (same pattern as worker writes) so we don't
    eat connection-setup latency on every request.

    `status`: HTTP response code (200, 404, 500, ...). Added 2026-09-09.
    NULL when the caller doesn't supply one (backwards compat).

    `is_bot`: 2026-09-25 (Charlie ruling) — the ingest path stamps TRUE
    when public_analytics_filters.is_self_probe(ua, path) says the hit is
    our own monitor/canary traffic (UA fragment OR monitor path such as
    /health), so it never counts as human even before the is_bot_writer
    pass. None (default) leaves the writer to classify."""
    conn = _get_writer_conn()
    if conn is None:
        return
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO page_views "
                "(ts, path, visitor_hash, referrer, user_agent, country, "
                " utm_source, ip_day_hash, region_code, status, is_bot, "
                " is_poll) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (int(time.time()), path, visitor_hash,
                 referrer, user_agent, country, utm_source, ip_day_hash,
                 region_code, status, is_bot, is_poll),
            )
    except Exception as e:
        _log_err("log_page_view_failed", e)
        _drop_writer_conn()


# ── Hour-keyed rollup cache (analytics_rollup_cache) ──────────────────
# See the analytics_rollup_cache DDL in SCHEMA_DDL for why this exists.
# Shape deliberately mirrors api_request_counters' hour_bucket convention.
_ROLLUP_CACHE_TABLE_READY = False


def _hour_bucket(now=None):
    """Clock-hour bucket: unix_ts // 3600. Same convention as
    api_request_counters.hour_bucket."""
    return int((time.time() if now is None else now) // 3600)


def _ensure_rollup_cache_table(cur):
    """Create analytics_rollup_cache on first use in this process.

    init_schema() is a manual one-off (see its docstring), so defining the
    table in SCHEMA_DDL alone would not create it on a fresh deploy — the
    same reason scan_burst_cohorts creates burst_cohort_days inline.
    """
    global _ROLLUP_CACHE_TABLE_READY
    if _ROLLUP_CACHE_TABLE_READY:
        return
    cur.execute("""
        CREATE TABLE IF NOT EXISTS analytics_rollup_cache (
            cache_key   TEXT    PRIMARY KEY,
            hour_bucket BIGINT  NOT NULL,
            payload     JSONB   NOT NULL,
            computed_at BIGINT  NOT NULL,
            compute_ms  INTEGER
        )
    """)
    _ROLLUP_CACHE_TABLE_READY = True


def cached_hourly(cache_key, compute, now=None):
    """Return `compute()`'s value for the current clock hour, computing it
    at most once per hour per key across the whole fleet.

    Hot path is a single primary-key lookup on analytics_rollup_cache. On a
    miss the value is computed once, stored, and returned.

    Fail-open by construction: every error path falls back to calling
    `compute()` directly, so a cache fault can only cost the old uncached
    behaviour — it can never take a surface down. `compute` must itself be
    total (these callers all return zeroed defaults on DB error).

    The upsert carries `WHERE ... hour_bucket <= EXCLUDED.hour_bucket` so
    two workers racing across an hour boundary cannot write an older hour's
    value over a newer one.
    """
    if not pg_available():
        return compute()
    bucket = _hour_bucket(now)
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                _ensure_rollup_cache_table(cur)
                cur.execute(
                    "SELECT payload FROM analytics_rollup_cache "
                    "WHERE cache_key = %s AND hour_bucket = %s",
                    (cache_key, bucket),
                )
                row = cur.fetchone()
            conn.commit()
        if row and row[0] is not None:
            return row[0]
    except Exception:
        return compute()
    t0 = time.time()
    value = compute()
    compute_ms = int((time.time() - t0) * 1000)
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                _ensure_rollup_cache_table(cur)
                cur.execute(
                    "INSERT INTO analytics_rollup_cache "
                    "  (cache_key, hour_bucket, payload, computed_at, "
                    "   compute_ms) "
                    "VALUES (%s, %s, %s::jsonb, %s, %s) "
                    "ON CONFLICT (cache_key) DO UPDATE SET "
                    "  hour_bucket = EXCLUDED.hour_bucket, "
                    "  payload     = EXCLUDED.payload, "
                    "  computed_at = EXCLUDED.computed_at, "
                    "  compute_ms  = EXCLUDED.compute_ms "
                    "WHERE analytics_rollup_cache.hour_bucket "
                    "      <= EXCLUDED.hour_bucket",
                    (cache_key, bucket, json.dumps(value),
                     int(time.time()), compute_ms),
                )
            conn.commit()
    except Exception:
        pass
    return value


def read_page_view_stats(kind="human", precomputed_bots=None):
    """Return rollup counts at common windows for /admin/stats. Each value
    is a dict with `views` (raw row count) and `uniques` (distinct
    visitor_hash). `kind` is "human" (default), "bot", or "all". Returns
    zeros on error so the page renders even if PG hiccups.

    `precomputed_bots`: pass the tuple from compute_bot_hash_sets() to
    skip the two IN-subqueries in _bot_filter_sql — ~3.5× per-query
    speedup on prod Neon. See _bot_filter_sql docstring."""
    windows = {
        "now":     5 * 60,
        "hour":    60 * 60,
        "today":   24 * 60 * 60,
        "week":    7 * 24 * 60 * 60,
    }
    out = {k: {"views": 0, "uniques": 0} for k in windows}
    out["all_time"] = {"views": 0, "uniques": 0}
    if not pg_available():
        return out

    def _compute():
        res = {k: {"views": 0, "uniques": 0} for k in windows}
        res["all_time"] = {"views": 0, "uniques": 0}
        now = int(time.time())
        bot_frag, bot_params = _bot_filter_sql(
            kind, precomputed=precomputed_bots
        )
        try:
            with pg_connect() as conn:
                with conn.cursor() as cur:
                    for key, sec in windows.items():
                        cur.execute(
                            "SELECT COUNT(*), COUNT(DISTINCT visitor_hash) "
                            f"FROM page_views WHERE ts >= %s {bot_frag}",
                            [now - sec, *bot_params],
                        )
                        v, u = cur.fetchone() or (0, 0)
                        res[key] = {
                            "views": int(v or 0), "uniques": int(u or 0)
                        }
                    cur.execute(
                        "SELECT COUNT(*), COUNT(DISTINCT visitor_hash) "
                        f"FROM page_views WHERE 1=1 {bot_frag}",
                        bot_params,
                    )
                    v, u = cur.fetchone() or (0, 0)
                    res["all_time"] = {
                        "views": int(v or 0), "uniques": int(u or 0)
                    }
        except Exception:
            pass
        return res

    return cached_hourly(f"page_view_stats:{kind}", _compute)


def read_page_view_stats_live(kind="human"):
    """Lite variant for /analytics/live — only the `now` (5-min) and `hour`
    windows, using _bot_filter_sql_lite so each query costs microseconds
    against the ts-index-narrowed row set. Sub-100ms even at 240 polls/hr.

    Returns the same shape as read_page_view_stats' `now` + `hour` slots:
    {"now": {"views": N, "uniques": M}, "hour": {"views": N, "uniques": M}}.
    """
    out = {
        "now":  {"views": 0, "uniques": 0},
        "hour": {"views": 0, "uniques": 0},
    }
    if not pg_available():
        return out
    now_ts = int(time.time())
    windows = {"now": 5 * 60, "hour": 60 * 60}
    bot_frag, bot_params = _bot_filter_sql_lite(kind)
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                for key, sec in windows.items():
                    cur.execute(
                        "SELECT COUNT(*), COUNT(DISTINCT visitor_hash) "
                        f"FROM page_views WHERE ts >= %s {bot_frag}",
                        [now_ts - sec, *bot_params],
                    )
                    v, u = cur.fetchone() or (0, 0)
                    out[key] = {"views": int(v or 0), "uniques": int(u or 0)}
    except Exception:
        pass
    return out


def read_top_pages(window_seconds, limit=10, kind="human",
                   precomputed_bots=None):
    """Top paths by view count over the trailing `window_seconds`.
    `kind` is "human" (default), "bot", or "all". Returns list of
    (path, views, uniques). `precomputed_bots` — see read_page_view_stats."""
    if not pg_available():
        return []
    cutoff = int(time.time()) - int(window_seconds)
    bot_frag, bot_params = _bot_filter_sql(kind, precomputed=precomputed_bots)
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT path, COUNT(*) AS views, "
                    "       COUNT(DISTINCT visitor_hash) AS uniques "
                    f"FROM page_views WHERE ts >= %s {bot_frag} "
                    "GROUP BY path ORDER BY views DESC LIMIT %s",
                    [cutoff, *bot_params, limit],
                )
                return [(r[0], int(r[1]), int(r[2])) for r in cur.fetchall()]
    except Exception:
        return []


def read_ai_crawler_counts(window_seconds):
    """Per-crawler hit counts from `ai_crawler_hits`, populated by
    `app._agent_tier_audit_header` on every request. Returns a list of
    (ua_class, hits) tuples ordered by hits desc.

    Charlie ruling 2026-09-21: /analytics per-crawler counts must
    read from the SAME table the morning report reads from
    (standing_orders_daily_report.line_ai_crawlers). Prior state:
    /analytics's bot panel showed top pages by kind='bot', which is
    raw is_bot=TRUE (mixed disguised-Chrome + declared crawlers +
    self-probes). This function surfaces the declared-crawler
    breakdown directly.

    ua_class values follow AI_CRAWLER_UA_SUBSTRINGS classification
    (googlebot / bingbot / claudebot / chatgpt-user / gptbot /
    perplexitybot / anthropic-ai / oai-searchbot / bytespider /
    amazonbot / applebot / youbot / googleother / google-extended /
    UNLISTED / etc.). Excludes classifier-misses (NULL) and empty
    strings."""
    if not pg_available():
        return []
    cutoff = int(time.time()) - int(window_seconds)
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT ua_class, COUNT(*) AS hits "
                    "FROM ai_crawler_hits "
                    "WHERE ts >= %s "
                    "  AND ua_class IS NOT NULL AND ua_class <> '' "
                    "GROUP BY ua_class "
                    "ORDER BY hits DESC",
                    (cutoff,),
                )
                return [(r[0], int(r[1])) for r in cur.fetchall()]
    except Exception:
        return []


def read_recent_page_views(limit=100):
    """Last `limit` page views, newest first, EXCLUDING self-probes
    (canaries, walker HTTP clients, JJ's shell, BetterStack).

    Charlie ruling 2026-09-21 (item 5 convergence): the recent-visits
    panel on /analytics is a "what did visitors just do" surface, so
    our own canary hits (public-route-canary, xrpldashboard-*, JJ-,
    etc.) don't belong there. They're already excluded from every
    aggregate that layers the shared allow-list; the panel is the
    last surface where they leak through. Uses
    public_analytics_filters.sql_not_self_probe_ua_clause so the
    exclusion list is edited in one place.

    Declared bots (Googlebot, ClaudeBot, etc.) are STILL shown here —
    the panel's job is to see what's currently hitting the site; a
    live crawler visit is signal, not noise. Returns list of dicts."""
    if not pg_available():
        return []
    try:
        from public_analytics_filters import sql_not_self_probe_ua_clause
        probe_frag = sql_not_self_probe_ua_clause("page_views", psycopg_escape=True)
    except ImportError:
        probe_frag = "TRUE"
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT ts, path, visitor_hash, referrer, "
                    "       user_agent, country "
                    f"FROM page_views WHERE ({probe_frag}) "
                    "ORDER BY ts DESC LIMIT %s",
                    (limit,),
                )
                return [
                    {
                        "ts": int(r[0]),
                        "path": r[1],
                        "visitor_hash": r[2],
                        "referrer": r[3],
                        "user_agent": r[4],
                        "country": r[5],
                    }
                    for r in cur.fetchall()
                ]
    except Exception:
        return []


def read_utm_landings(window_seconds, limit=15):
    """Top utm_source values over the trailing window. Counts inbound
    landings carrying a ?utm_source=... query param. Returns list of
    (utm_source, hits). Empty until UTM-tagged outbound links exist."""
    if not pg_available():
        return []
    cutoff = int(time.time()) - int(window_seconds)
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT utm_source, COUNT(*) AS hits "
                    "FROM page_views "
                    "WHERE ts >= %s "
                    "  AND utm_source IS NOT NULL AND utm_source != '' "
                    "GROUP BY utm_source "
                    "ORDER BY hits DESC LIMIT %s",
                    [cutoff, limit],
                )
                return [(r[0], int(r[1])) for r in cur.fetchall()]
    except Exception:
        return []


def read_external_referrers(window_seconds, limit=15):
    """Top external referrer hosts over the trailing window from
    HUMAN traffic. Excludes self-referrals (xrpldashboard.com),
    null/empty referrers, self-probe UAs, and declared bot UAs. Folds
    `www.` so `www.example.com` and `example.com` collapse to one row.
    Returns list of (host, hits).

    Charlie ruling 2026-09-21 (item 5 convergence): prior version had
    NO bot filter, so /analytics's search-referral panel counted
    Googlebot visits (which arrive with referrer='https://www.google.com/')
    as human search clickthroughs — showing "Google 398/7d" against
    the morning report's ~14/day. Applying the shared allow-list
    reconciles the two."""
    if not pg_available():
        return []
    cutoff = int(time.time()) - int(window_seconds)
    try:
        from public_analytics_filters import sql_not_bot_ua_clause
        bot_frag = sql_not_bot_ua_clause("page_views", psycopg_escape=True)
    except ImportError:
        bot_frag = "TRUE"
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT host, COUNT(*) AS hits FROM ("
                    "  SELECT regexp_replace("
                    "           substring(referrer FROM 'https?://([^/]+)'),"
                    "           '^www\\.', '') AS host "
                    "  FROM page_views "
                    "  WHERE ts >= %s "
                    "    AND referrer IS NOT NULL AND referrer != '' "
                    "    AND referrer !~ 'xrpldashboard' "
                    f"    AND ({bot_frag}) "
                    ") sub "
                    "WHERE host IS NOT NULL AND host != '' "
                    "GROUP BY host "
                    "ORDER BY hits DESC LIMIT %s",
                    [cutoff, limit],
                )
                return [(r[0], int(r[1])) for r in cur.fetchall()]
    except Exception:
        return []


def read_country_breakdown(window_seconds, limit=10, kind="human",
                           precomputed_bots=None):
    """Top countries by view count over the trailing window. `kind` is
    "human" (default), "bot", or "all". Pass `window_seconds=None` for
    no time filter (all-time). Country may be None when CF-IPCountry
    wasn't present (e.g. local dev, or non-Cloudflare front).
    Returns list of (country, views, uniques).
    `precomputed_bots` — see read_page_view_stats."""
    if not pg_available():
        return []
    bot_frag, bot_params = _bot_filter_sql(kind, precomputed=precomputed_bots)
    if window_seconds is None:
        time_frag, time_params = "WHERE 1=1", []
    else:
        cutoff = int(time.time()) - int(window_seconds)
        time_frag, time_params = "WHERE ts >= %s", [cutoff]
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COALESCE(country, '?') AS c, "
                    "       COUNT(*) AS views, "
                    "       COUNT(DISTINCT visitor_hash) AS uniques "
                    f"FROM page_views {time_frag} {bot_frag} "
                    "GROUP BY c ORDER BY views DESC LIMIT %s",
                    [*time_params, *bot_params, limit],
                )
                return [(r[0], int(r[1]), int(r[2])) for r in cur.fetchall()]
    except Exception:
        return []


def read_country_count(window_seconds, kind="human", precomputed_bots=None):
    """Count of distinct origins seen in the trailing window. Mirrors
    read_country_breakdown's bot-filter + window semantics so the count
    lines up with the table. Pass window_seconds=None for all-time.
    `precomputed_bots` — see read_page_view_stats.

    Charlie ruling 2026-09-20: for kind='human' this ALSO applies the
    shared allow-lists in public_analytics_filters (self-probe UAs,
    known-bot UAs, and strict geo shape) so /analytics and
    scripts/weekly_analytics.py agree on public numbers."""
    if not pg_available():
        return 0

    def _compute():
        return _read_country_count_uncached(
            window_seconds, kind, precomputed_bots
        )

    win_key = "all" if window_seconds is None else int(window_seconds)
    return cached_hourly(f"country_count:{kind}:{win_key}", _compute)


def _read_country_count_uncached(window_seconds, kind="human",
                                 precomputed_bots=None):
    """The actual aggregate behind read_country_count. Split out so the
    hour-keyed cache wraps it without changing a line of the SQL or the
    allow-list layering below."""
    if not pg_available():
        return 0
    bot_frag, bot_params = _bot_filter_sql(kind, precomputed=precomputed_bots)
    if window_seconds is None:
        time_frag, time_params = "WHERE 1=1", []
    else:
        cutoff = int(time.time()) - int(window_seconds)
        time_frag, time_params = "WHERE ts >= %s", [cutoff]
    # 2026-09-20 convergence: on human queries, layer in the shared
    # allow-lists so googlebot/AI-crawler/junk-country rows can't drift
    # into the public count.
    # 2026-09-21 fix (item 5): also apply the strict-geo + self-probe
    # allow-lists on kind='all'. Rationale: self-probes and the T1 Tor
    # pseudo-country are junk from a public-analytics perspective
    # regardless of whether we bucket them as human or bot. Excluding
    # them from the "all" path aligns /analytics with weekly_analytics
    # for the "all-time all" number too (178→177 drift closes).
    # Bot-UA fragments themselves stay OUT of the 'all' allow-list —
    # 'all' is defined as human+bot combined. Only self-probes and
    # junk-country codes are removed.
    shared_frag = ""
    if kind in ("human", "all"):
        try:
            from public_analytics_filters import (
                sql_not_bot_ua_clause, sql_valid_country_clause,
                sql_not_self_probe_ua_clause,
            )
            geo = sql_valid_country_clause("page_views")
            if kind == "human":
                # Full allow-list: strict geo + self-probes + declared bots
                ua = sql_not_bot_ua_clause("page_views", psycopg_escape=True)
                shared_frag = f" AND ({geo}) AND ({ua})"
            else:
                # kind='all': strict geo + self-probes only (declared
                # bots stay counted — they ARE part of 'all')
                self_probe = sql_not_self_probe_ua_clause(
                    "page_views", psycopg_escape=True
                )
                shared_frag = f" AND ({geo}) AND ({self_probe})"
        except ImportError:
            shared_frag = ""
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COUNT(DISTINCT country) "
                    f"FROM page_views {time_frag} {bot_frag}{shared_frag}",
                    [*time_params, *bot_params],
                )
                row = cur.fetchone()
                return int(row[0]) if row else 0
    except Exception:
        return 0


def log_cta_click(cta_id, ref_param=None, referrer=None,
                  visitor_hash=None, user_agent=None, country=None):
    """Insert one CTA click row. Best-effort: never raises. Same
    cached-writer pattern as log_page_view."""
    conn = _get_writer_conn()
    if conn is None:
        return
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO cta_clicks "
                "(ts, cta_id, ref_param, referrer, visitor_hash, "
                " user_agent, country) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (int(time.time()), cta_id, ref_param, referrer,
                 visitor_hash, user_agent, country),
            )
    except Exception as e:
        _log_err("log_cta_click_failed", e)
        _drop_writer_conn()


def read_recent_cta_clicks(limit=100, cta_id=None):
    """Last `limit` CTA clicks, newest first. Optionally filter by cta_id.
    Returns list of dicts."""
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                if cta_id:
                    cur.execute(
                        "SELECT ts, cta_id, ref_param, referrer, "
                        "       visitor_hash, user_agent, country "
                        "FROM cta_clicks WHERE cta_id = %s "
                        "ORDER BY ts DESC LIMIT %s",
                        (cta_id, limit),
                    )
                else:
                    cur.execute(
                        "SELECT ts, cta_id, ref_param, referrer, "
                        "       visitor_hash, user_agent, country "
                        "FROM cta_clicks ORDER BY ts DESC LIMIT %s",
                        (limit,),
                    )
                return [
                    {
                        "ts": int(r[0]),
                        "cta_id": r[1],
                        "ref_param": r[2],
                        "referrer": r[3],
                        "visitor_hash": r[4],
                        "user_agent": r[5],
                        "country": r[6],
                    }
                    for r in cur.fetchall()
                ]
    except Exception:
        return []


def read_cta_click_stats(cta_id=None):
    """Return rollup counts at common windows for the CTA click admin view.
    Each value is a dict with `clicks` (raw row count) and `uniques`
    (distinct visitor_hash). Filter by cta_id when provided."""
    windows = {
        "now":     5 * 60,
        "hour":    60 * 60,
        "today":   24 * 60 * 60,
        "week":    7 * 24 * 60 * 60,
    }
    out = {k: {"clicks": 0, "uniques": 0} for k in windows}
    out["all_time"] = {"clicks": 0, "uniques": 0}
    if not pg_available():
        return out

    def _compute():
        res = {k: {"clicks": 0, "uniques": 0} for k in windows}
        res["all_time"] = {"clicks": 0, "uniques": 0}
        now = int(time.time())
        cta_frag = "AND cta_id = %s" if cta_id else ""
        cta_param = [cta_id] if cta_id else []
        try:
            with pg_connect() as conn:
                with conn.cursor() as cur:
                    for key, sec in windows.items():
                        cur.execute(
                            "SELECT COUNT(*), COUNT(DISTINCT visitor_hash) "
                            f"FROM cta_clicks WHERE ts >= %s {cta_frag}",
                            [now - sec, *cta_param],
                        )
                        v, u = cur.fetchone() or (0, 0)
                        res[key] = {
                            "clicks": int(v or 0), "uniques": int(u or 0)
                        }
                    cur.execute(
                        "SELECT COUNT(*), COUNT(DISTINCT visitor_hash) "
                        f"FROM cta_clicks WHERE 1=1 {cta_frag}",
                        cta_param,
                    )
                    v, u = cur.fetchone() or (0, 0)
                    res["all_time"] = {
                        "clicks": int(v or 0), "uniques": int(u or 0)
                    }
        except Exception:
            pass
        return res

    return cached_hourly(f"cta_click_stats:{cta_id or 'all'}", _compute)


# ─────────────────────────────────────────────────────────────────────
# Institutional contact form
# ─────────────────────────────────────────────────────────────────────

def insert_institutional_inquiry(
    name, email, org, best_time, message,
    ref_param=None, referrer=None,
    visitor_hash=None, user_agent=None, country=None,
    turnstile_verified=False,
):
    """Insert one /institutional/contact submission. Returns the new row id,
    or None if Postgres isn't configured. Raises on real DB errors so the
    caller can surface a submission failure to the visitor (unlike click
    logging, which is best-effort telemetry).

    turnstile_verified (2026-09-23): same auditable per-row column as
    contact_inquiries."""
    if not pg_available():
        return None
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO institutional_inquiries "
                "(ts, name, email, org, best_time, message, ref_param, "
                " referrer, visitor_hash, user_agent, country, "
                " turnstile_verified) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
                "RETURNING id",
                (int(time.time()), name, email, org, best_time, message,
                 ref_param, referrer, visitor_hash, user_agent, country,
                 bool(turnstile_verified)),
            )
            row = cur.fetchone()
        conn.commit()
    return int(row[0]) if row else None


def mark_institutional_inquiry_alerted(row_id):
    """Flip email_alerted=TRUE after the Brevo alert send succeeds. Best-
    effort — a failure here just means the row stays flagged as unalerted."""
    if not pg_available() or row_id is None:
        return
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE institutional_inquiries "
                    "SET email_alerted = TRUE WHERE id = %s",
                    (row_id,),
                )
            conn.commit()
    except Exception:
        pass


# ─────────────────────────────────────────────────────────────────────
# General contact form (B1 — /contact)
# ─────────────────────────────────────────────────────────────────────

def insert_contact_inquiry(
    purpose, name, email, message,
    ref_param=None, referrer=None,
    visitor_hash=None, user_agent=None, country=None,
    turnstile_verified=False,
):
    """Insert one /contact submission. Returns the new row id, or None if
    Postgres isn't configured. Raises on real DB errors so the caller can
    surface a submission failure to the visitor (unlike click logging,
    which is best-effort telemetry).

    turnstile_verified (2026-09-23) records whether Cloudflare Turnstile
    validated this submission server-side. In practice this call is only
    reached when Turnstile passed, so the caller passes True — but the
    column is auditable per-row so a future re-analysis can prove which
    rows crossed the gate."""
    if not pg_available():
        return None
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO contact_inquiries "
                "(ts, purpose, name, email, message, ref_param, "
                " referrer, visitor_hash, user_agent, country, "
                " turnstile_verified) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
                "RETURNING id",
                (int(time.time()), purpose, name, email, message,
                 ref_param, referrer, visitor_hash, user_agent, country,
                 bool(turnstile_verified)),
            )
            row = cur.fetchone()
        conn.commit()
    return int(row[0]) if row else None


def mark_contact_inquiry_alerted(row_id):
    """Flip email_alerted=TRUE after the Brevo alert send succeeds. Best-
    effort — a failure here leaves the row flagged as unalerted for later
    reconciliation."""
    if not pg_available() or row_id is None:
        return
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE contact_inquiries "
                    "SET email_alerted = TRUE WHERE id = %s",
                    (row_id,),
                )
            conn.commit()
    except Exception:
        pass


def log_contact_bot_drop(ua, signature):
    """Record a silently-dropped /contact submission in contact_bot_drops.
    Best-effort — never raises, never blocks the fake-200 response path.
    No payload stored; only ts, UA, and which filter signature fired."""
    if not pg_available():
        return
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO contact_bot_drops (ts, ua, signature) "
                    "VALUES (%s, %s, %s)",
                    (int(time.time()), (ua or "")[:300], signature),
                )
            conn.commit()
    except Exception:
        pass


def read_recent_institutional_inquiries(limit=50):
    """Newest-first list of inquiries. Returns list of dicts."""
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, ts, name, email, org, best_time, message, "
                    "       ref_param, referrer, country, email_alerted "
                    "FROM institutional_inquiries "
                    "ORDER BY ts DESC LIMIT %s",
                    (limit,),
                )
                return [
                    {
                        "id": int(r[0]),
                        "ts": int(r[1]),
                        "name": r[2],
                        "email": r[3],
                        "org": r[4],
                        "best_time": r[5],
                        "message": r[6],
                        "ref_param": r[7],
                        "referrer": r[8],
                        "country": r[9],
                        "email_alerted": bool(r[10]),
                    }
                    for r in cur.fetchall()
                ]
    except Exception:
        return []


# ─────────────────────────────────────────────────────────────────────
# Signed integrity snapshots
# ─────────────────────────────────────────────────────────────────────
#
# Mac-side signed_snapshot.py dual-writes the daily envelope to disk
# (./signed_snapshots/YYYY-MM-DD.json) AND to PG via write_signed_snapshot.
# Render's Flask app reads via the read_* helpers — disk is irrelevant on
# Render because the file is generated locally on the Mac.
#
# The envelope row + the one-row chain head are upserted atomically in a
# single transaction so a partial PG failure can never leave the chain
# head pointing at a leaf the envelope row doesn't yet have.

def write_signed_snapshot(envelope, current_root, leaves_total, schema_version):
    """Mirror one signed-snapshot envelope into PG. `envelope` is the full
    JSON dict produced by signed_snapshot.py (everything the per-date route
    returns). `current_root` / `leaves_total` / `schema_version` are taken
    from the updated chain head (post-write).

    Idempotent: re-running for the same date overwrites the row (matches
    signed_snapshot.py's same-day replace semantics). The chain head is
    always set to the post-write values; never decrements.

    Returns True on success, False on PG failure (caller logs and continues
    — disk is the source of truth, PG mirror catches up next run)."""
    if not pg_available():
        return False
    conn = _get_writer_conn()
    if conn is None:
        # Fail-loud (2026-09-06): pg_available()=True but writer conn
        # open failed inside _get_writer_conn (which logs via _log_err
        # and returns None). Pre-fix: silent return False here → caller
        # walker_health stayed green. Post-fix: raise so the caller's
        # outer try/except sees it.
        raise WriterConnUnavailable("write_signed_snapshot: _get_writer_conn returned None (Neon reachable-ish but connect failed)")
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO signed_snapshots "
                "  (snapshot_date, envelope, leaf_hash, leaf_index, "
                "   chain_root, pubkey_fp, written_at) "
                "VALUES (%s::date, %s::jsonb, %s, %s, %s, %s, NOW()) "
                "ON CONFLICT (snapshot_date) DO UPDATE SET "
                "  envelope    = EXCLUDED.envelope, "
                "  leaf_hash   = EXCLUDED.leaf_hash, "
                "  leaf_index  = EXCLUDED.leaf_index, "
                "  chain_root  = EXCLUDED.chain_root, "
                "  pubkey_fp   = EXCLUDED.pubkey_fp, "
                "  written_at  = EXCLUDED.written_at",
                (
                    envelope["snapshot_date_utc"],
                    json.dumps(envelope, default=str),
                    envelope["leaf_hash"],
                    int(envelope["leaf_index"]),
                    envelope["chain_root"],
                    envelope.get("signing_pubkey_fingerprint") or "",
                ),
            )
            cur.execute(
                "INSERT INTO signed_snapshot_chain "
                "  (id, current_root, leaves_total, schema_version, updated_at) "
                "VALUES (1, %s, %s, %s, NOW()) "
                "ON CONFLICT (id) DO UPDATE SET "
                "  current_root   = EXCLUDED.current_root, "
                "  leaves_total   = EXCLUDED.leaves_total, "
                "  schema_version = EXCLUDED.schema_version, "
                "  updated_at     = EXCLUDED.updated_at",
                (current_root, int(leaves_total), int(schema_version)),
            )
        conn.commit()
        return True
    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass
        _drop_writer_conn()
        _log_err_and_raise("write_signed_snapshot_failed", e)


def read_signed_snapshot(date_str):
    """Return the signed envelope dict for `date_str` (ISO YYYY-MM-DD), or
    None when not in PG. Caller validates the date format first."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT envelope FROM signed_snapshots "
                    "WHERE snapshot_date = %s::date",
                    (date_str,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                payload = row[0]
                return payload if isinstance(payload, dict) else None
    except Exception:
        return None


def read_signed_snapshot_by_leaf_index(leaf_index):
    """Return the signed envelope dict at chain position `leaf_index`, or
    None. Used to complete the chain-link check on hosts with no disk
    files (Render): the prior LEAF, not the prior calendar day, so the
    2026-09-16..18 gap bridges correctly."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT envelope FROM signed_snapshots WHERE leaf_index = %s",
                    (int(leaf_index),),
                )
                row = cur.fetchone()
                if not row:
                    return None
                payload = row[0]
                return payload if isinstance(payload, dict) else None
    except Exception:
        return None


def read_signed_snapshot_chain():
    """Return the live chain head dict matching disk's chain.json shape:
        {schema_version, current_root, leaves_total, first_date, leaves,
         root_history}
    or None when PG has no rows. `leaves` is rebuilt from signed_snapshots
    so the route doesn't need to JOIN at request time; `root_history` is
    the per-date chain_root trail (every leaf is also a root after its
    own write)."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT current_root, leaves_total, schema_version "
                    "FROM signed_snapshot_chain WHERE id = 1"
                )
                head = cur.fetchone()
                if not head:
                    return None
                current_root, leaves_total, schema_version = head
                cur.execute(
                    "SELECT snapshot_date, leaf_hash, chain_root, "
                    "       envelope->'metrics' "
                    "FROM signed_snapshots ORDER BY leaf_index ASC"
                )
                rows = cur.fetchall()
                leaves = []
                root_history = []
                for snapshot_date, leaf_hash, chain_root, metrics_jsonb in rows:
                    date_str = snapshot_date.isoformat()
                    ledger_index = None
                    if isinstance(metrics_jsonb, list):
                        for m in metrics_jsonb:
                            if isinstance(m, dict) and m.get(
                                "name"
                            ) == "xrpl_validated_ledger_index":
                                try:
                                    ledger_index = int(m.get("value"))
                                except (TypeError, ValueError):
                                    ledger_index = None
                                break
                    leaves.append({
                        "date": date_str,
                        "leaf_hash": leaf_hash,
                        "ledger_index": ledger_index,
                    })
                    root_history.append({"date": date_str, "root": chain_root})
                return {
                    "schema_version": int(schema_version),
                    "current_root": current_root,
                    "leaves_total": int(leaves_total),
                    "first_date": leaves[0]["date"] if leaves else None,
                    "leaves": leaves,
                    "root_history": root_history,
                }
    except Exception:
        return None


def read_signed_snapshot_dates():
    """Newest-first list of YYYY-MM-DD strings of every signed snapshot in
    PG. Powers the date grid on /snapshots/. Empty list when PG empty."""
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT snapshot_date FROM signed_snapshots "
                    "ORDER BY snapshot_date DESC"
                )
                return [r[0].isoformat() for r in cur.fetchall()]
    except Exception:
        return []


# ─────────────────────────────────────────────────────────────────────
# Signed registry snapshots — PG-first store for the daily registry
# envelope. Retires the git-based daily-registry-push carve-out
# (Charlie ruling 2026-09-21, Monday build item 4).
# ─────────────────────────────────────────────────────────────────────


def write_signed_registry_snapshot(envelope, signature, canonical_hash_hex):
    """Persist a fully-signed registry envelope to PG. `envelope` is the
    dict written to disk MINUS the `signature` and `canonical_hash_hex`
    fields (those are stored as separate columns for query convenience).
    Idempotent: same-date INSERT is DO NOTHING per the Tier-0
    chain_job_never_re_signs_a_date rule — a corrective anchor must go
    through a manual --force + explicit PG UPDATE, not silent overwrite.

    Fail-loud: raises on write failure so the walker's outer try/except
    stamps ok=False and BetterStack pages. Silent no-op only when
    Postgres isn't configured at all (dev boxes)."""
    if not pg_available():
        return
    import json as _json

    def _do(conn):
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO signed_registry_snapshots "
                "  (snapshot_date_utc, envelope, signature, canonical_hash_hex) "
                "VALUES (%s::date, %s::jsonb, %s::jsonb, %s) "
                "ON CONFLICT (snapshot_date_utc) DO NOTHING",
                (envelope["snapshot_date_utc"],
                 _json.dumps(envelope, sort_keys=True),
                 _json.dumps(signature, sort_keys=True),
                 canonical_hash_hex),
            )
    _writer_execute_with_retry(
        f"write_signed_registry_snapshot[{envelope['snapshot_date_utc']}]",
        _do,
    )


def read_signed_registry_snapshot(date_str):
    """Return the fully-signed registry envelope dict for `date_str`
    (ISO YYYY-MM-DD), reconstructed from PG (envelope + signature +
    canonical_hash_hex reassembled to match the disk file shape), or
    None when not in PG. Caller validates the date format first.

    Reconstruction is byte-lossless because the disk file is written
    with `json.dump(signed, sort_keys=True, indent=2)` where
    `signed = envelope | {signature, canonical_hash_hex}`; we store
    the same three parts and rebuild the same dict."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT envelope, signature, canonical_hash_hex "
                    "FROM signed_registry_snapshots "
                    "WHERE snapshot_date_utc = %s::date",
                    (date_str,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                envelope, signature, canonical_hash_hex = row
                if not isinstance(envelope, dict):
                    return None
                signed = dict(envelope)
                signed["signature"] = signature
                signed["canonical_hash_hex"] = canonical_hash_hex
                return signed
    except Exception:
        return None


# ─────────────────────────────────────────────────────────────────────
# Signed verified-tokens manifest — hourly cadence, receipt-key signed.
# Charlie ruling 2026-09-21 (Mon PM item 4). Schema per row lives in
# the envelope itself (`schema_note`); the disk/PG shape is envelope +
# signature + canonical_hash_hex.
# ─────────────────────────────────────────────────────────────────────


def write_signed_verified_tokens(envelope, signature, canonical_hash_hex):
    """Persist an hourly signed verified-tokens envelope to PG.
    Idempotent: ON CONFLICT (snapshot_hour_utc) DO NOTHING per the
    Tier-0 chain_job_never_re_signs_a_date rule (extended to same-hour
    for this hourly cadence). Fail-loud on write failure so the walker
    stamps ok=False; silent no-op only when PG isn't configured."""
    if not pg_available():
        return
    import json as _json

    def _do(conn):
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO signed_verified_tokens "
                "  (snapshot_hour_utc, envelope, signature, canonical_hash_hex) "
                "VALUES (%s::timestamptz, %s::jsonb, %s::jsonb, %s) "
                "ON CONFLICT (snapshot_hour_utc) DO NOTHING",
                (envelope["snapshot_hour_utc"],
                 _json.dumps(envelope, sort_keys=True),
                 _json.dumps(signature, sort_keys=True),
                 canonical_hash_hex),
            )
    _writer_execute_with_retry(
        f"write_signed_verified_tokens[{envelope['snapshot_hour_utc']}]",
        _do,
    )


def read_whales_summary_cell(tier: str, filter_type: str) -> tuple[str | None, float | None]:
    """Return (body_str, age_seconds) for the (tier, filter_type) cell
    of the whales_summary singleton row, or (None, None) when the row
    doesn't exist yet or the cell key isn't present. Powers the sub-ms
    cold-path serve for /whales (Charlie ruling 2026-09-21 Mon PM).

    `age_seconds` is `now() - computed_at` so the route can decide
    whether to serve directly (fresh), serve with a stale banner
    (>30 min old), or fall back to inline render (row missing)."""
    if not pg_available():
        return None, None
    key = f"{tier}:{filter_type}"
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT cells ->> %s, "
                    "       EXTRACT(EPOCH FROM (now() - computed_at))::float "
                    "FROM whales_summary WHERE id = 1",
                    (key,),
                )
                row = cur.fetchone()
                if not row:
                    return None, None
                body, age = row
                if body is None:
                    return None, None
                return body, float(age)
    except Exception:
        return None, None


def read_homepage_summary(locale: str) -> tuple[str | None, float | None, int | None]:
    """Return (body_html, age_seconds, gen_ms) for the pre-rendered `/`
    body from `homepage_summary` for the given locale, or (None,None,None)
    if no row exists yet. Sub-ms PK read.

    Charlie ruling 2026-09-22 Tue AM: Brazil is our #2 audience —
    serving one cached English body to a `pt` reader is a
    wrong-language regression. The walker renders once per supported
    locale; this reader-facing helper is called with the resolved
    request locale so the served body matches the reader's language."""
    if not pg_available() or not locale:
        return None, None, None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT body_html, "
                    "       EXTRACT(EPOCH FROM (now() - computed_at))::float, "
                    "       gen_ms "
                    "FROM homepage_summary WHERE locale = %s",
                    (locale,),
                )
                row = cur.fetchone()
                if not row:
                    return None, None, None
                body, age, gen_ms = row
                if body is None:
                    return None, None, None
                return body, float(age), int(gen_ms or 0)
    except Exception:
        return None, None, None


def invalidate_homepage_summary(locale: str | None = None) -> int:
    """One-time cache invalidation for the pre-rendered homepage body
    (Charlie item 3, 2026-09-25). Deletes homepage_summary rows so the
    next request/walker run rebuilds from scratch. Pass a locale to flush
    one language; None flushes all. Returns rows deleted.

    Use when a bad body may have been cached (e.g. the 2026-09-23 relay-URL
    regression that served a stale sovereignty-broken page for 30 min).
    Safe: the route falls through to a live inline render when the row is
    absent, so invalidation never blanks the page — worst case is one
    cold render until the walker repopulates."""
    if not pg_available():
        return 0
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                if locale:
                    cur.execute(
                        "DELETE FROM homepage_summary WHERE locale = %s",
                        (locale,),
                    )
                else:
                    cur.execute("DELETE FROM homepage_summary")
                deleted = cur.rowcount
            conn.commit()
        return deleted or 0
    except Exception:
        return 0


def read_homepage_summary_freshness() -> tuple[int, float | None]:
    """For the homepage-summary stamp canary (Charlie item 3): return
    (row_count, oldest_age_seconds). A healthy walker keeps every locale
    row younger than its 5-min cadence; if the oldest row ages past the
    30-min serve ceiling the route silently falls to live render (slow,
    not broken) and nothing pages — this helper gives the canary the
    signal the WSS-relay incident lacked."""
    if not pg_available():
        return 0, None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COUNT(*), "
                    "       MAX(EXTRACT(EPOCH FROM (now() - computed_at)))::float "
                    "FROM homepage_summary"
                )
                row = cur.fetchone()
                return int(row[0] or 0), (float(row[1]) if row[1] is not None else None)
    except Exception:
        return 0, None


_WALLET_SUMMARY_HAS_DEPLOY_SHA = None  # None=unprobed, False=column absent


def read_wallet_summary(address: str) -> tuple[str | None, float | None, int | None]:
    """Return (body_html, age_seconds, gen_ms) for the given address's
    pre-rendered /wallet body from `wallet_summary`, or (None, None, None)
    when no row exists yet. Powers sub-ms cold-path serves for
    exchange-scale addresses (Charlie ruling 2026-09-21 Mon PM after
    the 8s Bitstamp cold-render tripped the label-agreement canary).

    `age_seconds` lets the route decide fresh vs. stale-banner vs.
    inline-fallback."""
    if not pg_available():
        return None, None, None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                # Build-keyed invalidation (2026-12-06). AGE alone can never
                # detect a code change: these rows refresh every 5 min, so a
                # 30-min window is always "fresh" and a new deploy's template
                # fixes never reach the page. A row rendered by a different
                # build is stale by definition.
                #
                # NO RUNTIME ALTER (migrate-before-deploy rule): deploy_sha is
                # added by migrations/2026_12_06_wallet_summary_deploy_sha.sql,
                # so this must keep working BEFORE that migration is applied.
                # First call probes; the answer is remembered process-wide.
                global _WALLET_SUMMARY_HAS_DEPLOY_SHA
                row, row_sha = None, None
                if _WALLET_SUMMARY_HAS_DEPLOY_SHA is not False:
                    try:
                        cur.execute(
                            "SELECT body_html, "
                            "       EXTRACT(EPOCH FROM (now() - computed_at))::float, "
                            "       gen_ms, deploy_sha "
                            "FROM wallet_summary WHERE address = %s",
                            (address,),
                        )
                        row = cur.fetchone()
                        _WALLET_SUMMARY_HAS_DEPLOY_SHA = True
                        if row:
                            row_sha = row[3]
                    except Exception:
                        conn.rollback()
                        _WALLET_SUMMARY_HAS_DEPLOY_SHA = False
                if _WALLET_SUMMARY_HAS_DEPLOY_SHA is False:
                    cur.execute(
                        "SELECT body_html, "
                        "       EXTRACT(EPOCH FROM (now() - computed_at))::float, "
                        "       gen_ms "
                        "FROM wallet_summary WHERE address = %s",
                        (address,),
                    )
                    row = cur.fetchone()
                if not row:
                    return None, None, None
                body, age, gen_ms = row[0], row[1], row[2]
                _cur_sha = (os.environ.get("RENDER_GIT_COMMIT") or "").strip()[:12]
                if _cur_sha and row_sha and row_sha != _cur_sha:
                    return None, None, None
                if body is None:
                    return None, None, None
                return body, float(age), int(gen_ms or 0)
    except Exception:
        return None, None, None


def read_signed_verified_tokens_latest():
    """Return the most-recent signed verified-tokens envelope
    (reconstructed to match the disk-file shape), or None when PG has
    no rows. Powers the /.well-known/verified-tokens.json route
    PG-first with disk fallback."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT envelope, signature, canonical_hash_hex "
                    "FROM signed_verified_tokens "
                    "ORDER BY snapshot_hour_utc DESC LIMIT 1"
                )
                row = cur.fetchone()
                if not row:
                    return None
                envelope, signature, canonical_hash_hex = row
                if not isinstance(envelope, dict):
                    return None
                signed = dict(envelope)
                signed["signature"] = signature
                signed["canonical_hash_hex"] = canonical_hash_hex
                return signed
    except Exception:
        return None


def read_signed_registry_snapshot_dates():
    """Newest-first list of YYYY-MM-DD strings of every signed registry
    snapshot in PG. Empty list when PG empty."""
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT snapshot_date_utc FROM signed_registry_snapshots "
                    "ORDER BY snapshot_date_utc DESC"
                )
                return [r[0].isoformat() for r in cur.fetchall()]
    except Exception:
        return []


def write_walker_node_fallback(walker_name, reason):
    """Append one row when xrpl_client.XrplClient falls back from the
    local rippled node to a public endpoint. Used to monitor fallback
    rate during/after the local-node cutover. Silent no-op when PG isn't
    configured."""
    conn = _get_writer_conn()
    if conn is None:
        return
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO walker_node_fallback (walker_name, reason) "
                "VALUES (%s, %s)",
                (walker_name, reason),
            )
    except Exception as e:
        _log_err(f"write_walker_node_fallback_failed[{walker_name}]", e)
        _drop_writer_conn()


def write_crawler_forgery_shadow(kind, claimed_ua=None, ip_hash=None,
                                 path=None, verdict="shadow_only", details=None):
    """Append one row per SHADOW_TRIP / CRAWLER_FORGERY_SHADOW event.
    Called alongside the existing log-line emit; the log line stays for
    Render's stream. The table gives jj_ro the classifiable record.

    Charlie ruling 2026-09-22 Tue 22:00 ET: the enforce decision comes
    from the table, not a Render-log grep.

    Fire-and-forget: exceptions are swallowed so a shadow-log write can
    never break a request. Silent no-op when PG isn't configured.

    kind: 'session_scraper' | 'disguised_chrome' | 'crawler_forgery'
    verdict: 'shadow_only' | 'would_enforce' | 'enforced'
    details: optional JSON-serializable dict with per-event context
             (e.g. {'hits': 200, 'paths': 2, 'top_path': '/whales'} for
             session_scraper; {'ptr': 'evil.example', 'expected_suffix':
             '.openai.com'} for crawler_forgery).
    """
    conn = _get_writer_conn()
    if conn is None:
        return
    try:
        import json as _json
        details_json = _json.dumps(details) if details is not None else None
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO crawler_forgery_shadow "
                "  (kind, claimed_ua, ip_hash, path, verdict, details) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (kind, claimed_ua, ip_hash, path, verdict, details_json),
            )
    except Exception as e:
        _log_err(f"write_crawler_forgery_shadow_failed[{kind}]", e)
        _drop_writer_conn()


def replace_escrows_snapshot(rows, snapshot_ledger_index=None):
    """Replace-on-write full refresh of the escrows_snapshot table.
    `rows` is a list of dicts with keys: ledger_index_hash (str, the
    Escrow object's `index` field, PK), owner, owner_name, destination,
    denom ('XRP'|'IOU'|'MPT'), amount_drops (int or None), amount_json
    (JSON-serializable), finish_after, cancel_after, condition_present,
    previous_txn_id, previous_txn_lgr_seq.

    All in one transaction so a partial failure leaves the previous
    snapshot intact. Returns True on success, False on any error /
    PG-unavailable — walker treats False as a soft-fail and
    walker_health_end records it.

    v1 = replace, and it stays that way. Realized release history lives in
    escrow_unlock_events via record_escrow_unlock_events() — an append/UPSERT
    surface keyed by tx_hash, written by scripts/escrow_unlock_walker.py.
    Do not grow history semantics into this function (see SCHEMA_DDL note)."""
    if not pg_available():
        return False
    fetched_at = int(time.time())
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM escrows_snapshot")
                for r in rows:
                    cur.execute(
                        "INSERT INTO escrows_snapshot "
                        "  (ledger_index_hash, owner, owner_name, destination, "
                        "   denom, amount_drops, amount_json, finish_after, "
                        "   cancel_after, condition_present, previous_txn_id, "
                        "   previous_txn_lgr_seq, snapshot_ledger_index, "
                        "   fetched_at) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, "
                        "        %s, %s, %s, %s)",
                        (
                            r["ledger_index_hash"],
                            r["owner"],
                            r.get("owner_name"),
                            r.get("destination"),
                            r["denom"],
                            r.get("amount_drops"),
                            json.dumps(r["amount_json"]),
                            r.get("finish_after"),
                            r.get("cancel_after"),
                            bool(r.get("condition_present")),
                            r.get("previous_txn_id"),
                            r.get("previous_txn_lgr_seq"),
                            snapshot_ledger_index,
                            fetched_at,
                        ),
                    )
            conn.commit()
        return True
    except Exception as e:
        _log_err_and_raise("replace_escrows_snapshot_failed", e)


def read_escrows_snapshot():
    """Return the full escrows_snapshot as a list of dicts sorted by
    (owner_name, finish_after). Includes derived `token_escrow_observed`
    (any denom != 'XRP') and the shared fetched_at. Empty list when PG
    unavailable / table empty — caller renders "no data yet"."""
    if not pg_available():
        return {"rows": [], "fetched_at": None, "token_escrow_observed": False,
                "snapshot_age_seconds": None, "snapshot_ledger_index": None}
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT ledger_index_hash, owner, owner_name, destination, "
                    "       denom, amount_drops, amount_json, finish_after, "
                    "       cancel_after, condition_present, "
                    "       previous_txn_id, previous_txn_lgr_seq, "
                    "       snapshot_ledger_index, fetched_at "
                    "  FROM escrows_snapshot "
                    " ORDER BY owner_name NULLS LAST, finish_after NULLS LAST"
                )
                cols = [d.name for d in cur.description]
                raw = [dict(zip(cols, r)) for r in cur.fetchall()]
    except Exception as e:
        _log_err("read_escrows_snapshot_failed", e)
        return {"rows": [], "fetched_at": None, "token_escrow_observed": False,
                "snapshot_age_seconds": None, "snapshot_ledger_index": None}
    fetched_at = raw[0]["fetched_at"] if raw else None
    snap_ledger = raw[0]["snapshot_ledger_index"] if raw else None
    age = (int(time.time()) - fetched_at) if fetched_at else None
    return {
        "rows": raw,
        "fetched_at": fetched_at,
        "snapshot_age_seconds": age,
        "snapshot_ledger_index": snap_ledger,
        "token_escrow_observed": any(r["denom"] != "XRP" for r in raw),
    }


def read_upcoming_escrow_releases(limit=50, now_ripple_seconds=None):
    """Return upcoming (FinishAfter in the future) escrows ordered by
    FinishAfter ASC, capped at `limit`. `now_ripple_seconds` optional
    for tests; defaults to now converted to ripple-time. Same row
    shape as read_escrows_snapshot.rows."""
    if not pg_available():
        return []
    if now_ripple_seconds is None:
        RIPPLE_EPOCH = 946684800
        now_ripple_seconds = int(time.time()) - RIPPLE_EPOCH
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT ledger_index_hash, owner, owner_name, destination, "
                    "       denom, amount_drops, amount_json, finish_after, "
                    "       cancel_after, condition_present "
                    "  FROM escrows_snapshot "
                    " WHERE finish_after IS NOT NULL "
                    "   AND finish_after > %s "
                    " ORDER BY finish_after ASC "
                    " LIMIT %s",
                    (now_ripple_seconds, limit),
                )
                cols = [d.name for d in cur.description]
                return [dict(zip(cols, r)) for r in cur.fetchall()]
    except Exception as e:
        _log_err("read_upcoming_escrow_releases_failed", e)
        return []


# ---------------------------------------------------------------------------
# escrow_unlock_events — observed monthly escrow release history
# ---------------------------------------------------------------------------
#
# Mirrors migrations/2026_11_01_escrow_unlock_events.sql statement-for-
# statement. The full design rationale (why tx_hash is the PK, why the scope
# is escrow OWNER and not submitter, why this table is exempt from the
# stage-2 incremental policy, and the own-node-over-witness precedence rule)
# lives in that migration's header comment and is not duplicated here.
# tests/test_escrow_unlock_events_migration.py asserts the two stay identical,
# so edit BOTH or neither.
#
# NOTE ON THE `%` IN THE SOURCE CHECK: the constraint contains
# LIKE 'witness:%'. psycopg2 only does %-interpolation when execute() is
# given a parameter sequence, and this blob is always executed with none, so
# the literal passes through intact. Never pass params with this DDL.
_ESCROW_UNLOCK_EVENTS_DDL = """
CREATE TABLE IF NOT EXISTS escrow_unlock_events (
    tx_hash            TEXT PRIMARY KEY,
    tx_type            TEXT        NOT NULL,
    ledger_index       BIGINT      NOT NULL,
    close_time         TIMESTAMPTZ NOT NULL,
    unlock_month       TIMESTAMP
        GENERATED ALWAYS AS (date_trunc('month', close_time AT TIME ZONE 'UTC'))
        STORED,
    denom              TEXT        NOT NULL,
    amount_drops       BIGINT,
    amount_json        JSONB       NOT NULL,
    escrow_owner       TEXT        NOT NULL,
    escrow_destination TEXT,
    submitter          TEXT,
    tx_result          TEXT        NOT NULL,
    source             TEXT        NOT NULL,
    observed_at        TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT escrow_unlock_events_tx_type_chk
        CHECK (tx_type IN ('EscrowFinish', 'EscrowCreate')),
    CONSTRAINT escrow_unlock_events_denom_chk
        CHECK (denom IN ('XRP', 'IOU', 'MPT')),
    CONSTRAINT escrow_unlock_events_source_chk
        CHECK (source = 'own-node' OR source LIKE 'witness:%'),
    CONSTRAINT escrow_unlock_events_amount_drops_chk
        CHECK ((denom = 'XRP' AND amount_drops IS NOT NULL)
               OR (denom <> 'XRP' AND amount_drops IS NULL))
);

CREATE INDEX IF NOT EXISTS escrow_unlock_events_unlock_month_idx
    ON escrow_unlock_events (unlock_month DESC);

CREATE INDEX IF NOT EXISTS escrow_unlock_events_owner_idx
    ON escrow_unlock_events (escrow_owner);

CREATE INDEX IF NOT EXISTS escrow_unlock_events_close_time_idx
    ON escrow_unlock_events (close_time DESC);
"""

SOURCE_OWN_NODE = "own-node"


def ensure_escrow_unlock_events_table():
    """Create escrow_unlock_events + its indexes if missing.

    Called by the owning job (scripts/escrow_unlock_walker.py) at tick start,
    same contract as ensure_escrow_set_tables: the job that owns the table
    guarantees its own shape, so no owner-run migration step is required.
    Declaring it in SCHEMA_DDL alone is NOT enough — init_schema() is a
    manual one-off that nothing runs at app boot, which is how
    evernorth_daily_snapshot ended up absent from production on 2026-10-10
    while every insert was swallowed by a best-effort except.

    `SET lock_timeout` runs FIRST. There is no ALTER in this blob today, so
    CREATE TABLE/INDEX IF NOT EXISTS is a cheap no-op once the table exists —
    but the timeout is set anyway so that the day someone appends an additive
    ALTER here it cannot queue ahead of every reader behind the ACCESS SHARE
    that pg_dump holds for the whole nightly 22:00 ET backup. Lock timeout is
    logged as its OWN category so "deferred, retries next tick" never hides a
    genuinely broken statement.

    Idempotent and best-effort: True when the table is present afterwards,
    False when PG is unavailable or the DDL failed.
    """
    conn = _get_writer_conn()
    if conn is None:
        return False
    try:
        with conn.cursor() as cur:
            cur.execute("SET lock_timeout = '3s'")
            cur.execute(_ESCROW_UNLOCK_EVENTS_DDL)
        return True
    except Exception as e:  # noqa: BLE001 — job must still try to write
        if _is_lock_timeout(e):
            _log_err("ensure_escrow_unlock_events_table_lock_timeout", e)
            return False
        _log_err("ensure_escrow_unlock_events_table_failed", e)
        return False


def record_escrow_unlock_events(rows):
    """UPSERT observed escrow lifecycle transactions. Returns rows written
    (inserted + updated), or None on PG-unavailable / write error.

    `rows` is a list of dicts with keys: tx_hash (PK), tx_type
    ('EscrowFinish'|'EscrowCreate'), ledger_index (int), close_time
    (timezone-aware datetime, UTC), denom ('XRP'|'IOU'|'MPT'), amount_drops
    (int for XRP, None otherwise), amount_json (JSON-serializable),
    escrow_owner, escrow_destination, submitter, tx_result, source
    ('own-node' or 'witness:<host>').

    SOURCE PRECEDENCE IS ENFORCED HERE, not by the caller. The daily walker
    (own node, 3-day lookback) and the 12-month backfill (full-history
    witnesses) overlap on the recent window and will see the same tx_hash.
    The DO UPDATE ... WHERE clause upgrades a witness row to own-node and
    never downgrades, so re-running the backfill at any time cannot overwrite
    a sovereign read with a third-party one. The four cases:

        stored witness  + incoming own-node → update (upgrade)
        stored witness  + incoming witness  → update (refresh)
        stored own-node + incoming own-node → update (refresh)
        stored own-node + incoming witness  → SKIPPED

    One transaction: a partial failure leaves the previous contents intact,
    so a month is never left half-written.
    """
    if not rows:
        return 0
    if not pg_available():
        return None
    try:
        written = 0
        with pg_connect() as conn:
            with conn.cursor() as cur:
                for r in rows:
                    cur.execute(
                        "INSERT INTO escrow_unlock_events "
                        "  (tx_hash, tx_type, ledger_index, close_time, "
                        "   denom, amount_drops, amount_json, escrow_owner, "
                        "   escrow_destination, submitter, tx_result, source) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, "
                        "        %s, %s, %s) "
                        "ON CONFLICT (tx_hash) DO UPDATE SET "
                        "  tx_type = EXCLUDED.tx_type, "
                        "  ledger_index = EXCLUDED.ledger_index, "
                        "  close_time = EXCLUDED.close_time, "
                        "  denom = EXCLUDED.denom, "
                        "  amount_drops = EXCLUDED.amount_drops, "
                        "  amount_json = EXCLUDED.amount_json, "
                        "  escrow_owner = EXCLUDED.escrow_owner, "
                        "  escrow_destination = EXCLUDED.escrow_destination, "
                        "  submitter = EXCLUDED.submitter, "
                        "  tx_result = EXCLUDED.tx_result, "
                        "  source = EXCLUDED.source, "
                        "  observed_at = now() "
                        " WHERE escrow_unlock_events.source <> %s "
                        "    OR EXCLUDED.source = %s",
                        (
                            r["tx_hash"],
                            r["tx_type"],
                            int(r["ledger_index"]),
                            r["close_time"],
                            r["denom"],
                            r.get("amount_drops"),
                            json.dumps(r["amount_json"]),
                            r["escrow_owner"],
                            r.get("escrow_destination"),
                            r.get("submitter"),
                            r["tx_result"],
                            r["source"],
                            SOURCE_OWN_NODE,
                            SOURCE_OWN_NODE,
                        ),
                    )
                    written += cur.rowcount or 0
            conn.commit()
        return written
    except Exception as e:
        _log_err("record_escrow_unlock_events_failed", e)
        return None


def read_escrow_unlock_events(months=12):
    """Return observed escrow lifecycle rows for the last `months` whole UTC
    months, newest close_time first. Empty list when PG is unavailable or the
    table is empty — the page renders "no data yet" rather than a zero.

    Raw rows only: month grouping, the ET conversion and the net-released
    arithmetic all happen in escrow_unlock_history.py as pure functions over
    this output, so they are testable without a database.
    """
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT tx_hash, tx_type, ledger_index, close_time, "
                    "       unlock_month, denom, amount_drops, amount_json, "
                    "       escrow_owner, escrow_destination, submitter, "
                    "       tx_result, source, observed_at "
                    "  FROM escrow_unlock_events "
                    " WHERE unlock_month >= "
                    "       date_trunc('month', (now() AT TIME ZONE 'UTC')) "
                    "       - make_interval(months => %s) "
                    " ORDER BY close_time DESC, tx_hash ASC",
                    (int(months) - 1,),
                )
                cols = [d.name for d in cur.description]
                return [dict(zip(cols, r)) for r in cur.fetchall()]
    except Exception as e:
        _log_err("read_escrow_unlock_events_failed", e)
        return []


def read_escrow_unlock_months_present(months=12):
    """Return the set of UTC month-start dates that have at least one observed
    row, within the last `months` whole months. The walker diffs this against
    the months it expected to see and reports any hole as a FINDING — a month
    missing from the history is visible rather than silently rendered as a
    month with no releases.
    """
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT DISTINCT unlock_month "
                    "  FROM escrow_unlock_events "
                    " WHERE unlock_month >= "
                    "       date_trunc('month', (now() AT TIME ZONE 'UTC')) "
                    "       - make_interval(months => %s) "
                    " ORDER BY unlock_month DESC",
                    (int(months) - 1,),
                )
                return [r[0] for r in cur.fetchall()]
    except Exception as e:
        _log_err("read_escrow_unlock_months_present_failed", e)
        return []


def replace_oracles_snapshot(rows, snapshot_ledger_index=None):
    """Replace-on-write full refresh of oracles_snapshot. `rows` is a list
    of dicts with keys: ledger_index_hash (PK), owner, owner_name,
    document_id (int|None), provider (decoded str|None), uri (decoded
    str|None), asset_class (decoded str|None), last_update_time (Unix
    seconds|None), price_data_json (list of decoded pair dicts),
    pair_count (int), previous_txn_id, previous_txn_lgr_seq.

    All in one transaction — a partial failure leaves the prior snapshot
    intact. Returns True on success, False on error / PG-unavailable.
    Walker treats False as soft-fail and walker_health_end records it."""
    if not pg_available():
        return False
    fetched_at = int(time.time())
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM oracles_snapshot")
                for r in rows:
                    cur.execute(
                        "INSERT INTO oracles_snapshot "
                        "  (ledger_index_hash, owner, owner_name, document_id, "
                        "   provider, uri, asset_class, last_update_time, "
                        "   price_data_json, pair_count, previous_txn_id, "
                        "   previous_txn_lgr_seq, snapshot_ledger_index, "
                        "   fetched_at) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, "
                        "        %s, %s, %s, %s, %s)",
                        (
                            r["ledger_index_hash"],
                            r["owner"],
                            r.get("owner_name"),
                            r.get("document_id"),
                            r.get("provider"),
                            r.get("uri"),
                            r.get("asset_class"),
                            r.get("last_update_time"),
                            json.dumps(r["price_data_json"]),
                            r["pair_count"],
                            r.get("previous_txn_id"),
                            r.get("previous_txn_lgr_seq"),
                            snapshot_ledger_index,
                            fetched_at,
                        ),
                    )
            conn.commit()
        return True
    except Exception as e:
        _log_err_and_raise("replace_oracles_snapshot_failed", e)


def read_oracles_snapshot():
    """Return oracles_snapshot as {rows, fetched_at, snapshot_age_seconds,
    snapshot_ledger_index}. Sorted by (owner_name, last_update_time DESC)
    so the freshest per-owner oracle leads. Empty rows list when PG
    unavailable / table empty — template renders "no data yet"."""
    empty = {"rows": [], "fetched_at": None, "snapshot_age_seconds": None,
             "snapshot_ledger_index": None}
    if not pg_available():
        return empty
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT ledger_index_hash, owner, owner_name, document_id, "
                    "       provider, uri, asset_class, last_update_time, "
                    "       price_data_json, pair_count, previous_txn_id, "
                    "       previous_txn_lgr_seq, snapshot_ledger_index, "
                    "       fetched_at "
                    "  FROM oracles_snapshot "
                    " ORDER BY owner_name NULLS LAST, "
                    "          last_update_time DESC NULLS LAST"
                )
                cols = [d.name for d in cur.description]
                raw = [dict(zip(cols, r)) for r in cur.fetchall()]
    except Exception as e:
        _log_err("read_oracles_snapshot_failed", e)
        return empty
    fetched_at = raw[0]["fetched_at"] if raw else None
    snap_ledger = raw[0]["snapshot_ledger_index"] if raw else None
    age = (int(time.time()) - fetched_at) if fetched_at else None
    return {
        "rows": raw,
        "fetched_at": fetched_at,
        "snapshot_age_seconds": age,
        "snapshot_ledger_index": snap_ledger,
    }


# ─────────────────────────────────────────────────────────────────────
# NFT walker helpers — back /nfts (funnel + active/quiet + churn badge).
# nft_activity is append-only with a unique tx_hash so backfill/retry
# overlap is safe. nft_walker_state is single-row-per-walker; the walker
# reads it at run start and writes it back at run end (or on batch
# boundaries during a long backfill).
# ─────────────────────────────────────────────────────────────────────


def read_nft_walker_state(walker_name):
    """Return the walker's state row as a dict, or None if it doesn't
    exist yet (walker's first run — caller seeds it). None also on
    PG-unavailable."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT walker_name, cursor_ledger, backfill_ledger, "
                    "       backfill_target, last_run_at, last_success_at "
                    "  FROM nft_walker_state "
                    " WHERE walker_name = %s",
                    (walker_name,),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                cols = [d.name for d in cur.description]
                return dict(zip(cols, row))
    except Exception as e:
        _log_err(f"read_nft_walker_state_failed[{walker_name}]", e)
        return None


def seed_nft_walker_state(walker_name, cursor_ledger, backfill_target):
    """Insert the initial walker_state row. INSERT ... DO NOTHING so a
    re-seed can't overwrite an in-progress cursor (or the immutable
    backfill_target). backfill_ledger is set to cursor_ledger initially —
    backfill mode walks it downward toward backfill_target. Returns True
    if a fresh row was created, False if a row already existed."""
    if not pg_available():
        return False
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO nft_walker_state "
                    "  (walker_name, cursor_ledger, backfill_ledger, "
                    "   backfill_target, last_run_at, last_success_at) "
                    "VALUES (%s, %s, %s, %s, NULL, NULL) "
                    "ON CONFLICT (walker_name) DO NOTHING",
                    (walker_name, cursor_ledger, cursor_ledger, backfill_target),
                )
                created = cur.rowcount > 0
            conn.commit()
        return created
    except Exception as e:
        _log_err(f"seed_nft_walker_state_failed[{walker_name}]", e)
        return False


def write_nft_walker_cursor(walker_name, cursor_ledger, success=True):
    """Advance cursor_ledger (forward-mode) and stamp last_run_at (and
    last_success_at when success=True). backfill_ledger and
    backfill_target are untouched by forward-mode runs. Silent no-op
    when PG unavailable."""
    if not pg_available():
        return False
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                if success:
                    cur.execute(
                        "UPDATE nft_walker_state SET "
                        "  cursor_ledger = %s, "
                        "  last_run_at = now(), "
                        "  last_success_at = now() "
                        "WHERE walker_name = %s",
                        (cursor_ledger, walker_name),
                    )
                else:
                    cur.execute(
                        "UPDATE nft_walker_state SET "
                        "  last_run_at = now() "
                        "WHERE walker_name = %s",
                        (walker_name,),
                    )
            conn.commit()
        return True
    except Exception as e:
        _log_err(f"write_nft_walker_cursor_failed[{walker_name}]", e)
        return False


def set_nft_walker_backfill_target(walker_name, backfill_target):
    """Set backfill_target once. Refuses to overwrite a non-NULL value —
    the cutoff label is immutable so /nfts callouts like
    'since 2026-04-01' don't drift retroactively. Returns True if the
    write happened, False if already set (or PG unavailable)."""
    if not pg_available():
        return False
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE nft_walker_state SET backfill_target = %s "
                    "WHERE walker_name = %s AND backfill_target IS NULL",
                    (backfill_target, walker_name),
                )
                written = cur.rowcount > 0
            conn.commit()
        return written
    except Exception as e:
        _log_err(f"set_nft_walker_backfill_target_failed[{walker_name}]", e)
        return False


def write_nft_walker_backfill_cursor(walker_name, backfill_ledger, success=True):
    """Advance backfill_ledger DOWNWARD (walker walks from higher ledger
    toward backfill_target). Stamps last_run_at (and last_success_at when
    success=True). Silent no-op when PG unavailable."""
    if not pg_available():
        return False
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                if success:
                    cur.execute(
                        "UPDATE nft_walker_state SET "
                        "  backfill_ledger = %s, "
                        "  last_run_at = now(), "
                        "  last_success_at = now() "
                        "WHERE walker_name = %s",
                        (backfill_ledger, walker_name),
                    )
                else:
                    cur.execute(
                        "UPDATE nft_walker_state SET "
                        "  last_run_at = now() "
                        "WHERE walker_name = %s",
                        (walker_name,),
                    )
            conn.commit()
        return True
    except Exception as e:
        _log_err(f"write_nft_walker_backfill_cursor_failed[{walker_name}]", e)
        return False


def insert_nft_activity_batch(rows):
    """Batched INSERT of nft_activity rows. Each row is a dict with keys:
    ledger_index, close_time (datetime | int-unix), tx_hash, tx_type,
    nftoken_id, issuer, taxon, buyer, seller, price_drops, currency,
    currency_issuer, is_broker. ON CONFLICT (tx_hash) DO NOTHING so
    backfill/forward overlap and per-invocation retries are safe. Returns
    count of rows actually inserted.

    `raw` (the full tx JSON) was dropped from the write path 2026-10-26 --
    see the nft_activity DDL comment and
    migrations/2026_10_26_drop_nft_activity_raw.sql. A caller that still
    passes `raw` in its row dict (e.g. an un-updated fork of
    nft_activity_walker.py) has it silently ignored here rather than
    erroring, since the column may or may not exist yet depending on
    migration order."""
    if not pg_available() or not rows:
        return 0
    inserted = 0
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                for r in rows:
                    ct = r["close_time"]
                    if isinstance(ct, (int, float)):
                        # Ledger close_time is ripple-epoch seconds; upstream
                        # helper is expected to convert to unix epoch. Accept
                        # either datetime or unix-int for flexibility.
                        ct = datetime.datetime.fromtimestamp(
                            int(ct), tz=datetime.timezone.utc
                        )
                    cur.execute(
                        "INSERT INTO nft_activity "
                        "  (ledger_index, close_time, tx_hash, tx_type, "
                        "   nftoken_id, issuer, taxon, buyer, seller, "
                        "   price_drops, currency, currency_issuer, is_broker) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, "
                        "        %s, %s, %s) "
                        "ON CONFLICT (tx_hash) DO NOTHING",
                        (
                            r["ledger_index"],
                            ct,
                            r["tx_hash"],
                            r["tx_type"],
                            r.get("nftoken_id"),
                            r.get("issuer"),
                            r.get("taxon"),
                            r.get("buyer"),
                            r.get("seller"),
                            r.get("price_drops"),
                            r.get("currency"),
                            r.get("currency_issuer"),
                            r.get("is_broker"),
                        ),
                    )
                    inserted += cur.rowcount
            conn.commit()
        return inserted
    except Exception as e:
        _log_err("insert_nft_activity_batch_failed", e)
        return 0


# Single CREATE mirrors the nft_activity_summary block in SCHEMA_DDL. Kept
# here so `--mode summary` can guarantee its own table on first run without
# re-running the whole SCHEMA_DDL every 300s (init_schema is the fresh-
# provisioning path; this is the walker-owned "ensure my table" path, same
# spirit as seed_nft_walker_state). If you change one, change both.
_NFT_ACTIVITY_SUMMARY_DDL = """
CREATE TABLE IF NOT EXISTS nft_activity_summary (
    id                  SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    total_events        BIGINT      NOT NULL DEFAULT 0,
    range_start_ledger  BIGINT,
    range_end_ledger    BIGINT,
    range_start_date    DATE,
    range_end_date      DATE,
    latest_close_time   TIMESTAMPTZ,
    counts_24h          JSONB       NOT NULL DEFAULT '{}'::jsonb,
    counts_7d           JSONB       NOT NULL DEFAULT '{}'::jsonb,
    counts_all          JSONB       NOT NULL DEFAULT '{}'::jsonb,
    top_issuers         JSONB       NOT NULL DEFAULT '[]'::jsonb,
    computed_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
"""


def ensure_nft_activity_summary():
    """Idempotently create the nft_activity_summary table. Called at the top
    of `--mode summary` so the walker's first run self-provisions rather than
    depending on an out-of-band init_schema. No-op (returns False) when PG
    isn't configured."""
    if not pg_available():
        return False
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(_NFT_ACTIVITY_SUMMARY_DDL)
        conn.commit()
    return True


def write_nft_activity_summary(
    total_events,
    range_start_ledger,
    range_end_ledger,
    range_start_date,
    range_end_date,
    latest_close_time,
    counts_24h,
    counts_7d,
    counts_all,
    top_issuers,
):
    """UPSERT the single (id=1) /nfts summary row. counts_* are dicts keyed
    by tx_type; top_issuers is a list of [issuer, events] pairs — all stored
    as JSONB. computed_at is stamped now(). Raises on failure so the walker's
    outer try/except records ok=False in walker_health (telemetry_fail_loud —
    a silent summary-write failure would let /nfts serve a frozen row while
    looking healthy)."""
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO nft_activity_summary "
                "  (id, total_events, range_start_ledger, range_end_ledger, "
                "   range_start_date, range_end_date, latest_close_time, "
                "   counts_24h, counts_7d, counts_all, top_issuers, computed_at) "
                "VALUES (1, %s, %s, %s, %s, %s, %s, "
                "        %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb, now()) "
                "ON CONFLICT (id) DO UPDATE SET "
                "  total_events = EXCLUDED.total_events, "
                "  range_start_ledger = EXCLUDED.range_start_ledger, "
                "  range_end_ledger = EXCLUDED.range_end_ledger, "
                "  range_start_date = EXCLUDED.range_start_date, "
                "  range_end_date = EXCLUDED.range_end_date, "
                "  latest_close_time = EXCLUDED.latest_close_time, "
                "  counts_24h = EXCLUDED.counts_24h, "
                "  counts_7d = EXCLUDED.counts_7d, "
                "  counts_all = EXCLUDED.counts_all, "
                "  top_issuers = EXCLUDED.top_issuers, "
                "  computed_at = now()",
                (
                    total_events,
                    range_start_ledger,
                    range_end_ledger,
                    range_start_date,
                    range_end_date,
                    latest_close_time,
                    json.dumps(counts_24h),
                    json.dumps(counts_7d),
                    json.dumps(counts_all),
                    json.dumps(top_issuers),
                ),
            )
        conn.commit()


# ── nft_activity_type_rollup (incremental all-time aggregates, 2026-09-26) ──
# Mirrors the block in SCHEMA_DDL — change both.
_NFT_ACTIVITY_TYPE_ROLLUP_DDL = """
CREATE TABLE IF NOT EXISTS nft_activity_type_rollup (
    id                  SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    through_id          BIGINT      NOT NULL DEFAULT 0,
    total_events        BIGINT      NOT NULL DEFAULT 0,
    counts_all          JSONB       NOT NULL DEFAULT '{}'::jsonb,
    range_start_ledger  BIGINT,
    range_end_ledger    BIGINT,
    range_start_close   TIMESTAMPTZ,
    range_end_close     TIMESTAMPTZ,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
"""

_NFT_TYPE_DELTA_SQL = (
    "SELECT tx_type, COUNT(*), MIN(ledger_index), MAX(ledger_index), "
    "       MIN(close_time), MAX(close_time), MAX(id) "
    "FROM nft_activity WHERE id > %s GROUP BY tx_type"
)


def ensure_nft_activity_type_rollup():
    """Idempotent CREATE IF NOT EXISTS for the rollup table (walker-owned
    ensure path, same spirit as ensure_nft_activity_summary)."""
    if not pg_available():
        return False
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(_NFT_ACTIVITY_TYPE_ROLLUP_DDL)
        conn.commit()
    return True


def read_nft_activity_type_rollup(cur) -> dict | None:
    """Return the rollup state dict (see nft_type_rollup.empty_state) or
    None when the row does not exist yet (never seeded)."""
    cur.execute(
        "SELECT through_id, total_events, counts_all, range_start_ledger, "
        "       range_end_ledger, range_start_close, range_end_close "
        "FROM nft_activity_type_rollup WHERE id = 1"
    )
    row = cur.fetchone()
    if not row:
        return None
    counts = row[2]
    if isinstance(counts, str):
        counts = json.loads(counts)
    return {
        "through_id": int(row[0] or 0),
        "total_events": int(row[1] or 0),
        "counts_all": {k: int(v) for k, v in (counts or {}).items()},
        "range_start_ledger": row[3],
        "range_end_ledger": row[4],
        "range_start_close": row[5],
        "range_end_close": row[6],
    }


def read_nft_type_delta(cur, through_id: int):
    """Rows added since the watermark, one tuple per tx_type:
    (tx_type, n, min_ledger, max_ledger, min_close, max_close, max_id).
    PK range scan — cost scales with rows added since last run, not with
    table size."""
    cur.execute(_NFT_TYPE_DELTA_SQL, (int(through_id),))
    return cur.fetchall()


def write_nft_activity_type_rollup(cur, state: dict) -> None:
    """UPSERT the single rollup row from a state dict. Raises on failure
    (telemetry_fail_loud)."""
    cur.execute(
        "INSERT INTO nft_activity_type_rollup "
        "  (id, through_id, total_events, counts_all, range_start_ledger, "
        "   range_end_ledger, range_start_close, range_end_close, updated_at) "
        "VALUES (1, %s, %s, %s::jsonb, %s, %s, %s, %s, now()) "
        "ON CONFLICT (id) DO UPDATE SET "
        "  through_id = EXCLUDED.through_id, "
        "  total_events = EXCLUDED.total_events, "
        "  counts_all = EXCLUDED.counts_all, "
        "  range_start_ledger = EXCLUDED.range_start_ledger, "
        "  range_end_ledger = EXCLUDED.range_end_ledger, "
        "  range_start_close = EXCLUDED.range_start_close, "
        "  range_end_close = EXCLUDED.range_end_close, "
        "  updated_at = now()",
        (
            int(state["through_id"]),
            int(state["total_events"]),
            json.dumps(state["counts_all"]),
            state["range_start_ledger"],
            state["range_end_ledger"],
            state["range_start_close"],
            state["range_end_close"],
        ),
    )


# ── new_accounts (forward-only account-creation record, 2026-09-26) ──
# Mirrors the block in SCHEMA_DDL — change both.
_NEW_ACCOUNTS_DDL = """
CREATE TABLE IF NOT EXISTS new_accounts (
    address        TEXT PRIMARY KEY,
    funding_tx     TEXT NOT NULL,
    funder         TEXT,
    amount_drops   BIGINT,
    ledger_index   BIGINT NOT NULL,
    close_time     BIGINT NOT NULL,
    first_seen_iso TEXT NOT NULL,
    source         TEXT NOT NULL DEFAULT 'own_node_stream'
);
CREATE INDEX IF NOT EXISTS new_accounts_close_time_idx ON new_accounts (close_time DESC);
"""
_RIPPLE_EPOCH = 946684800


def ensure_new_accounts_table():
    if not pg_available():
        return False
    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(_NEW_ACCOUNTS_DDL)
        conn.commit()
    return True


def insert_new_accounts_batch(rows) -> int:
    """Batched INSERT … ON CONFLICT (address) DO NOTHING. Returns rows
    inserted. Raises on failure (telemetry_fail_loud)."""
    if not rows:
        return 0
    inserted = 0
    with pg_connect() as conn:
        with conn.cursor() as cur:
            for r in rows:
                cur.execute(
                    "INSERT INTO new_accounts (address, funding_tx, funder, amount_drops, "
                    "  ledger_index, close_time, first_seen_iso, source) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (address) DO NOTHING",
                    (r["address"], r["funding_tx"], r.get("funder"), r.get("amount_drops"),
                     r["ledger_index"], r["close_time"], r["first_seen_iso"],
                     r.get("source") or "own_node_stream"),
                )
                inserted += cur.rowcount
        conn.commit()
    return inserted


def read_new_accounts_summary(cur, now_unix: int | None = None, days: int = 30) -> dict | None:
    """Homepage-block numbers from new_accounts (index-backed, cheap):
    count_24h, count_7d, daily counts (UTC) for the last `days`, and the
    highest full UTC day since tracking began. None when the table is
    empty (tracking not started)."""
    import time as _t
    now_unix = int(now_unix if now_unix is not None else _t.time())
    now_r = now_unix - _RIPPLE_EPOCH
    cur.execute("SELECT count(*), min(close_time), max(close_time) FROM new_accounts")
    total, first_ct, last_ct = cur.fetchone()
    if not total:
        return None
    cur.execute("SELECT count(*) FROM new_accounts WHERE close_time >= %s", (now_r - 86400,))
    c24 = int(cur.fetchone()[0])
    cur.execute("SELECT count(*) FROM new_accounts WHERE close_time >= %s", (now_r - 7 * 86400,))
    c7 = int(cur.fetchone()[0])
    cur.execute(
        "SELECT to_char(to_timestamp(close_time + %s) AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS d, count(*) "
        "FROM new_accounts WHERE close_time >= %s GROUP BY 1 ORDER BY 1",
        (_RIPPLE_EPOCH, now_r - days * 86400),
    )
    daily = [(d, int(n)) for d, n in cur.fetchall()]
    today = _t.strftime("%Y-%m-%d", _t.gmtime(now_unix))
    cur.execute(
        "SELECT d, n FROM (SELECT to_char(to_timestamp(close_time + %s) AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS d, "
        "count(*) AS n FROM new_accounts GROUP BY 1) t WHERE d < %s ORDER BY n DESC, d DESC LIMIT 1",
        (_RIPPLE_EPOCH, today),
    )
    hi = cur.fetchone()
    return {
        "total": int(total),
        "count_24h": c24,
        "count_7d": c7,
        "daily": daily,
        "highest_day": {"date": hi[0], "count": int(hi[1])} if hi else None,
        "first_seen_iso": _t.strftime("%Y-%m-%dT%H:%M:%SZ", _t.gmtime(int(first_ct) + _RIPPLE_EPOCH)),
        "latest_seen_iso": _t.strftime("%Y-%m-%dT%H:%M:%SZ", _t.gmtime(int(last_ct) + _RIPPLE_EPOCH)),
        "latest_age_s": max(0, now_unix - (int(last_ct) + _RIPPLE_EPOCH)),
    }


def read_new_accounts_summary_safe() -> dict | None:
    """Route-facing wrapper: None on any failure (render-killer rule)."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                return read_new_accounts_summary(cur)
    except Exception as e:  # noqa: BLE001
        _log_err("read_new_accounts_summary_failed", e)
        return None


def full_scan_nft_type_state(cur) -> dict:
    """The expensive path — a full-table aggregate in the rollup's state
    shape. ONLY for the one-time seed and `--mode reconcile-type-rollup`;
    callers lift statement_timeout themselves. Never in the 300 s path."""
    cur.execute(
        "SELECT tx_type, COUNT(*), MIN(ledger_index), MAX(ledger_index), "
        "       MIN(close_time), MAX(close_time), MAX(id) "
        "FROM nft_activity GROUP BY tx_type"
    )
    import nft_type_rollup
    return nft_type_rollup.advance(nft_type_rollup.empty_state(), cur.fetchall())


def read_nft_activity_summary():
    """Return the /nfts summary row as a dict, or None if the table is empty
    (walker hasn't run yet → route shows a 'warming up' state) or PG is
    unavailable. JSONB columns come back as Python dict/list. Never raises —
    a read failure on this hot public route degrades to the warming state,
    it does not 500 the page."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT total_events, range_start_ledger, range_end_ledger, "
                    "       range_start_date, range_end_date, latest_close_time, "
                    "       counts_24h, counts_7d, counts_all, top_issuers, "
                    "       computed_at "
                    "  FROM nft_activity_summary WHERE id = 1"
                )
                row = cur.fetchone()
                if row is None:
                    return None
                cols = [d.name for d in cur.description]
                return dict(zip(cols, row))
    except Exception as e:
        _log_err("read_nft_activity_summary_failed", e)
        return None


# ---------------------------------------------------------------------------
# /tokens precomputed summary (2026-10-19). House pattern from /nfts: one
# walker (scripts/tokens_summary_walker.py, launchd, 300 s) computes every
# heavy, request-INDEPENDENT input of the /tokens route into a single row;
# the route does one PK read and renders. Three states on the route:
# ok (row age <= stale ceiling), stale (older: still served, labelled),
# warming (no row / PG down: today's live path). Per-column content hashes
# make the walker write only what changed -- an UPDATE rewrites the row
# tuple but leaves UNCHANGED TOASTed columns in place, so the ~1.3 MB
# label_lookup_json is not re-copied into Neon's history every 5 minutes
# unless it actually differs. computed_at advances on EVERY tick regardless,
# so staleness stays honest when content is simply unchanged.
# ---------------------------------------------------------------------------
_TOKENS_SUMMARY_DDL = """
CREATE TABLE IF NOT EXISTS tokens_summary (
    id                  SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    aggregates_24h      JSONB,
    aggregates_7d       JSONB,
    aggregates_all      JSONB,
    hero                JSONB,
    bucket_stats        JSONB,
    warnings_recent     JSONB,
    tier_lookup         JSONB,
    price_map           JSONB,
    label_lookup_json   TEXT,
    latest_bucket       BIGINT,
    col_hashes          JSONB       NOT NULL DEFAULT '{}'::jsonb,
    changed_at          TIMESTAMPTZ,
    computed_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
"""

TOKENS_SUMMARY_COLUMNS = (
    "aggregates_24h", "aggregates_7d", "aggregates_all", "hero",
    "bucket_stats", "warnings_recent", "tier_lookup", "price_map",
    "label_lookup_json", "latest_bucket",
)
_TOKENS_SUMMARY_JSONB = {
    "aggregates_24h", "aggregates_7d", "aggregates_all", "hero",
    "bucket_stats", "warnings_recent", "tier_lookup", "price_map",
}


def ensure_tokens_summary_table():
    """Idempotently create tokens_summary. Called at the top of every walker
    tick (the walker is the single owner), so no out-of-band migration step
    exists to forget. SET lock_timeout FIRST: CREATE TABLE takes a brief
    ACCESS EXCLUSIVE on the catalog and Postgres's lock queue is FIFO, so a
    DDL that waits behind pg_dump makes every later reader queue behind it.
    Returns False (never raises) on any failure; IF NOT EXISTS makes the next
    tick's retry free."""
    if not pg_available():
        return False
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SET lock_timeout = '3s'")
                cur.execute(_TOKENS_SUMMARY_DDL)
            conn.commit()
        return True
    except Exception as e:
        if _is_lock_timeout(e):
            _log_err("tokens_summary_ddl_lock_timeout", e)
        else:
            _log_err("tokens_summary_ddl", e)
        return False


def _tokens_summary_hash(col, value):
    """Stable content hash per column. JSONB columns are hashed on their
    canonical (sorted-key) JSON so dict ordering cannot fake a change."""
    import hashlib
    if value is None:
        payload = b"\x00null"
    elif col in _TOKENS_SUMMARY_JSONB:
        payload = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    else:
        payload = str(value).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def read_tokens_summary_hashes():
    """{col: hash} for the current row, or {} when absent/unavailable."""
    if not pg_available():
        return {}
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT col_hashes FROM tokens_summary WHERE id = 1")
                row = cur.fetchone()
                return dict(row[0]) if row and row[0] else {}
    except Exception as e:
        _log_err("tokens_summary_read_hashes", e)
        return {}


def _tokens_summary_param(col, value):
    return json.dumps(value, default=str) if col in _TOKENS_SUMMARY_JSONB else value


def write_tokens_summary(values, prior_hashes=None):
    """Write the single id=1 row, updating ONLY the columns whose content
    hash differs from `prior_hashes`. computed_at is stamped now() on every
    call; changed_at only when something changed. Returns the list of
    column names written. Raises on failure so the walker records ok=False
    (a silent summary-write failure would let /tokens serve a frozen row
    while looking healthy)."""
    prior = dict(prior_hashes or {})
    new_hashes = {c: _tokens_summary_hash(c, values.get(c)) for c in TOKENS_SUMMARY_COLUMNS}
    changed = [c for c in TOKENS_SUMMARY_COLUMNS if new_hashes[c] != prior.get(c)]

    with pg_connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM tokens_summary WHERE id = 1")
            exists = cur.fetchone() is not None
            if not exists:
                changed = list(TOKENS_SUMMARY_COLUMNS)
                cols = ["id"] + changed + ["col_hashes", "changed_at", "computed_at"]
                ph = ["1"] + ["%s::jsonb" if c in _TOKENS_SUMMARY_JSONB else "%s" for c in changed] \
                     + ["%s::jsonb", "now()", "now()"]
                params = [_tokens_summary_param(c, values.get(c)) for c in changed] + [json.dumps(new_hashes)]
                cur.execute(
                    f"INSERT INTO tokens_summary ({', '.join(cols)}) VALUES ({', '.join(ph)})", params)
            elif changed:
                sets = [f"{c} = %s::jsonb" if c in _TOKENS_SUMMARY_JSONB else f"{c} = %s" for c in changed] \
                       + ["col_hashes = %s::jsonb", "changed_at = now()", "computed_at = now()"]
                params = [_tokens_summary_param(c, values.get(c)) for c in changed] + [json.dumps(new_hashes)]
                cur.execute(f"UPDATE tokens_summary SET {', '.join(sets)} WHERE id = 1", params)
            else:
                # Nothing changed: touch the timestamp only. Still a row
                # rewrite (MVCC), but the TOASTed label blob stays shared.
                cur.execute("UPDATE tokens_summary SET computed_at = now() WHERE id = 1")
        conn.commit()
    return changed


def read_tokens_summary(include_labels=False):
    """The /tokens summary row as a dict (JSONB -> Python), or None when the
    table is absent/empty or PG is unavailable. Never raises: a read failure
    on this hot public route degrades to the warming state, never a 500.

    include_labels=False skips the ~1.3 MB label_lookup_json TOAST column --
    the page never needs it (only /tokens/labels.json does), and reading it
    per request cost ~1 s from the Mac. The key is still present as None."""
    if not pg_available():
        return None
    cols = [c for c in TOKENS_SUMMARY_COLUMNS if include_labels or c != "label_lookup_json"]
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT " + ", ".join(cols) +
                    ", changed_at, computed_at FROM tokens_summary WHERE id = 1"
                )
                row = cur.fetchone()
                if not row:
                    return None
                out = dict(zip(cols + ["changed_at", "computed_at"], row))
                out.setdefault("label_lookup_json", None)
                return out
    except Exception as e:
        _log_err("tokens_summary_read", e)
        return None


def count_nft_activity():
    """Return total nft_activity row count. Cheap tap-check for D1
    status ping and per-run logging. 0 on PG-unavailable."""
    if not pg_available():
        return 0
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM nft_activity")
                return int(cur.fetchone()[0])
    except Exception as e:
        _log_err("count_nft_activity_failed", e)
        return 0


# ─────────────────────────────────────────────────────────────────────
# API v1 — key issuance, lookup, rate-limit counter
# Anchors: project_xrpldashboard_api_v1_anchors.md
# ─────────────────────────────────────────────────────────────────────

def insert_api_key(email, key_hash, key_prefix, tier="free"):
    """Insert a new API key row. Returns the new row's id, or None on failure."""
    if not pg_available():
        return None
    try:
        conn = _get_writer_conn()
        if conn is None:
            return None
        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO api_keys
                     (created_at, email, key_hash, key_prefix, tier, status)
                   VALUES (%s, %s, %s, %s, %s, 'active')
                   RETURNING id""",
                (int(time.time()), email.lower(), key_hash, key_prefix, tier),
            )
            return int(cur.fetchone()[0])
    except Exception as e:
        _log_err("insert_api_key_failed", e)
        _drop_writer_conn()
        return None


def read_api_key_by_hash(key_hash):
    """Look up an API key by its SHA-256 hash. Returns dict (id, email,
    key_prefix, tier, status) or None. This is the hot-path auth call —
    called on every /api/v1/* request."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT id, email, key_prefix, tier, status
                       FROM api_keys WHERE key_hash = %s""",
                    (key_hash,),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                return {
                    "id": int(row[0]),
                    "email": row[1],
                    "key_prefix": row[2],
                    "tier": row[3],
                    "status": row[4],
                }
    except Exception as e:
        _log_err("read_api_key_by_hash_failed", e)
        return None


def read_active_api_key_for_email(email):
    """Return the most recent active API key row for an email, or None."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT id, email, key_prefix, tier, status, created_at,
                              last_used_at
                       FROM api_keys
                       WHERE email = %s AND status = 'active'
                       ORDER BY created_at DESC
                       LIMIT 1""",
                    (email.lower(),),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                return {
                    "id": int(row[0]),
                    "email": row[1],
                    "key_prefix": row[2],
                    "tier": row[3],
                    "status": row[4],
                    "created_at": int(row[5]) if row[5] else None,
                    "last_used_at": int(row[6]) if row[6] else None,
                }
    except Exception as e:
        _log_err("read_active_api_key_for_email_failed", e)
        return None


def revoke_api_keys_for_email(email):
    """Mark all active keys for an email as revoked. Returns count revoked."""
    if not pg_available():
        return 0
    try:
        conn = _get_writer_conn()
        if conn is None:
            return 0
        with conn.cursor() as cur:
            cur.execute(
                """UPDATE api_keys
                   SET status = 'revoked', revoked_at = %s
                   WHERE email = %s AND status = 'active'""",
                (int(time.time()), email.lower()),
            )
            return cur.rowcount
    except Exception as e:
        _log_err("revoke_api_keys_for_email_failed", e)
        _drop_writer_conn()
        return 0


def touch_api_key_last_used(key_id):
    """Best-effort update of last_used_at. Silently no-ops on failure —
    we don't want a stale-writer error to 500 a successful API request."""
    if not pg_available():
        return
    try:
        conn = _get_writer_conn()
        if conn is None:
            return
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE api_keys SET last_used_at = %s WHERE id = %s",
                (int(time.time()), key_id),
            )
    except Exception as e:
        _log_err("touch_api_key_last_used_failed", e)
        _drop_writer_conn()


def increment_api_request_counter(key_id):
    """Atomically increment the (key_id, current_hour_bucket) counter and
    return the new count. On PG failure returns None so the caller can
    fail-open with a warning header (better than 500ing everyone if Neon
    hiccups). The counter is authoritative across Gunicorn workers."""
    if not pg_available():
        return None
    now = int(time.time())
    bucket = now // 3600
    try:
        conn = _get_writer_conn()
        if conn is None:
            return None
        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO api_request_counters
                     (key_id, hour_bucket, request_count)
                   VALUES (%s, %s, 1)
                   ON CONFLICT (key_id, hour_bucket)
                   DO UPDATE SET request_count =
                     api_request_counters.request_count + 1
                   RETURNING request_count""",
                (key_id, bucket),
            )
            return int(cur.fetchone()[0])
    except Exception as e:
        _log_err("increment_api_request_counter_failed", e)
        _drop_writer_conn()
        return None


# ─────────────────────────────────────────────────────────────────────────
# cold_storage_snapshot + escrow_supply_snapshot
#
# Wired 2026-09-03. Mac-side walkers (cold_storage_walker.py +
# escrow_supply_walker.py) upsert here every 15 min via LAN rippled;
# /cold-storage route on Render reads from these tables instead of
# making 21 live account_info + 19 account_objects RPC calls per render.
# Kills ~214/hr + ~52/hr walker_node_fallback churn to public XRPL.
# Staleness handled by the route (SOURCING_STALE_CACHE banner if oldest
# fetched_at > threshold).
# ─────────────────────────────────────────────────────────────────────────

def replace_cold_storage_snapshot(rows):
    """Replace-on-write full refresh of cold_storage_snapshot. `rows` is
    a list of dicts with keys: address (PK), balance_xrp (float), sequence
    (int|None), owner_count (int|None), ledger_index (int), fetch_ok (bool).

    Wraps in one transaction so a partial failure leaves the previous
    snapshot intact. Returns True on success, False on any DB error —
    walker treats False as soft-fail and walker_health_end records it.
    """
    if not pg_available():
        return False
    if not rows:
        return False
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM cold_storage_snapshot")
                for r in rows:
                    cur.execute(
                        "INSERT INTO cold_storage_snapshot "
                        "  (address, balance_xrp, sequence, owner_count, "
                        "   ledger_index, fetched_at, fetch_ok) "
                        "VALUES (%s, %s, %s, %s, %s, NOW(), %s)",
                        (
                            r["address"],
                            r["balance_xrp"],
                            r.get("sequence"),
                            r.get("owner_count"),
                            r["ledger_index"],
                            bool(r.get("fetch_ok", True)),
                        ),
                    )
            conn.commit()
        return True
    except Exception as e:
        _log_err_and_raise("replace_cold_storage_snapshot_failed", e)


def read_cold_storage_snapshot():
    """Read all cold_storage_snapshot rows. Returns dict:
        {"rows": [...], "fetched_at": datetime|None, "age_seconds": int|None}
    Empty rows + None on PG unavailable / table empty — caller renders
    "no data yet" state + SOURCING_STALE_CACHE (or similar) banner.
    age_seconds is computed from the OLDEST fetched_at across rows
    (worst-case freshness for the batch)."""
    if not pg_available():
        return {"rows": [], "fetched_at": None, "age_seconds": None}
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT address, balance_xrp, sequence, owner_count, "
                    "       ledger_index, fetched_at, fetch_ok "
                    "  FROM cold_storage_snapshot "
                    " ORDER BY balance_xrp DESC NULLS LAST"
                )
                cols = [d.name for d in cur.description]
                raw = [dict(zip(cols, r)) for r in cur.fetchall()]
    except Exception as e:
        _log_err("read_cold_storage_snapshot_failed", e)
        return {"rows": [], "fetched_at": None, "age_seconds": None}
    if not raw:
        return {"rows": [], "fetched_at": None, "age_seconds": None}
    oldest = min(r["fetched_at"] for r in raw)
    age = (datetime.datetime.now(datetime.timezone.utc) - oldest).total_seconds()
    return {"rows": raw, "fetched_at": oldest, "age_seconds": int(age)}


def replace_token_issuer_flags_snapshot(rows):
    """Replace-on-write full refresh of token_issuer_flags_snapshot. `rows`
    is a list of dicts with keys: issuer (PK), flags (int), transfer_rate
    (int|None), regular_key (str|None), has_signer_list (bool), domain_hex
    (str|None), ledger_index (int), fetch_ok (bool).

    One transaction so a partial failure leaves the previous snapshot
    intact. Raises via _log_err_and_raise on any DB error — walker treats
    the exception as soft-fail via its own try/except in main().
    """
    if not pg_available():
        raise WriterConnUnavailable(
            "replace_token_issuer_flags_snapshot: pg_available()=False"
        )
    if not rows:
        return False
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM token_issuer_flags_snapshot")
                for r in rows:
                    cur.execute(
                        "INSERT INTO token_issuer_flags_snapshot "
                        "  (issuer, flags, transfer_rate, regular_key, "
                        "   has_signer_list, domain_hex, ledger_index, "
                        "   fetched_at, fetch_ok) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, NOW(), %s)",
                        (
                            r["issuer"],
                            int(r.get("flags") or 0),
                            r.get("transfer_rate"),
                            r.get("regular_key"),
                            bool(r.get("has_signer_list", False)),
                            r.get("domain_hex"),
                            int(r.get("ledger_index") or 0),
                            bool(r.get("fetch_ok", True)),
                        ),
                    )
            conn.commit()
        return True
    except Exception as e:
        _log_err_and_raise("replace_token_issuer_flags_snapshot_failed", e)


def read_token_issuer_flags(issuer):
    """Read one issuer's flags row. Returns dict or None if absent / PG
    unavailable / read error. Caller uses age_seconds to decide
    stale-cache vs sovereign; missing row = None = treat as stale-cache
    (data not yet populated by walker)."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT issuer, flags, transfer_rate, regular_key, "
                    "       has_signer_list, domain_hex, ledger_index, "
                    "       fetched_at, fetch_ok "
                    "  FROM token_issuer_flags_snapshot "
                    " WHERE issuer = %s",
                    (issuer,),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                cols = [d.name for d in cur.description]
                r = dict(zip(cols, row))
    except Exception as e:
        _log_err("read_token_issuer_flags_failed", e)
        return None
    age = (
        datetime.datetime.now(datetime.timezone.utc) - r["fetched_at"]
    ).total_seconds()
    r["age_seconds"] = int(age)
    return r


def upsert_token_category_inferred(rows):
    """Upsert-in-place for token_category_inferred (source='toml' entries).
    `rows` = list of dicts with currency_hex, issuer, currency_display,
    category, source_url. Existing (currency_hex, issuer, 'toml') keys
    get their category/source_url refreshed; new pairs inserted. Never
    deletes — toml disappearance is silence, not evidence of absence."""
    if not pg_available():
        return False
    if not rows:
        return True
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                for r in rows:
                    cur.execute(
                        "INSERT INTO token_category_inferred "
                        "  (currency_hex, issuer, currency_display, "
                        "   category, source, source_url, fetched_at) "
                        "VALUES (%s, %s, %s, %s, %s, %s, NOW()) "
                        "ON CONFLICT (currency_hex, issuer, source) DO UPDATE "
                        "  SET currency_display = EXCLUDED.currency_display, "
                        "      category = EXCLUDED.category, "
                        "      source_url = EXCLUDED.source_url, "
                        "      fetched_at = NOW()",
                        (
                            r["currency_hex"], r["issuer"],
                            r.get("currency_display"),
                            r.get("category"),
                            r.get("source", "toml"),
                            r.get("source_url"),
                        ),
                    )
            conn.commit()
        return True
    except Exception as e:
        _log_err_and_raise("upsert_token_category_inferred_failed", e)


def read_token_category_inferred_map():
    """Return {(currency_hex, issuer): {"category", "source", "source_url",
    "currency_display", "fetched_at"}} across all rows. Used by /tokens'
    label_lookup merge. Empty dict on PG unavailable / error (fail-open —
    inferred layer is additive, never required for basic render)."""
    if not pg_available():
        return {}
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT currency_hex, issuer, currency_display, "
                    "       category, source, source_url, fetched_at "
                    "  FROM token_category_inferred"
                )
                return {
                    (r[0], r[1]): {
                        "currency_display": r[2],
                        "category": r[3],
                        "source": r[4],
                        "source_url": r[5],
                        "fetched_at": r[6],
                    }
                    for r in cur.fetchall()
                }
    except Exception as e:
        _log_err("read_token_category_inferred_failed", e)
        return {}


def read_token_toml_fetch_due(cache_hours=24):
    """Return list of issuers whose toml is DUE for fetch: never fetched
    OR last_fetch_at older than cache_hours ago. Walker filters this
    against its cohort to avoid re-fetching a healthy toml every cycle."""
    if not pg_available():
        return set()
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT issuer FROM token_toml_fetch_log "
                    " WHERE last_fetch_at > NOW() - (%s || ' hours')::INTERVAL",
                    [str(int(cache_hours))],
                )
                fresh = {r[0] for r in cur.fetchall()}
        return fresh  # caller inverts: due = cohort - fresh
    except Exception as e:
        _log_err("read_token_toml_fetch_due_failed", e)
        return set()


def upsert_token_toml_fetch_log(issuer, domain, status, error=None):
    """Record a fetch attempt (success or failure). Cadence gate for the
    walker's 24h fetch-cache-per-issuer rule."""
    if not pg_available():
        return False
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO token_toml_fetch_log "
                    "  (issuer, domain, last_fetch_at, last_status, last_error) "
                    "VALUES (%s, %s, NOW(), %s, %s) "
                    "ON CONFLICT (issuer) DO UPDATE "
                    "  SET domain = EXCLUDED.domain, "
                    "      last_fetch_at = NOW(), "
                    "      last_status = EXCLUDED.last_status, "
                    "      last_error = EXCLUDED.last_error",
                    (issuer, domain, status, error),
                )
            conn.commit()
        return True
    except Exception as e:
        _log_err("upsert_token_toml_fetch_log_failed", e)
        return False


def read_token_volume_issuers():
    """Enumerate DISTINCT issuers with any token_volume row. Returns list
    of str (r-addresses). Walker input — one AccountInfo per issuer.
    Returns [] on PG unavailable / read error (walker treats empty as
    "no cohort to fetch," logs a soft-fail message)."""
    if not pg_available():
        return []
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT DISTINCT issuer FROM token_volume "
                    " WHERE issuer IS NOT NULL AND issuer <> ''"
                )
                return [r[0] for r in cur.fetchall()]
    except Exception as e:
        _log_err("read_token_volume_issuers_failed", e)
        return []


def upsert_escrow_supply_snapshot(total_xrp, object_count, accounts_scanned,
                                  accounts_total, ledger_index):
    """Upsert the singleton escrow_supply_snapshot row (id=1). Returns
    True on success, False on DB error."""
    if not pg_available():
        return False
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO escrow_supply_snapshot "
                    "  (id, total_xrp, object_count, accounts_scanned, "
                    "   accounts_total, ledger_index, fetched_at) "
                    "VALUES (1, %s, %s, %s, %s, %s, NOW()) "
                    "ON CONFLICT (id) DO UPDATE SET "
                    "  total_xrp = EXCLUDED.total_xrp, "
                    "  object_count = EXCLUDED.object_count, "
                    "  accounts_scanned = EXCLUDED.accounts_scanned, "
                    "  accounts_total = EXCLUDED.accounts_total, "
                    "  ledger_index = EXCLUDED.ledger_index, "
                    "  fetched_at = EXCLUDED.fetched_at",
                    (total_xrp, object_count, accounts_scanned,
                     accounts_total, ledger_index),
                )
            conn.commit()
        return True
    except Exception as e:
        _log_err("upsert_escrow_supply_snapshot_failed", e)
        return False


def _read_escrow_side_from_supply_block(cur):
    """Ripple-cohort escrow totals from xrp_supply_block (escrow_ripple_*),
    shaped like a legacy escrow_supply_snapshot row:
      (total_xrp, object_count, accounts_scanned, accounts_total,
       ledger_index, fetched_at)
    accounts_scanned/total = the cold_storage_snapshot account set (the
    same Ripple monthly-release cohort the supply walker aggregates).
    None when the block has no escrow side yet."""
    cur.execute(
        "SELECT escrow_ripple_total_xrp, escrow_ripple_object_count, "
        "       escrow_ledger_index, escrow_fetched_at_utc "
        "  FROM xrp_supply_block WHERE singleton_key = '1'"
    )
    b = cur.fetchone()
    if not b or b[3] is None or b[0] is None:
        return None
    cur.execute(
        "SELECT count(*) FILTER (WHERE fetch_ok), count(*) FROM cold_storage_snapshot"
    )
    a = cur.fetchone() or (0, 0)
    return (b[0], b[1] or 0, int(a[0] or 0), int(a[1] or 0), b[2] or 0, b[3])


def read_escrow_supply_snapshot():
    """Read the singleton escrow-supply figures (supply block first, legacy
    escrow_supply_snapshot table as fallback). Returns dict:
        {"total_xrp": ..., "object_count": ..., "accounts_scanned": ...,
         "accounts_total": ..., "ledger_index": ..., "fetched_at": ...,
         "age_seconds": int}
    or all-None dict when unavailable/empty."""
    empty = {"total_xrp": None, "object_count": None, "accounts_scanned": None,
             "accounts_total": None, "ledger_index": None, "fetched_at": None,
             "age_seconds": None}
    if not pg_available():
        return empty
    # 2026-09-26: the escrow_supply_snapshot table's only writer
    # (escrow_supply_walker) was retired 2026-09-25 as redundant with the
    # supply block — but this reader was never repointed, so /cold-storage's
    # "XRP locked" block went stale at 2026-09-24 21:21Z and the page wore
    # the "walker refresh delayed" banner for ~2 days. Source of truth now:
    # xrp_supply_block's escrow_ripple_* side (supply_escrow_walker, 15 min,
    # same Ripple monthly-release cohort — 31.7B XRP / 100 objects matched
    # the last legacy row exactly). Legacy table only as a fallback when
    # the block has no escrow side yet.
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                row = _read_escrow_side_from_supply_block(cur)
                if row is None:
                    cur.execute(
                        "SELECT total_xrp, object_count, accounts_scanned, "
                        "       accounts_total, ledger_index, fetched_at "
                        "  FROM escrow_supply_snapshot WHERE id = 1"
                    )
                    row = cur.fetchone()
    except Exception as e:
        _log_err("read_escrow_supply_snapshot_failed", e)
        return empty
    if not row:
        return empty
    fetched_at = row[5]
    age = int((datetime.datetime.now(datetime.timezone.utc) - fetched_at).total_seconds())
    return {
        "total_xrp": float(row[0]),
        "object_count": int(row[1]),
        "accounts_scanned": int(row[2]),
        "accounts_total": int(row[3]),
        "ledger_index": int(row[4]),
        "fetched_at": fetched_at,
        "age_seconds": age,
    }


# ─────────────────────────────────────────────────────────────────────
# Billing-pause audit trail (Option B, 2026-09-02 / re-transmitted 2026-09-06)
# ─────────────────────────────────────────────────────────────────────

def write_unbilled_call(*, endpoint, request_id, sourcing, billing_reason,
                        client_identifier=None, canonical_hash, response_bytes):
    """Append one row to unbilled_calls — the legal audit trail for a
    paid call that was SERVED but NOT METERED under the billing-pause
    rule. Idempotent via UNIQUE (request_id): a client retrying the
    same request doesn't double-log; the second INSERT is a no-op via
    ON CONFLICT DO NOTHING.

    Called from x402_rails.py::apply_billing_pause. Never called on the
    free path — the symmetry rule surfaces the sourcing field on free
    responses, but only paid calls create audit rows.

    Returns True on write (or on idempotent duplicate — the caller can
    treat both the same). Returns False when PG is unavailable (dev
    box); the middleware should still return the paused response with
    billed:false so the client sees the disclosure even without an
    audit row. See the spec for the fence: dev-box PG-unavailable is
    NOT a production concern (a production call always lands with PG
    reachable OR fails before reaching this hook)."""
    if not pg_available():
        return False
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO unbilled_calls "
                    "  (endpoint, request_id, sourcing, billing_reason, "
                    "   client_identifier, canonical_hash, response_bytes) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s) "
                    "ON CONFLICT (request_id) DO NOTHING",
                    (
                        endpoint, request_id, sourcing, billing_reason,
                        client_identifier, canonical_hash, int(response_bytes),
                    ),
                )
            conn.commit()
        return True
    except Exception as e:
        # This path is the exception to fail-loud: an audit-write
        # failure MUST NOT block the customer response. Log via
        # _log_err (non-raising) so the response completes. If we can't
        # write the audit row, the caller has already been served — a
        # missed audit is a defect worth investigating, not a reason to
        # break the customer's request. Compare to the fail-loud write
        # helpers (write_signed_snapshot etc.) which BLOCK the walker;
        # this is a request-path helper where blocking harms the user.
        _log_err("write_unbilled_call_failed", e)
        return False


# ---------------------------------------------------------------------------
# geoip_db_blob — our own copy of GeoLite2-City.mmdb (2026-09-26 incident:
# MaxMind's 30-per-24h GeoLite download limit). Readers: geoip_state.py
# (Render boot + Mac walkers). Writer: geoip_db_refresh_walker (weekly) and
# geoip_state after a successful direct download (seed).
# ---------------------------------------------------------------------------

def read_geoip_db_blob_meta(edition="GeoLite2-City"):
    """(fetched_at, sha256, size_bytes) without pulling the ~30 MB blob, or
    None when absent/PG unavailable."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT fetched_at, sha256, size_bytes FROM geoip_db_blob WHERE edition = %s",
                    (edition,),
                )
                row = cur.fetchone()
                return (row[0], row[1], int(row[2])) if row else None
    except Exception as e:
        _log_err("read_geoip_db_blob_meta_failed", e)
        return None


def read_geoip_db_blob(edition="GeoLite2-City"):
    """(gz_bytes, fetched_at, sha256) or None."""
    if not pg_available():
        return None
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT blob_gz, fetched_at, sha256 FROM geoip_db_blob WHERE edition = %s",
                    (edition,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                return (bytes(row[0]), row[1], row[2])
    except Exception as e:
        _log_err("read_geoip_db_blob_failed", e)
        return None


def write_geoip_db_blob(edition, gz_bytes, sha256, source, fetched_at=None):
    """UPSERT the store row. Returns True on success; logs and returns
    False on failure (never raises — callers are fail-open boot paths)."""
    if not pg_available():
        return False
    try:
        with pg_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO geoip_db_blob (edition, fetched_at, sha256, size_bytes, source, blob_gz)
                    VALUES (%s, COALESCE(%s, NOW()), %s, %s, %s, %s)
                    ON CONFLICT (edition) DO UPDATE SET
                        fetched_at = EXCLUDED.fetched_at,
                        sha256     = EXCLUDED.sha256,
                        size_bytes = EXCLUDED.size_bytes,
                        source     = EXCLUDED.source,
                        blob_gz    = EXCLUDED.blob_gz
                    """,
                    (edition, fetched_at, sha256, len(gz_bytes), source, gz_bytes),
                )
            conn.commit()
        return True
    except Exception as e:
        _log_err("write_geoip_db_blob_failed", e)
        return False


