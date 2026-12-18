"""Truth Audit Layer 2 declarations and pure rule engine (Phase 1).

Implements the metric inventory and rules R1-R7 from
docs/TRUTH_AUDIT_DESIGN.md as data + pure functions, so the rules can be
unit-tested against synthetic histories without a database.
answer_plausibility_walker.py owns the live reads/writes; this module
owns *what each displayed number is declared to do* and *when observed
behaviour deviates from that declaration*.

Alarm dicts use the design doc's named-failure shape:
    metric, rule, observed, expected_behavior,
    consecutive_cycles, last_change_at, note
"""

from __future__ import annotations

import datetime
import math
from dataclasses import dataclass

# ── Behaviour taxonomy (design doc, Layer 2) ─────────────────────────────
CONTINUOUS_WIGGLE = "CONTINUOUS_WIGGLE"
DAILY_WIGGLE = "DAILY_WIGGLE"
STEP_CHANGE = "STEP_CHANGE"
MONOTONIC_GROW = "MONOTONIC_GROW"
LEGITIMATELY_FLAT = "LEGITIMATELY_FLAT"
BOUNDED = "BOUNDED"
BINARY = "BINARY"

BEHAVIOURS = frozenset({
    CONTINUOUS_WIGGLE, DAILY_WIGGLE, STEP_CHANGE, MONOTONIC_GROW,
    LEGITIMATELY_FLAT, BOUNDED, BINARY,
})

# Rules that operate on the last finalized window (yesterday-UTC and
# earlier), never the in-flight partial day — design doc finalized-window
# rule. R3 is exempt: same-day stoppage is its jurisdiction.
FINALIZED_WINDOW_BEHAVIOURS = frozenset({DAILY_WIGGLE, STEP_CHANGE})


@dataclass(frozen=True)
class MetricDeclaration:
    metric: str
    page: str
    behaviour: str
    rules: tuple = ()
    lower: float | None = None          # R6 lower bound (inclusive)
    upper: float | None = None          # R6 upper bound (inclusive)
    flat_cycles: int = 5                # R1 identical-read threshold
    window_seconds: int | None = None   # R3 time-windowed span
    discontinuity_pct: float | None = None  # R5 one-cycle % move
    denominator_metric: str | None = None   # R2 companion metric
    denominator_min: float | None = None    # R2 denominator must exceed
    zero_floor: float = 0.0             # R2 |value| below this is "zero"
    note: str = ""


def _d(metric, page, behaviour, rules, **kw):
    return MetricDeclaration(metric, page, behaviour, tuple(rules), **kw)


# ── Metric inventory (design doc, exhaustive table) ──────────────────────
_DECLARATIONS = [
    # Homepage (/)
    _d("xrp_usd_price", "/", CONTINUOUS_WIGGLE, ["R1", "R6"], lower=0),
    _d("total_xrp_accounts", "/", MONOTONIC_GROW, ["R4", "R5"],
       discontinuity_pct=1.0, note="~1-2k/day normal; >5k/day anomalous"),
    _d("recent_whale_event_count", "/", CONTINUOUS_WIGGLE, ["R1", "R3"],
       window_seconds=86400),
    _d("rlusd_eth_supply", "/", STEP_CHANGE, ["R1", "R5"]),
    _d("rlusd_xrpl_supply", "/", STEP_CHANGE, ["R1", "R5"]),
    _d("amm_tvl_total", "/", DAILY_WIGGLE, ["R1", "R5"],
       discontinuity_pct=20.0),
    _d("nft_collection_count_home", "/", MONOTONIC_GROW, ["R4"]),
    # /whales
    _d("whale_event_count_by_type", "/whales", CONTINUOUS_WIGGLE,
       ["R1", "R3"], window_seconds=86400,
       note="any type flat 6h+ while others active = filter bug"),
    _d("whale_displayed_event_amount", "/whales", BOUNDED, ["R6"],
       lower=100000, note="displayed events satisfy tier threshold"),
    _d("named_account_labels", "/whales", LEGITIMATELY_FLAT, ["R7"]),
    # /rlusd
    _d("rlusd_eth_net_change_24h", "/rlusd", DAILY_WIGGLE, ["R2", "R3"],
       window_seconds=86400, denominator_metric="rlusd_eth_supply",
       denominator_min=10_000_000, zero_floor=1),
    _d("rlusd_xrpl_net_change_24h", "/rlusd", DAILY_WIGGLE, ["R2", "R3"],
       window_seconds=86400, denominator_metric="rlusd_xrpl_supply",
       denominator_min=10_000_000, zero_floor=1),
    # /tokens
    _d("token_trade_count_24h", "/tokens", DAILY_WIGGLE, ["R1", "R3"],
       window_seconds=86400, note="0 ok dormant; ALL=0 impossible"),
    _d("token_price", "/tokens", CONTINUOUS_WIGGLE, ["R1", "R6"], lower=0),
    # /pools
    _d("pool_tvl", "/pools", DAILY_WIGGLE, ["R1", "R5", "R6"],
       lower=0, discontinuity_pct=50.0),
    _d("pool_composition_ratio", "/pools", DAILY_WIGGLE, ["R6"],
       lower=0, upper=100),
    _d("pool_fee_tier", "/pools", LEGITIMATELY_FLAT, []),
    # /coverage
    _d("defined_tx_types_fraction", "/coverage", MONOTONIC_GROW,
       ["R4", "R6"], lower=0, upper=1),
    _d("undeclared_walker_count", "/coverage", MONOTONIC_GROW, [],
       note="grows toward 0; any increase = new walker, no declaration; "
            "R4 would alarm on the decrease, so the walker checks "
            "increase itself (_evaluate_undeclared_walkers)"),
    _d("stale_walker_count", "/coverage", DAILY_WIGGLE, ["R6"], lower=0),
    _d("honest_partial_count", "/coverage", LEGITIMATELY_FLAT, []),
    # /analytics
    _d("analytics_human_count_now", "/analytics", CONTINUOUS_WIGGLE,
       ["R1", "R6"], lower=0),
    _d("analytics_human_count_last_hour", "/analytics", DAILY_WIGGLE,
       ["R3", "R6"], lower=0, window_seconds=3600),
    _d("analytics_alltime_human_views", "/analytics", MONOTONIC_GROW, ["R4"]),
    _d("analytics_alltime_human_uniques", "/analytics", MONOTONIC_GROW, ["R4"]),
    _d("analytics_bot_probe_count", "/analytics", DAILY_WIGGLE, ["R6"],
       lower=0),
    _d("analytics_burst_cohort_rows", "/analytics", MONOTONIC_GROW, ["R4"]),
    # /amendments
    _d("amendment_total_count", "/amendments", MONOTONIC_GROW, ["R4"]),
    _d("amendment_active_count", "/amendments", MONOTONIC_GROW, ["R4"]),
    _d("amendment_in_vote_count", "/amendments", DAILY_WIGGLE, ["R6"],
       lower=0),
    # /nfts
    _d("nft_collection_count", "/nfts", MONOTONIC_GROW, ["R4"]),
    _d("nft_floor_price", "/nfts", DAILY_WIGGLE, ["R6"], lower=0),
    _d("nft_churn_indicator", "/nfts", DAILY_WIGGLE, ["R6"], lower=0),
    _d("nft_count_per_collection", "/nfts", MONOTONIC_GROW, ["R4"]),
    # /network
    _d("validator_count", "/network", LEGITIMATELY_FLAT, ["R5"],
       discontinuity_pct=20.0),
    _d("unl_size", "/network", LEGITIMATELY_FLAT, []),
    _d("validator_geographic_distribution", "/network", LEGITIMATELY_FLAT, []),
    # /lending
    _d("lending_interest_rate", "/lending", BOUNDED, ["R6"],
       lower=0, upper=200),
    _d("lending_tvl_per_pool", "/lending", DAILY_WIGGLE, ["R6"], lower=0),
    _d("lending_utilization", "/lending", BOUNDED, ["R6"],
       lower=0, upper=100),
    # /rwa
    _d("rwa_issuer_aum", "/rwa", DAILY_WIGGLE, ["R2", "R6"], lower=0,
       zero_floor=0.005,
       note="active-credential issuer at $0.00 = R2 candidate"),
    # /health
    _d("walker_severity", "/health", DAILY_WIGGLE, []),
    _d("walker_last_heartbeat_age", "/health", CONTINUOUS_WIGGLE, ["R6"],
       lower=0),
    # /wallet/{addr}
    _d("wallet_xrp_balance", "/wallet", CONTINUOUS_WIGGLE, ["R6"], lower=0),
    _d("wallet_reserve", "/wallet", LEGITIMATELY_FLAT, ["R6"], lower=0,
       note="always positive; changes only on amendment"),
    _d("wallet_trustline_balance", "/wallet", DAILY_WIGGLE, ["R6"], lower=0),
]

METRIC_DECLARATIONS = {d.metric: d for d in _DECLARATIONS}


def declaration(metric):
    """Return the MetricDeclaration for `metric`, or None if undeclared."""
    return METRIC_DECLARATIONS.get(metric)


# ── Finalized-window rule ────────────────────────────────────────────────
def finalized_only(observations, today_utc=None):
    """Drop observations dated today-UTC or later.

    Observations are (timestamp, value) pairs; timestamp may be a date or
    datetime. Rules over DAILY_WIGGLE / STEP_CHANGE metrics must evaluate
    only finalized windows — today's row is provisional by construction.
    """
    if today_utc is None:
        today_utc = datetime.datetime.now(datetime.timezone.utc).date()
    out = []
    for ts, value in observations:
        day = ts.date() if isinstance(ts, datetime.datetime) else ts
        if day is None or day < today_utc:
            out.append((ts, value))
    return out


def _alarm(decl, rule, observed, consecutive=None, last_change_at=None,
           note=None):
    return {
        "metric": decl.metric,
        "rule": rule,
        "observed": str(observed),
        "expected_behavior": decl.behaviour,
        "consecutive_cycles": consecutive,
        "last_change_at": last_change_at,
        "note": note,
    }


def _values(observations):
    return [v for _ts, v in observations if v is not None]


# ── R1 flat-when-should-wiggle ───────────────────────────────────────────
def rule_r1(decl, observations):
    if decl.behaviour not in (CONTINUOUS_WIGGLE, DAILY_WIGGLE, STEP_CHANGE):
        return []
    values = _values(observations)
    n = decl.flat_cycles
    if len(values) < n:
        return []
    tail = values[-n:]
    if all(v == tail[0] for v in tail):
        # A metric that has never moved in the observed window may be
        # legitimately quiet; R1 is for flat *after* activity, or for
        # CONTINUOUS metrics where identical reads are impossible.
        prior = values[:-n]
        if decl.behaviour == CONTINUOUS_WIGGLE or any(
                v != tail[0] for v in prior):
            return [_alarm(
                decl, "R1_flat_when_should_wiggle", tail[0],
                consecutive=n,
                note=f"identical across {n} consecutive reads")]
    return []


# ── R2 zero-with-large-denominator ───────────────────────────────────────
def rule_r2(decl, observations, denominator=None, prior_activity=None):
    values = _values(observations)
    if not values or denominator is None:
        return []
    latest = values[-1]
    if abs(latest) > decl.zero_floor:
        return []
    if decl.denominator_min is not None and denominator <= decl.denominator_min:
        return []
    if prior_activity is None:
        prior_activity = any(abs(v) > decl.zero_floor for v in values[:-1])
    if not prior_activity:
        return []
    return [_alarm(
        decl, "R2_zero_with_large_denominator", latest, consecutive=1,
        note=f"zero while {decl.denominator_metric or 'denominator'}="
             f"{denominator} is active")]


# ── R3 frozen-across-N-cycles ────────────────────────────────────────────
def rule_r3(decl, observations):
    """Time-windowed metric identical across a span longer than its window."""
    if not decl.window_seconds:
        return []
    obs = [(ts, v) for ts, v in observations if ts is not None and v is not None]
    if len(obs) < 2:
        return []
    latest_ts, latest_val = obs[-1]
    # Walk back while the value is frozen.
    first_frozen_ts = latest_ts
    cycles = 1
    for ts, v in reversed(obs[:-1]):
        if v != latest_val:
            break
        first_frozen_ts = ts
        cycles += 1
    span = (latest_ts - first_frozen_ts).total_seconds()
    if span > decl.window_seconds:
        return [_alarm(
            decl, "R3_frozen_across_cycles", latest_val,
            consecutive=cycles, last_change_at=first_frozen_ts,
            note=f"identical for {span:.0f}s > window "
                 f"{decl.window_seconds}s")]
    return []


# ── R4 monotonic-violated ────────────────────────────────────────────────
def rule_r4(decl, observations, accepted_drop=0):
    values = _values(observations)
    if len(values) < 2:
        return []
    prev, latest = values[-2], values[-1]
    if latest < prev - accepted_drop:
        return [_alarm(
            decl, "R4_monotonic_violated", latest, consecutive=1,
            note=f"decreased {prev} -> {latest} "
                 f"(accepted drop budget {accepted_drop})")]
    return []


# ── R5 discontinuity-without-cause ───────────────────────────────────────
def rule_r5(decl, observations, logged_cause=False):
    if decl.discontinuity_pct is None or logged_cause:
        return []
    values = _values(observations)
    if len(values) < 2 or values[-2] == 0:
        return []
    pct = abs(values[-1] - values[-2]) / abs(values[-2]) * 100
    if pct > decl.discontinuity_pct:
        return [_alarm(
            decl, "R5_discontinuity_without_cause", values[-1],
            consecutive=1,
            note=f"moved {pct:.2f}% in one cycle "
                 f"(threshold {decl.discontinuity_pct}%), no logged cause")]
    return []


# ── R6 out-of-declared-bounds ────────────────────────────────────────────
def _non_finite_alarm(decl, latest):
    """NaN/inf is out of bounds by definition. Every comparison against
    NaN is False, so without this check a NaN latest value silently
    passes R1/R2/R4/R5/R6 — a displayed NaN must alarm, never pass."""
    if isinstance(latest, float) and not math.isfinite(latest):
        return _alarm(
            decl, "R6_out_of_declared_bounds", latest, consecutive=1,
            note="latest value is not finite (NaN/inf)")
    return None


def rule_r6(decl, observations):
    values = _values(observations)
    if not values:
        return []
    latest = values[-1]
    alarm = _non_finite_alarm(decl, latest)
    if alarm is not None:
        return [alarm]
    if decl.lower is not None and latest < decl.lower:
        return [_alarm(
            decl, "R6_out_of_declared_bounds", latest, consecutive=1,
            note=f"below declared lower bound {decl.lower}")]
    if decl.upper is not None and latest > decl.upper:
        return [_alarm(
            decl, "R6_out_of_declared_bounds", latest, consecutive=1,
            note=f"above declared upper bound {decl.upper}")]
    return []


# ── R7 duplicate-label ───────────────────────────────────────────────────
def rule_r7(decl, labels):
    """labels: mapping address -> label. Same label on 2+ addresses fires."""
    if not labels:
        return []
    by_label = {}
    for address, label in labels.items():
        if label:
            by_label.setdefault(label, []).append(address)
    alarms = []
    for label, addresses in sorted(by_label.items()):
        if len(addresses) > 1:
            alarms.append(_alarm(
                decl, "R7_duplicate_label", label,
                consecutive=len(addresses),
                note=f"label on {len(addresses)} addresses: "
                     f"{', '.join(sorted(addresses))}"))
    return alarms


_RULE_FUNCS = {
    "R1": rule_r1, "R2": rule_r2, "R3": rule_r3, "R4": rule_r4,
    "R5": rule_r5, "R6": rule_r6,
}


def evaluate_metric(decl, observations, *, denominator=None,
                    prior_activity=None, accepted_drop=0,
                    logged_cause=False, labels=None, today_utc=None):
    """Evaluate every rule declared for one metric. Returns alarm dicts.

    Observations are chronological (timestamp, value) pairs. For
    DAILY_WIGGLE / STEP_CHANGE metrics the finalized-window rule is
    applied first (R3 exempt — same-day stoppage is its jurisdiction).
    """
    alarms = []
    # Non-finite latest value alarms even when R6 is not declared for
    # this metric (rule_r6 covers the declared case; avoid double-fire).
    if "R6" not in decl.rules:
        values = _values(observations)
        if values:
            alarm = _non_finite_alarm(decl, values[-1])
            if alarm is not None:
                alarms.append(alarm)
    for rule in decl.rules:
        if rule == "R7":
            alarms.extend(rule_r7(decl, labels or {}))
            continue
        obs = observations
        if decl.behaviour in FINALIZED_WINDOW_BEHAVIOURS and rule != "R3":
            obs = finalized_only(observations, today_utc=today_utc)
        fn = _RULE_FUNCS[rule]
        if rule == "R2":
            alarms.extend(fn(decl, obs, denominator=denominator,
                             prior_activity=prior_activity))
        elif rule == "R4":
            alarms.extend(fn(decl, obs, accepted_drop=accepted_drop))
        elif rule == "R5":
            alarms.extend(fn(decl, obs, logged_cause=logged_cause))
        else:
            alarms.extend(fn(decl, obs))
    return alarms
