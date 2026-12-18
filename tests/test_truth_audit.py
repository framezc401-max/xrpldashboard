"""Truth Audit Phase 1: declarations + pure R1-R7 rule engine.

Synthetic histories only — no DB, no network. Each rule gets a firing
case (the design doc's founding incident shape) and a quiet case.
"""

import datetime

import truth_audit as ta

UTC = datetime.timezone.utc
T0 = datetime.datetime(2026, 7, 1, tzinfo=UTC)


def obs(values, start=T0, step=datetime.timedelta(days=1)):
    return [(start + i * step, v) for i, v in enumerate(values)]


def decl(metric):
    d = ta.declaration(metric)
    assert d is not None, metric
    return d


# ── Declarations ─────────────────────────────────────────────────────────
def test_inventory_declared_with_valid_behaviours_and_rules():
    assert len(ta.METRIC_DECLARATIONS) >= 40
    for d in ta.METRIC_DECLARATIONS.values():
        assert d.behaviour in ta.BEHAVIOURS
        assert set(d.rules) <= {"R1", "R2", "R3", "R4", "R5", "R6", "R7"}


def test_every_rule_is_declared_somewhere():
    used = {r for d in ta.METRIC_DECLARATIONS.values() for r in d.rules}
    assert used == {"R1", "R2", "R3", "R4", "R5", "R6", "R7"}


# ── R1 ───────────────────────────────────────────────────────────────────
def test_r1_fires_flat_after_activity():
    d = decl("xrp_usd_price")
    alarms = ta.evaluate_metric(d, obs([1.0, 1.1, 1.2, 1.2, 1.2, 1.2, 1.2, 1.2]))
    assert [a["rule"] for a in alarms] == ["R1_flat_when_should_wiggle"]


def test_r1_quiet_while_wiggling():
    d = decl("xrp_usd_price")
    assert ta.evaluate_metric(d, obs([1.0, 1.1, 1.2, 1.1, 1.3])) == []


# ── R2 ───────────────────────────────────────────────────────────────────
def test_r2_fires_zero_with_large_denominator():
    d = decl("rlusd_xrpl_net_change_24h")
    alarms = ta.evaluate_metric(
        d, obs([5000, -3000, 0], start=T0),
        denominator=500_000_000, today_utc=datetime.date(2026, 7, 10))
    assert [a["rule"] for a in alarms] == ["R2_zero_with_large_denominator"]


def test_r2_quiet_when_denominator_small():
    d = decl("rlusd_xrpl_net_change_24h")
    assert ta.evaluate_metric(
        d, obs([5000, 0]), denominator=100,
        today_utc=datetime.date(2026, 7, 10)) == []


# ── R3 ───────────────────────────────────────────────────────────────────
def test_r3_fires_frozen_longer_than_window():
    d = decl("recent_whale_event_count")  # 24h window
    hourly = obs([7] * 30, step=datetime.timedelta(hours=1))
    alarms = ta.evaluate_metric(d, hourly)
    assert "R3_frozen_across_cycles" in [a["rule"] for a in alarms]


def test_r3_quiet_inside_window():
    d = decl("recent_whale_event_count")
    hourly = obs([7] * 10, step=datetime.timedelta(hours=1))
    rules = [a["rule"] for a in ta.evaluate_metric(d, hourly)]
    assert "R3_frozen_across_cycles" not in rules


# ── R4 ───────────────────────────────────────────────────────────────────
def test_r4_fires_on_decrease():
    d = decl("analytics_alltime_human_views")
    alarms = ta.evaluate_metric(d, obs([1000, 1100, 1050]))
    assert [a["rule"] for a in alarms] == ["R4_monotonic_violated"]


def test_r4_accepted_drop_budget():
    d = decl("analytics_alltime_human_views")
    assert ta.evaluate_metric(d, obs([1000, 990]), accepted_drop=20) == []


# ── R5 ───────────────────────────────────────────────────────────────────
def test_r5_fires_discontinuity_without_cause():
    d = decl("amm_tvl_total")  # 20% threshold
    alarms = ta.evaluate_metric(
        d, obs([100, 150]), today_utc=datetime.date(2026, 7, 10))
    assert [a["rule"] for a in alarms] == ["R5_discontinuity_without_cause"]


def test_r5_quiet_with_logged_cause():
    d = decl("amm_tvl_total")
    assert ta.evaluate_metric(
        d, obs([100, 150]), logged_cause=True,
        today_utc=datetime.date(2026, 7, 10)) == []


# ── R6 ───────────────────────────────────────────────────────────────────
def test_r6_fires_below_bound():
    d = decl("whale_displayed_event_amount")  # tier threshold 100K
    alarms = ta.evaluate_metric(d, obs([150000, 0]))
    assert [a["rule"] for a in alarms] == ["R6_out_of_declared_bounds"]


def test_r6_fires_above_bound_and_quiet_inside():
    d = decl("lending_utilization")
    assert ta.evaluate_metric(d, obs([50, 101]))
    assert ta.evaluate_metric(d, obs([50, 99])) == []


# ── R7 ───────────────────────────────────────────────────────────────────
def test_r7_fires_duplicate_label():
    d = decl("named_account_labels")
    alarms = ta.evaluate_metric(
        d, [], labels={"rAAA": "reaper.financial",
                       "rBBB": "reaper.financial", "rCCC": "other"})
    assert [a["rule"] for a in alarms] == ["R7_duplicate_label"]


def test_r7_quiet_unique_labels():
    d = decl("named_account_labels")
    assert ta.evaluate_metric(d, [], labels={"rAAA": "a", "rBBB": "b"}) == []


# ── Finalized-window rule ────────────────────────────────────────────────
def test_finalized_only_drops_today():
    today = datetime.date(2026, 7, 3)
    kept = ta.finalized_only(obs([1, 2, 3]), today_utc=today)
    assert [v for _ts, v in kept] == [1, 2]


def test_daily_rule_ignores_partial_today():
    # R2 would fire on today's partial zero; finalized yesterday was real.
    d = decl("rlusd_xrpl_net_change_24h")
    alarms = ta.evaluate_metric(
        d, obs([5000, 4000, 0]), denominator=500_000_000,
        today_utc=datetime.date(2026, 7, 3))
    assert alarms == []


# ── Bug check Dec 18, 2026 ───────────────────────────────────────────────
def test_nan_latest_alarms_even_without_r6_declared():
    # total_xrp_accounts declares R4/R5 only; NaN comparisons are all
    # False, so it used to pass every rule silently.
    d = decl("total_xrp_accounts")
    assert "R6" not in d.rules
    alarms = ta.evaluate_metric(d, obs([100.0, float("nan")]))
    assert [a["rule"] for a in alarms] == ["R6_out_of_declared_bounds"]


def test_inf_latest_alarms_via_r6_without_double_fire():
    d = decl("xrp_usd_price")
    alarms = ta.evaluate_metric(d, obs([1.0, float("inf")]))
    assert [a["rule"] for a in alarms] == ["R6_out_of_declared_bounds"]


def test_undeclared_walker_count_decrease_does_not_alarm():
    # Count shrinking toward 0 is the healthy direction; R4 (alarm on
    # decrease) was declared backwards for this metric.
    d = decl("undeclared_walker_count")
    assert ta.evaluate_metric(d, obs([3, 2, 1])) == []
