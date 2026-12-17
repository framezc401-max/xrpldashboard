-- Truth Audit Phase 1: per-cycle metric observations.
--
-- metric_cycle_history is the cycle-tracking storage from
-- docs/TRUTH_AUDIT_DESIGN.md (Layer 2): one row per metric per walker
-- cycle, so R1 (flat-when-should-wiggle) and R3 (frozen-across-cycles)
-- can evaluate previous N values instead of only the latest watermark.
-- Append-only. Idempotent: CREATE IF NOT EXISTS, safe to re-run.

CREATE TABLE IF NOT EXISTS metric_cycle_history (
    id          BIGSERIAL PRIMARY KEY,
    metric      TEXT        NOT NULL,
    value       NUMERIC,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS metric_cycle_history_metric_idx
    ON metric_cycle_history (metric, observed_at DESC);
