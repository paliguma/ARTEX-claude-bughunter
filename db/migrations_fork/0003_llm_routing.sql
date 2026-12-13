-- LLM routing for offline data processing and report review, with
-- administrator-declared profile locality and task / conversation privacy
-- policies. The idempotent schema supplies the same table DDL; this migration
-- records the feature version and adds the routing columns to the usage
-- ledger and the LLM records, which schema.sql cannot reach (they are created
-- by upstream migrations that run after it). EnsureLLMRoutingColumns re-runs
-- those two ALTERs at startup.
--
-- Rollback: every object here is additive. Dropping the five tables and the
-- route_* columns restores the previous schema; see docs/llm-routing.pl.md.

CREATE TABLE IF NOT EXISTS llm_profile_locality (
    profile_id  BIGINT PRIMARY KEY REFERENCES llm_profiles(id) ON DELETE CASCADE,
    locality    TEXT NOT NULL
                CONSTRAINT llm_profile_locality_value CHECK (locality IN ('local','remote','unknown')),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS task_llm_privacy (
    task_id     BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    policy      TEXT NOT NULL
                CONSTRAINT task_llm_privacy_policy CHECK (policy IN ('local_only','remote_allowed')),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS conversation_llm_privacy (
    conversation_id BIGINT PRIMARY KEY REFERENCES conversations(id) ON DELETE CASCADE,
    policy          TEXT NOT NULL
                    CONSTRAINT conversation_llm_privacy_policy CHECK (policy IN ('local_only','remote_allowed')),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS llm_job_routes (
    job_kind     TEXT PRIMARY KEY
                 CONSTRAINT llm_job_routes_kind CHECK (job_kind IN ('parse','normalize','dedup','summarize','evidence_analysis','report_review','report_qa')),
    profile_id   BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL,
    allow_remote BOOLEAN NOT NULL DEFAULT false,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS llm_route_decisions (
    id              BIGSERIAL PRIMARY KEY,
    ts              TIMESTAMPTZ NOT NULL DEFAULT now(),
    job_kind        TEXT NOT NULL,
    outcome         TEXT NOT NULL
                    CONSTRAINT llm_route_decisions_outcome CHECK (outcome IN ('allowed','fallback','denied')),
    source          TEXT NOT NULL DEFAULT '',
    policy          TEXT NOT NULL DEFAULT '',
    reason          TEXT NOT NULL DEFAULT '',
    detail          TEXT NOT NULL DEFAULT '',
    task_id         TEXT,
    conversation_id BIGINT,
    profile_id      BIGINT,
    profile_name    TEXT,
    locality        TEXT,
    candidate_id    BIGINT,
    candidate_name  TEXT
);
CREATE INDEX IF NOT EXISTS idx_llm_route_decisions_ts ON llm_route_decisions(ts DESC);

-- The usage ledger and the records come from upstream migrations; a database
-- assembled without them (tests open partial migration sets) gets the columns
-- later from EnsureLLMRoutingColumns, which the manager runs after creating
-- both tables.
DO $$
BEGIN
    IF to_regclass('llm_usage') IS NOT NULL THEN
        ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS route_job TEXT;
        ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS route_source TEXT;
        ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS route_locality TEXT;
        ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS route_decision_id BIGINT;
        CREATE INDEX IF NOT EXISTS idx_llm_usage_route_job ON llm_usage(route_job, ts) WHERE route_job IS NOT NULL;
    END IF;
    IF to_regclass('llm_records') IS NOT NULL THEN
        ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS route_job TEXT;
        ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS route_source TEXT;
        ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS route_locality TEXT;
        ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS route_decision_id BIGINT;
    END IF;
END
$$;
