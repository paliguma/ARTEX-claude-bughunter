-- Documentation review job kinds for Model Routing: doc_extract (per-document
-- extraction), doc_classify (document classification), diagram_vision (visual
-- reading of a rendered diagram) and architecture_review (cross-document
-- STRIDE / ASVS review). Only the CHECK constraint of llm_job_routes changes;
-- a missing route still means "the global active profile, remote disabled".
--
-- Rollback (see docs/security-architecture-review.pl.md): delete the routes of
-- the four kinds, restore the previous constraint, delete version 4 from
-- fork_schema_migrations.

DELETE FROM llm_job_routes WHERE job_kind NOT IN (
    'parse','normalize','dedup','summarize','evidence_analysis','report_review','report_qa',
    'doc_extract','doc_classify','diagram_vision','architecture_review');
ALTER TABLE llm_job_routes DROP CONSTRAINT IF EXISTS llm_job_routes_kind;
ALTER TABLE llm_job_routes ADD CONSTRAINT llm_job_routes_kind CHECK (job_kind IN (
    'parse','normalize','dedup','summarize','evidence_analysis','report_review','report_qa',
    'doc_extract','doc_classify','diagram_vision','architecture_review'));
