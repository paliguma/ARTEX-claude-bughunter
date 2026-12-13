package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// LLM routing storage (fork migration 0003_llm_routing.sql). The values are
// stored as plain strings; package llmroute owns their meaning and validation.

// LLMRouteTag labels one LLM call with the routing that selected its profile.
// Job is the offline job kind ("" for agent calls), Source where the profile
// came from (request, route, global, agent_binding, task_chain,
// conversation), Locality the declared locality of that profile, and
// DecisionID the llm_route_decisions row of a routed job (0 = none).
type LLMRouteTag struct {
	Job        string `json:"job,omitempty"`
	Source     string `json:"source,omitempty"`
	Locality   string `json:"locality,omitempty"`
	DecisionID int64  `json:"decision_id,omitempty"`
}

// IsZero reports an untagged call.
func (t LLMRouteTag) IsZero() bool { return t == LLMRouteTag{} }

// EnsureLLMRoutingColumns re-adds the route_* columns of llm_usage and
// llm_records. The fork migration adds them once; this keeps them present if
// either table was ever recreated by EnsureLLMUsageTable/EnsureLLMRecordsTable
// after the migration ran. Idempotent.
func (d *DB) EnsureLLMRoutingColumns() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	for _, table := range []string{"llm_usage", "llm_records"} {
		for _, col := range []string{"route_job TEXT", "route_source TEXT", "route_locality TEXT", "route_decision_id BIGINT"} {
			if _, err := tx.Exec(`ALTER TABLE ` + table + ` ADD COLUMN IF NOT EXISTS ` + col); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(`CREATE INDEX IF NOT EXISTS idx_llm_usage_route_job ON llm_usage(route_job, ts) WHERE route_job IS NOT NULL`); err != nil {
		return err
	}
	return tx.Commit()
}

// ProfileLocalities returns every declared locality by profile id. A profile
// without a row is unknown.
func (d *DB) ProfileLocalities() (map[int64]string, error) {
	rows, err := d.Query(`SELECT profile_id, locality FROM llm_profile_locality`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var l string
		if err := rows.Scan(&id, &l); err != nil {
			return nil, err
		}
		out[id] = l
	}
	return out, rows.Err()
}

// ProfileLocality returns one profile's declared locality ("unknown" without a row).
func (d *DB) ProfileLocality(id int64) (string, error) {
	var l string
	err := d.QueryRow(`SELECT locality FROM llm_profile_locality WHERE profile_id=$1`, id).Scan(&l)
	if errors.Is(err, sql.ErrNoRows) {
		return "unknown", nil
	}
	return l, err
}

// SetProfileLocality stores a profile's locality; "unknown" deletes the row.
func (d *DB) SetProfileLocality(id int64, locality string) error {
	if locality == "unknown" {
		_, err := d.Exec(`DELETE FROM llm_profile_locality WHERE profile_id=$1`, id)
		return err
	}
	res, err := d.Exec(`INSERT INTO llm_profile_locality(profile_id, locality)
SELECT id, $2 FROM llm_profiles WHERE id=$1
ON CONFLICT (profile_id) DO UPDATE SET locality=EXCLUDED.locality, updated_at=now()`, id, locality)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLLMProfileNotFound
	}
	return nil
}

// TaskLLMPrivacy returns a task's policy ("" = inherit).
func (d *DB) TaskLLMPrivacy(taskID int64) (string, error) {
	var p string
	err := d.QueryRow(`SELECT policy FROM task_llm_privacy WHERE task_id=$1`, taskID).Scan(&p)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return p, err
}

// SetTaskLLMPrivacy stores a task's policy; "" or "inherit" deletes the row.
func (d *DB) SetTaskLLMPrivacy(taskID int64, policy string) error {
	if policy == "" || policy == "inherit" {
		_, err := d.Exec(`DELETE FROM task_llm_privacy WHERE task_id=$1`, taskID)
		return err
	}
	_, err := d.Exec(`INSERT INTO task_llm_privacy(task_id, policy) VALUES ($1,$2)
ON CONFLICT (task_id) DO UPDATE SET policy=EXCLUDED.policy, updated_at=now()`, taskID, policy)
	return err
}

// ConversationLLMPrivacy returns a conversation's policy ("" = inherit).
func (d *DB) ConversationLLMPrivacy(conversationID int64) (string, error) {
	var p string
	err := d.QueryRow(`SELECT policy FROM conversation_llm_privacy WHERE conversation_id=$1`, conversationID).Scan(&p)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return p, err
}

// SetConversationLLMPrivacy stores a conversation's policy; "" or "inherit"
// deletes the row.
func (d *DB) SetConversationLLMPrivacy(conversationID int64, policy string) error {
	if policy == "" || policy == "inherit" {
		_, err := d.Exec(`DELETE FROM conversation_llm_privacy WHERE conversation_id=$1`, conversationID)
		return err
	}
	_, err := d.Exec(`INSERT INTO conversation_llm_privacy(conversation_id, policy) VALUES ($1,$2)
ON CONFLICT (conversation_id) DO UPDATE SET policy=EXCLUDED.policy, updated_at=now()`, conversationID, policy)
	return err
}

// LLMJobRoute is one stored job route.
type LLMJobRoute struct {
	Job         string `json:"job_kind"`
	ProfileID   *int64 `json:"profile_id"`
	AllowRemote bool   `json:"allow_remote"`
}

// LLMJobRoutes returns the stored routes by job kind. A kind without a row
// uses the defaults (global profile, remote off).
func (d *DB) LLMJobRoutes() (map[string]LLMJobRoute, error) {
	rows, err := d.Query(`SELECT job_kind, profile_id, allow_remote FROM llm_job_routes`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]LLMJobRoute{}
	for rows.Next() {
		var r LLMJobRoute
		var pid sql.NullInt64
		if err := rows.Scan(&r.Job, &pid, &r.AllowRemote); err != nil {
			return nil, err
		}
		if pid.Valid {
			v := pid.Int64
			r.ProfileID = &v
		}
		out[r.Job] = r
	}
	return out, rows.Err()
}

// SaveLLMJobRoutes replaces the given routes in one transaction. A profile id
// that does not exist fails the whole save.
func (d *DB) SaveLLMJobRoutes(routes []LLMJobRoute) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, r := range routes {
		var pid any
		if r.ProfileID != nil {
			pid = *r.ProfileID
		}
		if _, err := tx.Exec(`INSERT INTO llm_job_routes(job_kind, profile_id, allow_remote) VALUES ($1,$2,$3)
ON CONFLICT (job_kind) DO UPDATE SET profile_id=EXCLUDED.profile_id, allow_remote=EXCLUDED.allow_remote, updated_at=now()`,
			r.Job, pid, r.AllowRemote); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LLMRouteDecision is one audited routing decision.
type LLMRouteDecision struct {
	ID             int64     `json:"id"`
	Ts             time.Time `json:"ts"`
	Job            string    `json:"job_kind"`
	Outcome        string    `json:"outcome"`
	Source         string    `json:"source"`
	Policy         string    `json:"policy"`
	Reason         string    `json:"reason,omitempty"`
	Detail         string    `json:"detail,omitempty"`
	TaskID         string    `json:"task_id,omitempty"`
	ConversationID int64     `json:"conversation_id,omitempty"`
	ProfileID      int64     `json:"profile_id,omitempty"`
	ProfileName    string    `json:"profile_name,omitempty"`
	Locality       string    `json:"locality,omitempty"`
	CandidateID    int64     `json:"candidate_id,omitempty"`
	CandidateName  string    `json:"candidate_name,omitempty"`
}

// InsertLLMRouteDecision appends one decision and returns its id.
func (d *DB) InsertLLMRouteDecision(r *LLMRouteDecision) (int64, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO llm_route_decisions(job_kind, outcome, source, policy, reason, detail, task_id, conversation_id, profile_id, profile_name, locality, candidate_id, candidate_name)
VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,''),NULLIF($8,0),NULLIF($9,0),NULLIF($10,''),NULLIF($11,''),NULLIF($12,0),NULLIF($13,''))
RETURNING id`,
		r.Job, r.Outcome, r.Source, r.Policy, r.Reason, truncateUTF8(strings.TrimSpace(r.Detail), 1000),
		r.TaskID, r.ConversationID, r.ProfileID, r.ProfileName, r.Locality, r.CandidateID, r.CandidateName).Scan(&id)
	return id, err
}

// ListLLMRouteDecisions returns the newest decisions first (limit 1..500).
func (d *DB) ListLLMRouteDecisions(limit int) ([]LLMRouteDecision, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := d.Query(`SELECT id, ts, job_kind, outcome, source, policy, reason, detail,
    COALESCE(task_id,''), COALESCE(conversation_id,0), COALESCE(profile_id,0), COALESCE(profile_name,''),
    COALESCE(locality,''), COALESCE(candidate_id,0), COALESCE(candidate_name,'')
FROM llm_route_decisions ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LLMRouteDecision
	for rows.Next() {
		var r LLMRouteDecision
		if err := rows.Scan(&r.ID, &r.Ts, &r.Job, &r.Outcome, &r.Source, &r.Policy, &r.Reason, &r.Detail,
			&r.TaskID, &r.ConversationID, &r.ProfileID, &r.ProfileName, &r.Locality, &r.CandidateID, &r.CandidateName); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LLMRouteUsage is token spend for one (job, source, locality) group.
type LLMRouteUsage struct {
	Job          string `json:"job_kind"`
	Source       string `json:"source"`
	Locality     string `json:"locality"`
	Calls        int64  `json:"calls"`
	InputTokens  int64  `json:"input_tokens"`
	OutputTokens int64  `json:"output_tokens"`
	Errors       int64  `json:"errors"`
}

// LLMRouteUsageSince groups tagged llm_usage rows since a time. Untagged rows
// (calls from before routing, or from untagged paths) are left out.
func (d *DB) LLMRouteUsageSince(since time.Time) ([]LLMRouteUsage, error) {
	rows, err := d.Query(`SELECT COALESCE(route_job,''), COALESCE(route_source,''), COALESCE(route_locality,''),
    COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
    COUNT(*) FILTER (WHERE status <> 'ok')
FROM llm_usage
WHERE ts >= $1 AND (route_job IS NOT NULL OR route_source IS NOT NULL)
GROUP BY 1,2,3 ORDER BY 1,2,3`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LLMRouteUsage
	for rows.Next() {
		var u LLMRouteUsage
		if err := rows.Scan(&u.Job, &u.Source, &u.Locality, &u.Calls, &u.InputTokens, &u.OutputTokens, &u.Errors); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
