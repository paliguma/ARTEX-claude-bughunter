package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmroute"
)

// seedSecurityArchitect creates the offline documentation review agent once,
// like the retester: an editable custom conversation agent bound to
// analyze_attachment. Its offline restriction (no other tool, no web search,
// no WebFetch) lives in agent/chat.go and does not depend on this row.
func (s *Server) seedSecurityArchitect() error {
	s.refreshAttachToolSchema()
	s.upgradeSecurityArchitectPrompt()
	const flag = "security_architect_seed_v1"
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(7337741011)`); err != nil {
		return err
	}
	var done string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, flag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done == "true" {
		return nil
	}
	var id int64
	err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled)
	VALUES ($1,'Security Architect','Offline security architecture review and STRIDE threat modeling of uploaded documentation (Markdown, SVG, ZIP). No shell, no network, no infrastructure access.','assistant',false,true)
	ON CONFLICT (key) DO NOTHING RETURNING id`, db.SecurityArchitectAgentKey).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id > 0 {
		var pid int64
		if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
		VALUES ($1,1,$2,'built-in default','system') RETURNING id`, id, agent.SecurityArchitectDefaultPrompt).Scan(&pid); err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
			return err
		}
	}
	// The tool row is seeded with the platform tools (bound to auto); add this
	// agent to it. A missing row is created by the platform tool seeding.
	if _, err = tx.Exec(`UPDATE tools SET agents = agents || to_jsonb($1::text) WHERE key=$2 AND NOT (agents ? $1)`, db.SecurityArchitectAgentKey, attachToolName); err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true') ON CONFLICT(key) DO UPDATE SET value='true'`, flag); err != nil {
		return err
	}
	return tx.Commit()
}

// defaultConversationPrivacy gives a new Security Architect conversation the
// local_only policy: documentation stays on local models until the user
// explicitly switches the conversation to remote_allowed.
func (s *Server) defaultConversationPrivacy(c *db.Conversation) {
	if c == nil || c.AgentKey != db.SecurityArchitectAgentKey {
		return
	}
	if err := s.m.pg.SetConversationLLMPrivacy(c.ID, string(llmroute.LocalOnly)); err != nil {
		log.Printf("[security-architect] conversation %d: set local_only: %v", c.ID, err)
	}
}

// refreshAttachToolSchema brings the stored description and schema of
// analyze_attachment (seeded once, first insert only) to the code version
// with the documentation-set actions, once.
func (s *Server) refreshAttachToolSchema() {
	// Bumped whenever the actions or parameters change (v2: coverage modes,
	// review_status / review_resume / review_cancel).
	const flag = "tool_schema_refresh_analyze_attachment_coverage_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	t := s.toolAnalyzeAttachment()
	schema, _ := json.Marshal(t.InputSchema())
	if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
		log.Printf("[tools] refresh %s schema failed: %v", t.Name(), err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// upgradeSecurityArchitectPrompt moves an installed agent whose prompt is
// still the unchanged first default to the current default (coverage modes,
// background reviews, honest scope). A prompt the user edited is kept.
func (s *Server) upgradeSecurityArchitectPrompt() {
	const flag = "security_architect_prompt_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	var agentID int64
	var text string
	err := s.m.pg.QueryRow(`SELECT a.id, p.template_text FROM agents a JOIN agent_prompts p ON p.id = a.current_prompt_id WHERE a.key = $1`,
		db.SecurityArchitectAgentKey).Scan(&agentID, &text)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// Not seeded yet (the seed writes the current default) or no prompt row.
	case err != nil:
		log.Printf("[security-architect] prompt upgrade: %v", err)
		return
	case text != agent.SecurityArchitectPromptV1:
		log.Printf("[security-architect] prompt was edited; kept as is (the new default is in agent.SecurityArchitectDefaultPrompt)")
	default:
		tx, err := s.m.pg.Begin()
		if err != nil {
			log.Printf("[security-architect] prompt upgrade: %v", err)
			return
		}
		defer tx.Rollback()
		var pid int64
		if err := tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
			VALUES ($1,(SELECT COALESCE(MAX(version),0)+1 FROM agent_prompts WHERE agent_id=$1),$2,'built-in default v2: coverage modes and background reviews','system') RETURNING id`,
			agentID, agent.SecurityArchitectDefaultPrompt).Scan(&pid); err != nil {
			log.Printf("[security-architect] prompt upgrade: %v", err)
			return
		}
		if _, err := tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, agentID); err != nil {
			log.Printf("[security-architect] prompt upgrade: %v", err)
			return
		}
		if err := tx.Commit(); err != nil {
			log.Printf("[security-architect] prompt upgrade: %v", err)
			return
		}
		log.Printf("[security-architect] prompt upgraded to the v2 default")
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
