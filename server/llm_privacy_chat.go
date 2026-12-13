package server

import (
	"fmt"
	"log/slog"
	"path/filepath"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmroute"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/transcript"
)

// Conversation side of the LLM privacy policy (llm_routing.go).

// conversationLocalOnly reports whether a conversation's effective policy is
// local_only. A policy that cannot be read counts as local_only (fail closed).
func (s *Server) conversationLocalOnly(c *db.Conversation) bool {
	if s == nil || s.m == nil || s.m.pg == nil || c == nil {
		return false
	}
	p, err := s.conversationLLMPrivacy(c.ID)
	if err != nil {
		slog.Error("[llm-routing] conversation privacy unreadable; treating as local_only", "conversation", c.ID, "err", err)
		return true
	}
	return p == llmroute.LocalOnly
}

// resolveLocalChatAgent mirrors resolveChatAgent's precedence (agent binding →
// conversation profile → global active profile) but takes only profiles
// declared local, each with its failover pool narrowed to local members. nil
// when none is local: the conversation then reports that no model is usable.
func (s *Server) resolveLocalChatAgent(c *db.Conversation) *agent.ChatAgent {
	var candidates []int64
	if a, _ := s.m.pg.GetAgentByKey(c.AgentKey); a != nil && a.LLMProfileID != nil {
		candidates = append(candidates, *a.LLMProfileID)
	}
	if c.LLMProfileID != nil {
		candidates = append(candidates, *c.LLMProfileID)
	}
	if _, _, id, ok := s.globalProviderWithProfile(); ok && id > 0 {
		candidates = append(candidates, id)
	}
	for _, id := range candidates {
		if s.profileLocality(id) != llmroute.Local {
			continue
		}
		if ca := s.localChatAgentForProfile(id); ca != nil {
			return ca
		}
	}
	return nil
}

// localChatAgentForProfile is chatAgentForProfile with the provider narrowed
// to local profiles (localOnlyProvider), cached separately.
func (s *Server) localChatAgentForProfile(id int64) *agent.ChatAgent {
	s.profMu.Lock()
	cached := s.profLocalChatAgents[id]
	s.profMu.Unlock()
	if cached != nil {
		return cached
	}
	prov, cfg, ok := s.providerForProfile(id)
	if !ok {
		return nil
	}
	local := s.localOnlyProvider(id, s.poolForBinding(id, prov, cfg), cfg)
	if local == nil {
		return nil
	}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	ca := agent.NewChatAgent(local, cfg.Model, s.m.dir, tx, cfg.CompactionWindow())
	ca.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	ca.SetWebSearch(s.m.WebSearchOpts())
	ca.SetGuard(s.chatGuard())
	ca.SetNonStreaming(nonStreamingResolver(cfg))
	ca.SetMaxTokens(maxTokensResolver(cfg))
	ca.SetNoaEnabled(s.m.NoaCompactionEnabled)
	s.profMu.Lock()
	if s.profLocalChatAgents == nil {
		s.profLocalChatAgents = map[int64]*agent.ChatAgent{}
	}
	if ex := s.profLocalChatAgents[id]; ex != nil {
		ca = ex
	} else {
		s.profLocalChatAgents[id] = ca
	}
	s.profMu.Unlock()
	return ca
}

// chatUnavailableReasonFor explains a missing chat model, naming the privacy
// policy when that is what left no usable profile.
func (s *Server) chatUnavailableReasonFor(c *db.Conversation) string {
	if s.conversationLocalOnly(c) {
		return "This conversation's LLM privacy policy is local_only and no usable profile is declared local: declare one under System → LLM → Model routing"
	}
	return s.chatUnavailableReason()
}

// ---- Mentions and side questions under the privacy policy ----

// taskLocalOnly reports whether a task's effective policy is local_only. A
// policy that cannot be read counts as local_only (fail closed).
func (s *Server) taskLocalOnly(taskNum int64) bool {
	p, err := s.taskLLMPrivacy(taskNum)
	if err != nil {
		slog.Error("[llm-routing] task privacy unreadable; treating as local_only", "task", taskNum, "err", err)
		return true
	}
	return p == llmroute.LocalOnly
}

// mentionPrivacyError is an @mention refused because the referenced record
// carries data of a local_only task into a scope whose model may be remote.
type mentionPrivacyError struct{ task int64 }

func (e *mentionPrivacyError) Error() string {
	return fmt.Sprintf("A referenced record holds data of task %d, whose LLM privacy policy is local_only: it can be referenced only in a task or conversation whose policy is local_only too", e.task)
}

// chatMentionSourceTasks lists the tasks whose data a message's @mentions
// carry: a finding's own task and the tasks of its assets, an asset's tasks.
// A company reference carries the company and its scope, which belong to no
// task. Records that do not exist are skipped: composeChatMentionMessage
// reports them.
func chatMentionSourceTasks(pg *db.DB, message string) ([]int64, error) {
	refs, err := parseChatMentions(message)
	if err != nil || len(refs) == 0 {
		return nil, err
	}
	seen := map[int64]bool{}
	var out []int64
	add := func(id int64) {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	addAssets := func(ids []int64) error {
		if len(ids) == 0 {
			return nil
		}
		assets, err := pg.Assets().GetByIDs(ids)
		if err != nil {
			return err
		}
		for _, a := range assets {
			for _, tid := range a.TaskIDs {
				add(tid)
			}
		}
		return nil
	}
	for _, ref := range refs {
		switch ref.Kind {
		case "company":
		case "finding":
			f, err := pg.GetFinding(ref.ID)
			if err != nil {
				return nil, err
			}
			if f == nil {
				continue
			}
			if f.TaskID != nil {
				add(*f.TaskID)
			}
			if err := addAssets(f.AssetIDs); err != nil {
				return nil, err
			}
		default:
			if err := addAssets([]int64{ref.ID}); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// checkMentionPrivacy refuses a message whose @mentions carry data of a
// local_only task into a scope that is not local_only itself. A local_only
// destination needs no check: its model is local by the same policy.
func (s *Server) checkMentionPrivacy(message string, destLocalOnly bool) error {
	if destLocalOnly || s.m == nil || s.m.pg == nil {
		return nil
	}
	tasks, err := chatMentionSourceTasks(s.m.pg, message)
	if err != nil {
		return err
	}
	for _, id := range tasks {
		if s.taskLocalOnly(id) {
			return &mentionPrivacyError{task: id}
		}
	}
	return nil
}

// taskIDLocalOnly is taskLocalOnly for a registry id ("12").
func (s *Server) taskIDLocalOnly(taskID string) bool {
	return s.taskPolicyOrUnrestricted(taskID) == llmroute.LocalOnly
}

// sideQuestionPrivacy checks the model a side question would use: the one
// recorded in the parent's context snapshot, which may predate a change of
// the policy. Under local_only it must be declared local (profile 0, the
// environment configuration, has no declared locality).
func (s *Server) sideQuestionPrivacy(p sidequestion.Parent, profileID int64) error {
	if !s.sideParentLocalOnly(p) || s.profileLocality(profileID) == llmroute.Local {
		return nil
	}
	scope := fmt.Sprintf("task %d", p.TaskID)
	if p.ConversationID > 0 {
		scope = fmt.Sprintf("conversation %d", p.ConversationID)
	}
	return s.privacyError(scope, profileID)
}

// sideParentLocalOnly is the policy of a side question's parent scope.
func (s *Server) sideParentLocalOnly(p sidequestion.Parent) bool {
	switch {
	case p.ConversationID > 0:
		pol, err := s.conversationLLMPrivacy(p.ConversationID)
		return err != nil || pol == llmroute.LocalOnly
	case p.TaskID > 0:
		return s.taskLocalOnly(p.TaskID)
	}
	return false
}
