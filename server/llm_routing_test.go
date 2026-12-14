package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/llmroute"
	"github.com/Autumn-27/norma/llm"
)

// mockRouteProvider is a synthetic model: it records every request and
// answers with a fixed text naming itself.
type mockRouteProvider struct {
	name string
	mu   sync.Mutex
	reqs []llm.CompletionRequest
	// reply, when set, produces the answer from the request.
	reply func(llm.CompletionRequest) string
	// stop, when set, gives the stop reason ("max_tokens" plays a cut answer).
	stop func(llm.CompletionRequest) string
}

func (p *mockRouteProvider) calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.reqs)
}

func (p *mockRouteProvider) last() llm.CompletionRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reqs[len(p.reqs)-1]
}

func (p *mockRouteProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.reqs = append(p.reqs, req)
	reply, stopFn := p.reply, p.stop
	p.mu.Unlock()
	text := "answer from " + p.name
	if reply != nil {
		text = reply(req)
	}
	stop := "end_turn"
	if stopFn != nil {
		stop = stopFn(req)
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}},
		stop, llm.Usage{InputTokens: 12, OutputTokens: 4}, nil
}

func (p *mockRouteProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, usage, _ := p.Complete(ctx, req)
		for _, ev := range []llm.StreamEvent{
			{Type: llm.SEMessageStart, Usage: usage},
			{Type: llm.SETextDelta, Text: msg.Text()},
			{Type: llm.SEMessageDelta, StopReason: stop},
			{Type: llm.SEMessageStop},
		} {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

// routingFixture is a manager on the shared test database with two synthetic
// profiles shaped like the target deployment: a local Qwen (global active)
// and a Claude subscription declared remote, each served by a mock provider
// wrapped in the real recorder.
type routingFixture struct {
	m              *Manager
	s              *Server
	qwenID, claude int64
	qwen, sub      *mockRouteProvider
	tag            string
}

func newRoutingFixture(t *testing.T) *routingFixture {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if err := m.pg.EnsureLLMRoutingColumns(); err != nil {
		t.Fatal(err)
	}
	f := &routingFixture{m: m, tag: fmt.Sprintf("rt-%d", time.Now().UnixNano()),
		qwen: &mockRouteProvider{name: "qwen"}, sub: &mockRouteProvider{name: "claude"}}

	prevActive, _ := m.pg.ActiveProfile()
	f.qwenID, err = m.pg.SaveProfile(&db.LLMProfile{Name: f.tag + "-qwen4", Format: "openai", BaseURL: "http://gpu-workstation.invalid/v1", Model: "qwen4", APIKey: "synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	f.claude, err = m.pg.SaveProfile(&db.LLMProfile{Name: f.tag + "-claude-sub", Format: "claude-oauth", Model: "sonnet"})
	if err != nil {
		t.Fatal(err)
	}
	settingsKeys := []string{settingLLMPrivacyDefault, settingLLMSoftQuotaEnabled, settingLLMSoftQuotaThreshold, settingLLMSoftQuotaAction, settingLLMRemoteReviewMax}
	t.Cleanup(func() {
		for _, k := range settingsKeys {
			_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
		}
		_, _ = m.pg.Exec(`DELETE FROM llm_job_routes`)
		_, _ = m.pg.Exec(`DELETE FROM llm_route_decisions WHERE profile_name LIKE $1 OR candidate_name LIKE $1`, f.tag+"%")
		_, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE profile_name LIKE $1`, f.tag+"%")
		_, _ = m.pg.Exec(`UPDATE llm_profiles SET is_default=false WHERE id IN ($1,$2)`, f.qwenID, f.claude)
		if prevActive != nil {
			_ = m.pg.SetActiveProfile(prevActive.ID)
		}
		_ = m.pg.DeleteProfile(f.qwenID)
		_ = m.pg.DeleteProfile(f.claude)
	})
	if err := m.pg.SetActiveProfile(f.qwenID); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetProfileLocality(f.qwenID, "local"); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetProfileLocality(f.claude, "remote"); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m, provByProfile: map[int64]*provEntry{}, profChatAgents: map[int64]*agent.ChatAgent{}, taskAgents: map[string]*taskAgentBundle{}}
	f.s = s
	f.install()
	return f
}

// install puts the mock providers into the per-profile cache and makes Qwen
// the global provider, as applyLLM would.
func (f *routingFixture) install() {
	s := f.s
	qcfg := agent.Config{Model: "qwen4"}
	ccfg := agent.Config{Model: "sonnet"}
	qp := llmrec.Wrap(f.qwen, f.m.pg, "qwen4", f.tag+"-qwen4", "", "", func() bool { return false })
	cp := llmrec.Wrap(f.sub, f.m.pg, "sonnet", f.tag+"-claude-sub", "", "", func() bool { return false })
	s.provCacheMu.Lock()
	s.provByProfile[f.qwenID] = &provEntry{prov: qp, cfg: qcfg}
	s.provByProfile[f.claude] = &provEntry{prov: cp, cfg: ccfg}
	s.provCacheMu.Unlock()
	s.cfgMu.Lock()
	s.llmOn, s.llmProv, s.llmCfg, s.llmHealthProfileID = true, qp, qcfg, f.qwenID
	s.cfgMu.Unlock()
	s.llmRouting.invalidateLocality()
}

func (f *routingFixture) setting(t *testing.T, key, value string) {
	t.Helper()
	if err := f.m.pg.SetSetting(key, value); err != nil {
		t.Fatal(err)
	}
}

func (f *routingFixture) route(t *testing.T, job string, profileID *int64, allowRemote bool) {
	t.Helper()
	if err := f.m.pg.SaveLLMJobRoutes([]db.LLMJobRoute{{Job: job, ProfileID: profileID, AllowRemote: allowRemote}}); err != nil {
		t.Fatal(err)
	}
}

type jobReply struct {
	Decision   llmroute.Decision `json:"decision"`
	DecisionID int64             `json:"decision_id"`
	Output     string            `json:"output"`
	Error      string            `json:"error"`
}

func (f *routingFixture) runJob(t *testing.T, body map[string]any) (int, jobReply) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/llm/jobs", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	f.s.runLLMJob(rec, req)
	var out jobReply
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %d %s: %v", rec.Code, rec.Body.String(), err)
	}
	return rec.Code, out
}

func TestLLMJobRoutingEndToEnd(t *testing.T) {
	f := newRoutingFixture(t)
	input := "host=a.example;port=443\nhost=A.EXAMPLE;port=443"

	// 1. Routine job, default configuration: the local global profile.
	code, out := f.runJob(t, map[string]any{"job_kind": "dedup", "input": input})
	if code != 200 || out.Decision.Outcome != llmroute.Allowed || out.Decision.Profile.ID != f.qwenID || out.Output != "answer from qwen" {
		t.Fatalf("dedup: %d %+v", code, out)
	}
	req := f.qwen.last()
	if len(req.Tools) != 0 {
		t.Fatal("an offline job must not offer tools")
	}
	if text := req.Messages[0].Text(); !strings.Contains(text, "DATA BEGIN\n"+input+"\nDATA END") {
		t.Fatalf("input not framed as data: %q", text)
	}

	// 2. Report review routed to Claude without permission: falls back to Qwen.
	f.route(t, "report_review", &f.claude, false)
	code, out = f.runJob(t, map[string]any{"job_kind": "report_review", "input": "draft"})
	if code != 200 || out.Decision.Outcome != llmroute.Fallback || out.Decision.Reason != llmroute.ReasonPolicy || out.Decision.Profile.ID != f.qwenID {
		t.Fatalf("unpermitted review: %d %+v", code, out.Decision)
	}
	// Policy allows remote, route does not.
	f.setting(t, settingLLMPrivacyDefault, "remote_allowed")
	code, out = f.runJob(t, map[string]any{"job_kind": "report_review", "input": "draft"})
	if code != 200 || out.Decision.Reason != llmroute.ReasonJobNotEnabled || out.Decision.Profile.ID != f.qwenID {
		t.Fatalf("route without allow_remote: %d %+v", code, out.Decision)
	}
	if f.sub.calls() != 0 {
		t.Fatal("Claude was called without both permissions")
	}
	// Both permissions: Claude runs the review.
	f.route(t, "report_review", &f.claude, true)
	code, out = f.runJob(t, map[string]any{"job_kind": "report_review", "input": "draft"})
	if code != 200 || out.Decision.Outcome != llmroute.Allowed || out.Decision.Profile.ID != f.claude || out.Output != "answer from claude" {
		t.Fatalf("permitted review: %d %+v", code, out)
	}

	// 3. The usage ledger carries the routing tag of that call.
	var job, source, locality string
	var decision int64
	if err := f.m.pg.QueryRow(`SELECT route_job, route_source, route_locality, route_decision_id FROM llm_usage
WHERE profile_name=$1 ORDER BY id DESC LIMIT 1`, f.tag+"-claude-sub").Scan(&job, &source, &locality, &decision); err != nil {
		t.Fatal(err)
	}
	if job != "report_review" || source != "route" || locality != "remote" || decision != out.DecisionID || decision == 0 {
		t.Fatalf("usage tag = %s/%s/%s/%d, decision %d", job, source, locality, decision, out.DecisionID)
	}

	// 4. A local_only task denies an explicitly requested remote profile.
	task, err := f.m.CreateTask("synthetic report task", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	taskNum, _ := parseTaskID(task.ID)
	if err := f.m.pg.SetTaskLLMPrivacy(taskNum, "local_only"); err != nil {
		t.Fatal(err)
	}
	before := f.sub.calls()
	code, out = f.runJob(t, map[string]any{"job_kind": "report_review", "input": "draft", "task_id": task.ID, "profile_id": f.claude})
	if code != http.StatusForbidden || out.Decision.Outcome != llmroute.Denied || out.Decision.Reason != llmroute.ReasonPolicy {
		t.Fatalf("local_only explicit remote: %d %+v", code, out.Decision)
	}
	if f.sub.calls() != before {
		t.Fatal("a denied job reached the remote model")
	}
	// The denial is audited.
	list, err := f.m.pg.ListLLMRouteDecisions(5)
	if err != nil || len(list) == 0 || list[0].ID != out.DecisionID || list[0].Outcome != "denied" || list[0].TaskID != task.ID {
		t.Fatalf("audit = %+v, %v", list, err)
	}

	// 5. Remote review concurrency: a full slot table refuses with 429.
	f.setting(t, settingLLMRemoteReviewMax, "1")
	f.route(t, "report_qa", nil, true) // remote enabled for report_qa; profile chosen per call
	release, ok := f.s.llmRouting.tryRemoteSlot(1)
	if !ok {
		t.Fatal("could not take the only slot")
	}
	code, out = f.runJob(t, map[string]any{"job_kind": "report_qa", "input": "draft", "profile_id": f.claude})
	if code != http.StatusTooManyRequests || out.Decision.Reason != reasonRemoteConcurrencyLimit {
		t.Fatalf("busy remote slots: %d %+v", code, out.Decision)
	}
	release()
	code, out = f.runJob(t, map[string]any{"job_kind": "report_qa", "input": "draft", "profile_id": f.claude})
	if code != 200 || out.Decision.Profile.ID != f.claude {
		t.Fatalf("report_qa after release: %d %+v", code, out.Decision)
	}
	// Local jobs never count against the remote slots.
	release, _ = f.s.llmRouting.tryRemoteSlot(1)
	defer release()
	if code, out = f.runJob(t, map[string]any{"job_kind": "summarize", "input": "x"}); code != 200 {
		t.Fatalf("local job blocked by remote slots: %d %+v", code, out)
	}

	// 6. Input validation.
	if code, _ := f.runJobRaw(t, `{"job_kind":"pentest","input":"x"}`); code != 400 {
		t.Fatalf("unknown job kind: %d", code)
	}
	if code, _ := f.runJobRaw(t, `{"job_kind":"parse","input":"   "}`); code != 400 {
		t.Fatalf("empty input: %d", code)
	}
	big := strings.Repeat("a", llmJobInputMaxBytes+1)
	if code, _ := f.runJob(t, map[string]any{"job_kind": "parse", "input": big}); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized input: %d", code)
	}
}

func (f *routingFixture) runJobRaw(t *testing.T, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/llm/jobs", strings.NewReader(body))
	rec := httptest.NewRecorder()
	f.s.runLLMJob(rec, req)
	return rec.Code, rec.Body.String()
}

func TestLLMRoutingSettingsValidation(t *testing.T) {
	f := newRoutingFixture(t)
	put := func(body string) int {
		req := httptest.NewRequest(http.MethodPut, "/api/llm/routing", strings.NewReader(body))
		rec := httptest.NewRecorder()
		f.s.saveLLMRouting(rec, req)
		return rec.Code
	}
	for _, bad := range []string{
		`{"settings":{"default_policy":"everything","soft_quota":{"threshold":0.8,"action":"local"},"remote_review_max_concurrency":2}}`,
		`{"settings":{"default_policy":"local_only","soft_quota":{"threshold":0.9,"action":"local"},"remote_review_max_concurrency":2}}`,
		`{"settings":{"default_policy":"local_only","soft_quota":{"threshold":0.8,"action":"local"},"remote_review_max_concurrency":0}}`,
		`{"jobs":[{"job_kind":"parse"},{"job_kind":"parse"}]}`,
		`{"jobs":[{"job_kind":"exploit"}]}`,
		`{"jobs":[{"job_kind":"parse","profile_id":-5}]}`,
	} {
		if code := put(bad); code != 400 {
			t.Fatalf("accepted %s (%d)", bad, code)
		}
	}
	ok := `{"settings":{"default_policy":"local_only","soft_quota":{"enabled":true,"threshold":0.8,"action":"deny"},"remote_review_max_concurrency":3},
	"jobs":[{"job_kind":"report_review","profile_id":` + fmt.Sprint(f.claude) + `,"allow_remote":true}]}`
	if code := put(ok); code != 200 {
		t.Fatalf("valid save: %d", code)
	}
	st := f.s.llmRoutingSettings()
	if st.DefaultPolicy != llmroute.LocalOnly || !st.SoftQuota.Enabled || st.SoftQuota.Action != "deny" || st.RemoteReviewMaxConcurrency != 3 {
		t.Fatalf("stored settings = %+v", st)
	}
	// An invalid stored default fails closed.
	f.setting(t, settingLLMPrivacyDefault, "tampered")
	if p := f.s.defaultLLMPrivacy(); p != llmroute.LocalOnly {
		t.Fatalf("invalid stored default = %s", p)
	}
}

func TestProfileLocalityHandler(t *testing.T) {
	f := newRoutingFixture(t)
	set := func(id int64, body string) int {
		req := httptest.NewRequest(http.MethodPut, "/api/llm/profiles/x/locality", strings.NewReader(body))
		req.SetPathValue("id", fmt.Sprint(id))
		rec := httptest.NewRecorder()
		f.s.setLLMProfileLocality(rec, req)
		return rec.Code
	}
	if code := set(f.claude, `{"locality":"nearby"}`); code != 400 {
		t.Fatalf("invalid locality: %d", code)
	}
	if code := set(-7, `{"locality":"local"}`); code != 404 {
		t.Fatalf("missing profile: %d", code)
	}
	if code := set(f.claude, `{"locality":"unknown"}`); code != 200 {
		t.Fatalf("set unknown: %d", code)
	}
	if l := f.s.profileLocality(f.claude); l != llmroute.Unknown {
		t.Fatalf("cache not refreshed: %s", l)
	}
}

// The privacy guard on the existing task path: bindings, chains and the
// global profile under local_only, and unchanged behaviour otherwise.
func TestTaskPrivacyGuardSelection(t *testing.T) {
	f := newRoutingFixture(t)
	const roleKey = "worker"
	prev, err := f.m.pg.GetAgentByKey(roleKey)
	if err != nil || prev == nil {
		t.Skipf("builtin agent %q missing: %v", roleKey, err)
	}
	t.Cleanup(func() { _ = f.m.pg.SetAgentLLMProfile(roleKey, prev.LLMProfileID) })
	if err := f.m.pg.SetAgentLLMProfile(roleKey, &f.claude); err != nil {
		t.Fatal(err)
	}
	task, err := f.m.CreateTask("synthetic guarded task", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	taskNum, _ := parseTaskID(task.ID)
	rt := &taskLLMRuntime{s: f.s, taskID: task.ID, agentKey: roleKey}

	// unrestricted (default): the binding to Claude applies, as before.
	sel, err := rt.currentFor(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if sel.route.Source != llmRouteSourceAgentBinding || sel.route.Locality != "remote" {
		t.Fatalf("unrestricted selection = %+v", sel.route)
	}
	if _, _, _, err := sel.provider.Complete(t.Context(), llm.CompletionRequest{Messages: []llm.Message{{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock("x")}}}}); err != nil || f.sub.calls() != 1 {
		t.Fatalf("binding did not reach Claude: %v", err)
	}

	// local_only: the remote binding is skipped, the local global profile serves.
	if err := f.m.pg.SetTaskLLMPrivacy(taskNum, "local_only"); err != nil {
		t.Fatal(err)
	}
	sel, err = rt.currentFor(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if sel.route.Source != llmRouteSourceGlobal || sel.route.Locality != "local" {
		t.Fatalf("local_only selection = %+v", sel.route)
	}
	if !f.s.taskRuntimeAvailable(task, "planner", "worker") {
		t.Fatal("local global profile must keep the task runnable")
	}

	// A remote profile cannot enter a local_only task's chain through the API.
	body := fmt.Sprintf(`{"llm_profile_ids":[%d],"active_llm_profile_id":%d}`, f.claude, f.claude)
	req := httptest.NewRequest(http.MethodPut, "/api/tasks/x/llm", strings.NewReader(body))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	f.s.updateTaskLLMProfiles(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("remote chain under local_only: %d %s", rec.Code, rec.Body.String())
	}

	// A chain set before the policy (or a profile reclassified later) blocks
	// the task like an exhausted chain, naming the policy.
	if err := f.m.pg.SetTaskLLMPrivacy(taskNum, "inherit"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.ReplaceTaskLLMProfiles(task.ID, []int64{f.claude}, f.claude, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.m.pg.SetTaskLLMPrivacy(taskNum, "local_only"); err != nil {
		t.Fatal(err)
	}
	_ = f.m.pg.SetAgentLLMProfile(roleKey, prev.LLMProfileID)
	_, err = rt.currentFor(t.Context())
	var privacy *llmPrivacyError
	if !isTaskLLMQuotaBlocked(err) || !errors.As(err, &privacy) {
		t.Fatalf("remote chain under local_only must park the task: %v", err)
	}
	if f.s.taskRuntimeAvailable(task, "planner", "worker") {
		t.Fatal("a blocked chain must read as unavailable")
	}
	// Setting local_only over a remote chain is refused through the API.
	req = httptest.NewRequest(http.MethodPut, "/api/tasks/x/llm/privacy", strings.NewReader(`{"policy":"local_only"}`))
	req.SetPathValue("id", task.ID)
	rec = httptest.NewRecorder()
	f.s.putTaskLLMPrivacy(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("local_only over a remote chain: %d %s", rec.Code, rec.Body.String())
	}
	// remote_allowed restores the chain.
	if err := f.m.pg.SetTaskLLMPrivacy(taskNum, "remote_allowed"); err != nil {
		t.Fatal(err)
	}
	if sel, err = rt.currentFor(t.Context()); err != nil || sel.route.Source != llmRouteSourceTaskChain {
		t.Fatalf("remote_allowed chain: %+v %v", sel.route, err)
	}
}

// Under local_only the failover pool keeps only declared-local members.
func TestLocalOnlyProviderNarrowsPool(t *testing.T) {
	f := newRoutingFixture(t)
	wasOn := f.m.LLMPoolEnabled()
	t.Cleanup(func() { _ = f.m.SetLLMPoolEnabled(wasOn) })
	if err := f.m.SetLLMPoolEnabled(true); err != nil {
		t.Fatal(err)
	}
	f.s.llmHealth = llmpool.NewRegistry(nil, nil)
	qp, qcfg, _ := f.s.providerForProfile(f.qwenID)
	pool := f.s.poolChain(f.qwenID, qp, qcfg)
	if pool == nil {
		t.Skip("shared database has no second pool member besides the fixture")
	}
	hasRemote := false
	for _, m := range pool.Members() {
		if m.ID == f.claude {
			hasRemote = true
		}
	}
	if !hasRemote {
		t.Fatalf("fixture pool should hold the Claude profile: %+v", pool.Members())
	}
	narrowed := f.s.localOnlyProvider(f.qwenID, pool, qcfg)
	if p, ok := narrowed.(*llmpool.Pool); ok {
		for _, m := range p.Members() {
			if f.s.profileLocality(m.ID) != llmroute.Local {
				t.Fatalf("narrowed pool kept %s (%s)", m.Name, f.s.profileLocality(m.ID))
			}
		}
	}
}

func TestConversationPrivacy(t *testing.T) {
	f := newRoutingFixture(t)
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, f.m, td, td, td)
	defer stopTestServer(t, s, cancel)
	f.s = s
	f.install()

	conv, err := f.m.pg.CreateConversation("mainagent", "synthetic private chat", &f.claude)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.m.pg.DeleteConversation(conv.ID) })
	remoteAgent := s.chatAgentForProfile(f.claude)
	if got := s.resolveChatAgent(conv); got == nil || got != remoteAgent {
		t.Fatal("unrestricted conversation must keep its chosen profile")
	}
	if err := f.m.pg.SetConversationLLMPrivacy(conv.ID, "local_only"); err != nil {
		t.Fatal(err)
	}
	got := s.resolveChatAgent(conv)
	if got == nil || got == remoteAgent || got != s.localChatAgentForProfile(f.qwenID) {
		t.Fatal("local_only conversation must resolve to the local profile")
	}
	// Choosing a remote profile for it is refused.
	req := httptest.NewRequest(http.MethodPatch, "/api/conversations/x/profile", strings.NewReader(fmt.Sprintf(`{"llm_profile_id":%d}`, f.claude)))
	req.SetPathValue("id", fmt.Sprint(conv.ID))
	rec := httptest.NewRecorder()
	s.pgUpdateConversation(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("remote profile on local_only conversation: %d %s", rec.Code, rec.Body.String())
	}
	// With no local profile at all there is no chat agent, and the reason says why.
	if err := f.m.pg.SetProfileLocality(f.qwenID, "unknown"); err != nil {
		t.Fatal(err)
	}
	s.invalidateProfileAgents()
	f.install()
	if s.resolveChatAgent(conv) != nil {
		t.Fatal("no local profile: local_only conversation must have no agent")
	}
	if reason := s.chatUnavailableReasonFor(conv); !strings.Contains(reason, "local_only") {
		t.Fatalf("reason = %q", reason)
	}

	// A triggered conversation inherits local_only from its source task. The
	// task exists only in the database, so the running engine never starts it.
	task, err := f.m.pg.CreateTask("synthetic source task", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.m.pg.DeleteTask(task.ID) })
	taskNum := task.ID
	if err := f.m.pg.SetTaskLLMPrivacy(taskNum, "local_only"); err != nil {
		t.Fatal(err)
	}
	child, err := f.m.pg.CreateConversation("reporter", "synthetic triggered", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.m.pg.DeleteConversation(child.ID) })
	if err := s.inheritConversationPrivacy(child.ID, []int64{taskNum}); err != nil {
		t.Fatal(err)
	}
	if p, _ := f.m.pg.ConversationLLMPrivacy(child.ID); p != "local_only" {
		t.Fatalf("triggered conversation policy = %q", p)
	}
}

func TestClaudeMaxUtilization(t *testing.T) {
	v := func(f float64) *float64 { return &f }
	snap := []agent.ClaudeUsageCredential{
		{Credential: "token:a", Windows: []agent.ClaudeUsageWindow{{Window: "five_hour", Utilization: v(0.4)}, {Window: "seven_day", Utilization: v(0.83)}, {Window: "old", Utilization: v(0.99), Reset: true}}},
		{Credential: "token:b", Windows: []agent.ClaudeUsageWindow{{Window: "five_hour", Utilization: v(0.95)}}},
	}
	if u, ok := claudeMaxUtilization("token:a", snap); !ok || u != 0.83 {
		t.Fatalf("token:a = %v %v", u, ok)
	}
	if _, ok := claudeMaxUtilization("token:c", snap); ok {
		t.Fatal("unknown login must have no reading")
	}
}
