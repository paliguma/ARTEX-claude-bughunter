package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/server/perm"
	"github.com/Autumn-27/artex/sidequestion"
)

// privacyTask creates a database-only task (the engine never starts it) with
// the given policy ("" leaves it inheriting the default).
func (f *routingFixture) privacyTask(t *testing.T, policy string) int64 {
	t.Helper()
	task, err := f.m.pg.CreateTask("synthetic privacy task "+f.tag, "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.m.pg.DeleteTask(task.ID) })
	if policy != "" {
		if err := f.m.pg.SetTaskLLMPrivacy(task.ID, policy); err != nil {
			t.Fatal(err)
		}
	}
	return task.ID
}

func (f *routingFixture) finding(t *testing.T, taskID int64, assetIDs ...int64) int64 {
	t.Helper()
	var id int64
	if assetIDs == nil {
		assetIDs = []int64{}
	}
	assets, _ := json.Marshal(assetIDs)
	if err := f.m.pg.QueryRow(`INSERT INTO findings(task_id,name,summary,severity,asset_ids) VALUES($1,$2,'synthetic summary','low',$3::jsonb) RETURNING id`,
		taskID, f.tag+" synthetic finding", string(assets)).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM findings WHERE id=$1`, id) })
	return id
}

func (f *routingFixture) asset(t *testing.T, taskIDs ...int64) int64 {
	t.Helper()
	var id int64
	if err := f.m.pg.QueryRow(`INSERT INTO assets(type,domain,task_ids) VALUES('subdomain',$1,$2) RETURNING id`,
		fmt.Sprintf("%s-%d.mention.invalid", f.tag, len(taskIDs)), taskIDs).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM assets WHERE id=$1`, id) })
	return id
}

// @mentions carry a record's data into the receiving scope's model: data of a
// local_only task may reach only a local_only scope.
func TestMentionPrivacy(t *testing.T) {
	f := newRoutingFixture(t)
	s := f.s
	private := f.privacyTask(t, "local_only")
	open := f.privacyTask(t, "")
	privAsset := f.asset(t, private)
	privFinding := f.finding(t, private)
	openFinding := f.finding(t, open)
	openFindingPrivAsset := f.finding(t, open, privAsset)

	var perr *mentionPrivacyError
	cases := []struct {
		name    string
		msg     string
		dest    bool
		refused bool
	}{
		{"finding of local_only task into open scope", fmt.Sprintf("see @[finding#%d x]", privFinding), false, true},
		{"same finding into local_only scope", fmt.Sprintf("see @[finding#%d x]", privFinding), true, false},
		{"asset of local_only task", fmt.Sprintf("@[subdomain#%d]", privAsset), false, true},
		{"finding of open task", fmt.Sprintf("@[finding#%d]", openFinding), false, false},
		{"open finding bound to a local_only asset", fmt.Sprintf("@[finding#%d]", openFindingPrivAsset), false, true},
		{"plain text", "no references here", false, false},
	}
	for _, c := range cases {
		err := s.checkMentionPrivacy(c.msg, c.dest)
		if got := errors.As(err, &perr); got != c.refused || (err != nil && !c.refused) {
			t.Errorf("%s: err=%v, want refused=%v", c.name, err, c.refused)
		}
	}

	// The HTTP helper answers 409 and never returns the expanded message.
	rec := httptest.NewRecorder()
	if _, ok := s.prepareChatMentionMessage(rec, fmt.Sprintf("@[finding#%d]", privFinding), false); ok || rec.Code != http.StatusConflict {
		t.Fatalf("prepare: ok=%v code=%d %s", ok, rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "synthetic summary") {
		t.Fatal("refusal leaked record content")
	}
	rec = httptest.NewRecorder()
	if msg, ok := s.prepareChatMentionMessage(rec, fmt.Sprintf("@[finding#%d]", privFinding), true); !ok || !strings.Contains(msg, "synthetic summary") {
		t.Fatalf("local_only destination: ok=%v code=%d", ok, rec.Code)
	}

	// A local_only default makes every inheriting task local_only;
	// remote_allowed on the task lifts it again.
	f.setting(t, settingLLMPrivacyDefault, "local_only")
	if err := s.checkMentionPrivacy(fmt.Sprintf("@[finding#%d]", openFinding), false); !errors.As(err, &perr) {
		t.Fatalf("default local_only: %v", err)
	}
	if err := f.m.pg.SetTaskLLMPrivacy(open, "remote_allowed"); err != nil {
		t.Fatal(err)
	}
	if err := s.checkMentionPrivacy(fmt.Sprintf("@[finding#%d]", openFinding), false); err != nil {
		t.Fatalf("remote_allowed task: %v", err)
	}

	// End to end through the conversation send handler: an unrestricted
	// conversation referencing local_only data is refused before the turn is
	// stored.
	f.setting(t, settingLLMPrivacyDefault, "unrestricted")
	conv, err := f.m.pg.CreateConversation("mainagent", "synthetic mention chat", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.m.pg.DeleteConversation(conv.ID) })
	body, _ := json.Marshal(map[string]string{"message": fmt.Sprintf("analyze @[finding#%d]", privFinding)})
	req := httptest.NewRequest(http.MethodPost, "/api/conversations/x/messages", strings.NewReader(string(body)))
	req.SetPathValue("id", fmt.Sprint(conv.ID))
	rec = httptest.NewRecorder()
	s.pgSendConversationMessage(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "local_only") {
		t.Fatalf("conversation send: %d %s", rec.Code, rec.Body.String())
	}
	var turns int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM conversation_activities WHERE conversation_id=$1`, conv.ID).Scan(&turns); err != nil {
		t.Fatal(err)
	}
	if turns != 0 {
		t.Fatalf("refused turn was stored (%d activities)", turns)
	}
}

// A side question runs on the model recorded in the parent's snapshot, which
// may predate a local_only policy.
func TestSideQuestionPrivacy(t *testing.T) {
	f := newRoutingFixture(t)
	s := f.s
	private := f.privacyTask(t, "local_only")
	open := f.privacyTask(t, "")
	if err := s.sideQuestionPrivacy(sidequestion.Parent{TaskID: private}, f.claude); err == nil {
		t.Fatal("remote snapshot model under local_only task accepted")
	}
	if err := s.sideQuestionPrivacy(sidequestion.Parent{TaskID: private}, f.qwenID); err != nil {
		t.Fatalf("local snapshot model refused: %v", err)
	}
	if err := s.sideQuestionPrivacy(sidequestion.Parent{TaskID: open}, f.claude); err != nil {
		t.Fatalf("unrestricted task refused: %v", err)
	}
	conv, err := f.m.pg.CreateConversation("mainagent", "synthetic side chat", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.m.pg.DeleteConversation(conv.ID) })
	if err := f.m.pg.SetConversationLLMPrivacy(conv.ID, "local_only"); err != nil {
		t.Fatal(err)
	}
	// Profile 0 is the environment configuration: no declared locality.
	if err := s.sideQuestionPrivacy(sidequestion.Parent{ConversationID: conv.ID}, 0); err == nil {
		t.Fatal("environment model under local_only conversation accepted")
	}
	if !s.sideParentLocalOnly(sidequestion.Parent{ConversationID: conv.ID}) || s.sideParentLocalOnly(sidequestion.Parent{TaskID: open}) {
		t.Fatal("sideParentLocalOnly disagrees with the stored policies")
	}
}

// The routing tab reports the judge and triage profiles with their locality;
// reading it changes nothing about the judge.
func TestRoutingReportsSideModels(t *testing.T) {
	f := newRoutingFixture(t)
	if f.m.interceptor == nil {
		t.Skip("manager has no interceptor")
	}
	for _, k := range []string{"llm_judge_enabled", "llm_judge_profile_id", settingTriageProfile} {
		key := k
		t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, key) })
	}
	f.setting(t, "llm_judge_enabled", "true")
	f.setting(t, "llm_judge_profile_id", fmt.Sprint(f.claude))
	f.setting(t, settingTriageProfile, fmt.Sprint(f.claude))
	before := f.m.interceptor.GetJudgeConfig()

	rec := httptest.NewRecorder()
	f.s.getLLMRouting(rec, httptest.NewRequest(http.MethodGet, "/api/llm/routing", nil))
	if rec.Code != 200 {
		t.Fatalf("GET routing: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		SideModels []llmSideModel `json:"side_models"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	got := map[string]llmSideModel{}
	for _, m := range out.SideModels {
		got[m.Role] = m
	}
	if j := got["judge"]; !j.Enabled || j.ProfileID != f.claude || j.Locality != "remote" || j.LocalOnlyEffect != "unchanged" {
		t.Fatalf("judge = %+v", j)
	}
	if tr := got["triage"]; tr.ProfileID != f.claude || tr.Locality != "remote" || tr.LocalOnlyEffect != "off" {
		t.Fatalf("triage = %+v", tr)
	}
	if after := f.m.interceptor.GetJudgeConfig(); after != before {
		t.Fatalf("judge configuration changed: %+v -> %+v", before, after)
	}

	// Judge following the active profile (0) reports the active profile.
	f.setting(t, "llm_judge_profile_id", "0")
	rec = httptest.NewRecorder()
	f.s.getLLMRouting(rec, httptest.NewRequest(http.MethodGet, "/api/llm/routing", nil))
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	for _, m := range out.SideModels {
		if m.Role == "judge" && (m.ProfileID != f.qwenID || m.Locality != "local") {
			t.Fatalf("judge following active = %+v", m)
		}
	}
}

// Every route that reads or changes locality, privacy, routes or runs jobs
// needs a logged-in operator session (the only administrative principal).
func TestRoutingRoutesNeedSession(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	mux := s.apiRoutes()
	routes := []string{
		"GET /api/llm/routing", "PUT /api/llm/routing", "POST /api/llm/routing/preview",
		"GET /api/llm/routing/decisions", "GET /api/llm/routing/usage",
		"PUT /api/llm/profiles/{id}/locality", "POST /api/llm/jobs",
		"GET /api/tasks/{id}/llm/privacy", "PUT /api/tasks/{id}/llm/privacy",
		"GET /api/conversations/{id}/llm/privacy", "PUT /api/conversations/{id}/llm/privacy",
	}
	h := s.requireAuth(s.requirePerm(mux))
	for _, pattern := range routes {
		if mux.perms[pattern] != perm.Authenticated {
			t.Errorf("%s: permission %v, want Authenticated", pattern, mux.perms[pattern])
			continue
		}
		method, path, _ := strings.Cut(pattern, " ")
		path = strings.NewReplacer("{id}", "1").Replace(path)
		for _, token := range []string{"", "Bearer forged.token.value"} {
			req := httptest.NewRequest(method, path, strings.NewReader("{}"))
			if token != "" {
				req.Header.Set("Authorization", token)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s with token %q: %d, want 401", pattern, token, rec.Code)
			}
		}
	}
}

type mockTriage struct{ calls int }

func (m *mockTriage) Duplicate(context.Context, agent.TriageCandidate, []agent.TriageCandidate) (agent.DuplicateAnswer, error) {
	m.calls++
	return agent.DuplicateAnswer{}, nil
}

// The triage client of a task's agent bundle checks the policy on every call:
// a bundle built before a policy or locality change must not keep sending
// finding text to a profile that is no longer allowed. (The real client is
// built only for an endpoint the URL guard accepts; the wrapper is tested
// with a mock, without network.)
func TestTriagePrivacyPerCall(t *testing.T) {
	f := newRoutingFixture(t)
	num := f.privacyTask(t, "local_only")
	inner := &mockTriage{}
	client := &privacyTriageClient{s: f.s, taskID: fmt.Sprint(num), profileID: f.qwenID, inner: inner}
	call := func() error {
		_, err := client.Duplicate(context.Background(), agent.TriageCandidate{Name: "synthetic"}, nil)
		return err
	}
	if err := call(); err != nil || inner.calls != 1 {
		t.Fatalf("local triage profile: err=%v calls=%d", err, inner.calls)
	}
	// The same client after the profile is reclassified remote: refused, inner not called.
	if err := f.m.pg.SetProfileLocality(f.qwenID, "remote"); err != nil {
		t.Fatal(err)
	}
	f.s.llmRouting.invalidateLocality()
	if err := call(); !errors.Is(err, errTriagePrivacy) || inner.calls != 1 {
		t.Fatalf("remote triage profile under local_only: err=%v calls=%d", err, inner.calls)
	}
	// remote_allowed on the task lifts it.
	if err := f.m.pg.SetTaskLLMPrivacy(num, "remote_allowed"); err != nil {
		t.Fatal(err)
	}
	if err := call(); err != nil || inner.calls != 2 {
		t.Fatalf("remote_allowed task: err=%v calls=%d", err, inner.calls)
	}
	// Unconfigured triage stays nil, as before the change.
	t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingTriageProfile) })
	f.setting(t, settingTriageProfile, "0")
	if f.s.triageClientForTask(&Task{ID: fmt.Sprint(num)}) != nil {
		t.Fatal("unconfigured triage must stay nil")
	}
}
