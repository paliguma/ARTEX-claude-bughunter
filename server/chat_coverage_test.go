package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
)

func TestSalvageJSON(t *testing.T) {
	cut := `{"components":[{"name":"A","refs":["S1"]},{"name":"B","refs":["S2"]},{"name":"C","desc":"cut here`
	fixed, ok := salvageJSON("```json\n" + cut)
	if !ok {
		t.Fatal("not salvaged")
	}
	var e extraction
	if err := json.Unmarshal([]byte(fixed), &e); err != nil || len(e.Components) != 2 || e.Components[1].Name != "B" {
		t.Fatalf("%v %+v (%s)", err, e, fixed)
	}
	nested := `{"threats":[{"id":"T1","refs":["S1","S2"]}],"questions":[{"question":"q1"},{"question":"q2 with \"quote\" and } brace"},{"quest`
	fixed, ok = salvageJSON(nested)
	var rv review
	if !ok || json.Unmarshal([]byte(fixed), &rv) != nil || len(rv.Threats) != 1 || len(rv.Questions) != 2 {
		t.Fatalf("%v %+v (%s)", ok, rv, fixed)
	}
	if _, ok := salvageJSON(`{"components":[{"name":"A`); ok {
		t.Fatal("nothing complete to keep")
	}
	if s, ok := salvageJSON(`{"a":[1]} trailing`); !ok || s != `{"a":[1]}` {
		t.Fatalf("complete JSON: %q", s)
	}
}

func TestPlanSplitKeepsEveryLine(t *testing.T) {
	var lines []string
	for i := 0; i < 50; i++ {
		lines = append(lines, fmt.Sprintf("line %d", i))
		if i%7 == 0 {
			lines = append(lines, "")
		}
	}
	p := covPiece{ref: "S3", from: 10, lines: lines, head: "[S3] a.md#L10-L66 (§ A)", rel: "all"}
	a, b := splitPiece(p)
	if len(a.lines)+len(b.lines) != len(lines) || b.from != 10+len(a.lines) || a.rel == b.rel {
		t.Fatalf("split %d+%d from %d", len(a.lines), len(b.lines), b.from)
	}
	if !strings.HasPrefix(b.head, fmt.Sprintf("[S3] a.md#L%d-L%d (§ A)", b.from, b.from+len(b.lines)-1)) {
		t.Fatalf("head %q", b.head)
	}
	if strings.TrimSpace(a.lines[len(a.lines)-1]) != "" && strings.TrimSpace(b.lines[0]) != "" {
		// a blank line near the middle was available: the cut should use it
		t.Logf("cut not at a blank line: %q | %q", a.lines[len(a.lines)-1], b.lines[0])
	}
}

const handDrawnSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 200"><style>svg{background:#101010}text{fill:#eee}</style>
<rect x="10" y="10" width="200" height="60"/><text x="20" y="30">Portal</text>
<rect x="500" y="10" width="200" height="60"/><text x="510" y="30">Ledger Store</text>
<line x1="210" y1="40" x2="498" y2="40" marker-end="url(#a)"/><text x="300" y="34">SQL over TLS</text></svg>`

// coverageReply plays the documentation jobs. Extraction answers are cut
// (stop max_tokens) for inputs over cutAt bytes; a document marked NOJSON
// gets prose until fixed is set.
type coverageModel struct {
	cutAt   int
	fixed   atomic.Bool
	gate    chan struct{} // when set, extraction calls wait on it
	mu      sync.Mutex
	extract []string // data of every extraction call
}

var refRE = regexp.MustCompile(`\[(S\d+|D\d+)\]`)

func (m *coverageModel) data(req llm.CompletionRequest) string {
	in := req.Messages[0].Text()
	if i := strings.Index(in, "DATA BEGIN"); i >= 0 {
		return in[i:]
	}
	return in
}

func (m *coverageModel) isExtract(req llm.CompletionRequest) bool {
	return strings.Contains(strings.Join(req.System, "\n"), "Task: extract")
}

func (m *coverageModel) reply(req llm.CompletionRequest) string {
	sys := strings.Join(req.System, "\n")
	data := m.data(req)
	switch {
	case m.isExtract(req):
		m.mu.Lock()
		m.extract = append(m.extract, data)
		gate := m.gate
		m.mu.Unlock()
		if gate != nil {
			<-gate
		}
		if strings.Contains(data, "NOJSON") && !m.fixed.Load() {
			return "I cannot extract an architecture from this text."
		}
		refs := refRE.FindAllStringSubmatch(data, -1)
		var comps []string
		for i, r := range refs {
			comps = append(comps, fmt.Sprintf(`{"name":"Component %s","type":"service","refs":[%q],"evidence":"documented","description":"%s"}`, r[1], r[1], strings.Repeat("x", i%3)))
		}
		out := `{"components":[` + strings.Join(comps, ",") + `],"data_flows":[],"gaps":[{"topic":"token lifetime","details":"not stated","refs":[]}]}`
		if len(data) > m.cutAt {
			return out[:len(out)/2] // cut mid-JSON
		}
		return out
	case strings.Contains(sys, "Task: classify"):
		ids := regexp.MustCompile(`(?m)^(F\d+) \|`).FindAllStringSubmatch(req.Messages[0].Text(), -1)
		var out []string
		for _, m := range ids {
			out = append(out, fmt.Sprintf(`{"file":%q,"category":"component_design","security_relevance":"high","topics":[]}`, m[1]))
		}
		return `{"documents":[` + strings.Join(out, ",") + `]}`
	case strings.Contains(sys, "security architect"):
		return `{"threats":[{"id":"T1","stride":"I","target":"Ledger Store","title":"Ledger data exposure","evidence_type":"hypothesis","confidence":"medium","likelihood":3,"impact":4,"refs":["S1"]}],"missing_requirements":[],"inconsistencies":[],"recommendations":[],"questions":[]}`
	}
	return "ok"
}

func (m *coverageModel) stop(req llm.CompletionRequest) string {
	if m.isExtract(req) && len(m.data(req)) > m.cutAt && !strings.Contains(m.data(req), "NOJSON") {
		return "max_tokens"
	}
	return "end_turn"
}

func (m *coverageModel) extractCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.extract)
}

func bigMarkdown() string {
	var b strings.Builder
	b.WriteString("# Platform\n\nThe Portal sends payments to the Ledger Store.\n\n")
	for i := 1; i <= 8; i++ {
		fmt.Fprintf(&b, "## Part %d\n\n", i)
		for j := 0; j < 40; j++ {
			fmt.Fprintf(&b, "Service %d talks to store %d over TLS, line %d of the description.\n", i, i, j)
		}
		b.WriteString("\n")
	}
	b.WriteString("## Huge operations log\n\n")
	for j := 0; j < 700; j++ {
		fmt.Fprintf(&b, "Operator step %d: rotate the key, check the store, record the change in the journal.\n", j)
	}
	return b.String()
}

func readCoverage(t *testing.T, session string) covLedger {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(session, "docsets", "docs", covFile))
	if err != nil {
		t.Fatal(err)
	}
	var l covLedger
	if err := json.Unmarshal(b, &l); err != nil {
		t.Fatal(err)
	}
	return l
}

func covDocByPath(l covLedger, p string) *covDoc {
	for _, d := range l.Docs {
		if d.Path == p {
			return d
		}
	}
	return nil
}

func TestSecurityReviewFullCoverage(t *testing.T) {
	f := newRoutingFixture(t)
	model := &coverageModel{cutAt: 9000}
	f.qwen.reply, f.qwen.stop = model.reply, model.stop
	conv, err := f.m.pg.CreateConversation("auto", "coverage review", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM llm_route_decisions WHERE conversation_id=$1`, conv.ID)
		_ = f.m.pg.DeleteConversation(conv.ID)
	})
	session := filepath.Join(f.m.dir, "sessions", f.s.convBusyKey(conv.ID))
	up := filepath.Join(session, "uploads")
	if err := os.MkdirAll(up, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"big.md":   bigMarkdown(),
		"small.md": "# Small\n\nThe Portal uses [the platform](big.html#part-1).\n",
		"bad.md":   "# Broken\n\nNOJSON marker: this document makes the model answer in prose.\n",
		"flow.svg": handDrawnSVG,
	} {
		if err := os.WriteFile(filepath.Join(up, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ctx := intercept.WithConvID(context.Background(), conv.ID)
	call := func(in string) (string, bool) {
		t.Helper()
		res, err := f.s.toolAnalyzeAttachment().Call(ctx, json.RawMessage(in), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	if out, isErr := call(`{"action":"docset_build"}`); isErr || !strings.Contains(out, "1 links between files") {
		t.Fatalf("build: %.1500s", out)
	}
	if out, isErr := call(`{"action":"security_review","coverage":"targeted"}`); !isErr || !strings.Contains(out, "needs paths") {
		t.Fatalf("targeted without paths: %s", out)
	}

	// 1. Full coverage: every section analyzed; cut answers split until they fit.
	out, isErr := call(`{"action":"security_review"}`)
	if isErr || !strings.Contains(out, "INCOMPLETE COVERAGE") {
		t.Fatalf("full review: %.3000s", out)
	}
	l := readCoverage(t, session)
	big := covDocByPath(l, "big.md")
	if l.Mode != modeFull || l.State != "completed" || big == nil || big.Status != stCompleted || big.SectionsDone != big.SectionsTotal || big.SectionsTotal < 10 {
		t.Fatalf("big.md: %+v (state %s)", big, l.State)
	}
	split := false
	for _, u := range big.Units {
		if u.Parts > 1 {
			split = true
		}
		if u.Status != stCompleted || u.Calls == 0 {
			t.Fatalf("unit %+v", u)
		}
	}
	if !split {
		t.Fatalf("no unit was split after a cut answer: %+v", big.Units)
	}
	bad := covDocByPath(l, "bad.md")
	if bad == nil || bad.Status != stFailed || !strings.Contains(bad.Reason, "not the requested JSON") {
		t.Fatalf("bad.md: %+v", bad)
	}
	svg := covDocByPath(l, "flow.svg")
	if svg == nil || svg.Status != stCompleted || !strings.Contains(svg.Vision, "nie zlecono") {
		t.Fatalf("flow.svg: %+v", svg)
	}
	for _, d := range l.Docs {
		for _, u := range d.Units {
			if u.Bytes > covUnitBytes+2048 {
				t.Fatalf("unit %s of %s is %d bytes", u.ID, d.Path, u.Bytes)
			}
		}
	}
	report := latestReport(t, session)
	for _, want := range []string{"### 0.1. Rzeczywisty zakres analizy", "UWAGA: analiza NIEPEŁNA", "Full Coverage", "| `bad.md`", "| błąd |",
		"raport dokumentu", "| Portal | Ledger Store | SQL over TLS |"} {
		if !strings.Contains(report, want) {
			t.Fatalf("report lacks %q:\n%.5000s", want, report)
		}
	}
	// The arrow matched by geometry is a hypothesis, never a documented fact.
	for _, line := range strings.Split(report, "\n") {
		if strings.Contains(line, "| Portal | Ledger Store | SQL over TLS |") && (!strings.Contains(line, "Hipoteza") || !strings.Contains(line, "niska")) {
			t.Fatalf("geometry flow row: %s", line)
		}
	}
	if _, err := os.Stat(filepath.Join(session, "docsets", "docs", "reports", "documents", "big.md.md")); err != nil {
		t.Fatalf("document report: %v", err)
	}
	// Every extraction input stays within the unit size; no input was clipped.
	model.mu.Lock()
	for _, d := range model.extract {
		if len(d) > covUnitBytes+4096 {
			t.Fatalf("extraction input of %d bytes", len(d))
		}
	}
	model.mu.Unlock()

	// 2. Resume: only the failed part runs again; everything else is reused.
	model.fixed.Store(true)
	before := model.extractCalls()
	out, isErr = call(`{"action":"review_resume"}`)
	if isErr || !strings.Contains(out, "FULL COVERAGE") {
		t.Fatalf("resume: %.3000s", out)
	}
	if n := model.extractCalls() - before; n != 1 {
		t.Fatalf("resume ran %d extraction call(s), want 1 (bad.md only)", n)
	}
	l = readCoverage(t, session)
	if !l.Complete || l.Reused == 0 || covDocByPath(l, "bad.md").Status != stCompleted {
		t.Fatalf("after resume: complete=%v reused=%d", l.Complete, l.Reused)
	}
	if report = latestReport(t, session); !strings.Contains(report, "Pełne pokrycie") {
		t.Fatalf("report after resume:\n%.3000s", report)
	}

	// 3. Quick review: the call limit leaves documents out, with the reason.
	out, _ = call(`{"action":"security_review","coverage":"quick","max_chunks":1,"language":"en"}`)
	l = readCoverage(t, session)
	skipped := 0
	for _, d := range l.Docs {
		if d.Status == stSkipped && strings.Contains(d.Reason, "not selected in the quick review") {
			skipped++
		}
	}
	if l.Mode != modeQuick || skipped == 0 || l.Complete || !strings.Contains(latestReport(t, session), "Quick Review") {
		t.Fatalf("quick: skipped=%d %.2000s", skipped, out)
	}

	// 4. Background: the call returns while the review runs; status, a second
	// start and cancel behave; resume finishes it.
	if err := os.WriteFile(filepath.Join(up, "new.md"), []byte("# New\n\nA new service appears.\n\n## More\n\nAnother part.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, isErr := call(`{"action":"docset_build"}`); isErr {
		t.Fatalf("rebuild: %s", out)
	}
	gate := make(chan struct{})
	model.mu.Lock()
	model.gate = gate
	model.mu.Unlock()
	out, isErr = call(`{"action":"security_review","wait_seconds":0}`)
	if isErr || !strings.Contains(out, "continues in the background") {
		t.Fatalf("background start: %.2000s", out)
	}
	if out, _ = call(`{"action":"review_status"}`); !strings.Contains(out, "running in the background") {
		t.Fatalf("status: %.1500s", out)
	}
	if out, _ = call(`{"action":"security_review","wait_seconds":0}`); !strings.Contains(out, "already running") {
		t.Fatalf("second start: %.1500s", out)
	}
	if out, isErr = call(`{"action":"docset_build"}`); !isErr || !strings.Contains(out, "running in the background") {
		t.Fatalf("rebuild during a review: %.500s", out)
	}
	j := runningReviewJob(conv.ID, "docs")
	if j == nil {
		t.Fatal("no running job")
	}
	j.mu.Lock()
	j.userStop = true
	j.mu.Unlock()
	j.cancel()
	model.mu.Lock()
	model.gate = nil
	model.mu.Unlock()
	close(gate)
	select {
	case <-j.done:
	case <-time.After(time.Minute):
		t.Fatal("the cancelled review did not stop")
	}
	l = readCoverage(t, session)
	if l.State != "cancelled" || covDocByPath(l, "new.md") == nil || covDocByPath(l, "new.md").Status == stCompleted {
		t.Fatalf("cancelled run: state %s new.md %+v", l.State, covDocByPath(l, "new.md"))
	}
	if out, _ = call(`{"action":"review_status"}`); !strings.Contains(out, "cancelled") {
		t.Fatalf("status after cancel: %.1500s", out)
	}
	out, isErr = call(`{"action":"review_resume"}`)
	l = readCoverage(t, session)
	if isErr || !l.Complete || covDocByPath(l, "new.md").Status != stCompleted {
		t.Fatalf("resume after cancel: %.2500s", out)
	}
}

// An installed agent still on the first default prompt moves to the current
// one; a prompt the user edited is kept.
func TestSecurityArchitectPromptUpgrade(t *testing.T) {
	f := newRoutingFixture(t)
	if err := f.s.seedSecurityArchitect(); err != nil {
		t.Fatal(err)
	}
	current := func() string {
		var text string
		if err := f.m.pg.QueryRow(`SELECT p.template_text FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.key=$1`, db.SecurityArchitectAgentKey).Scan(&text); err != nil {
			t.Fatal(err)
		}
		return text
	}
	setPrompt := func(text string) {
		var id int64
		if err := f.m.pg.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
			SELECT id,(SELECT COALESCE(MAX(version),0)+1 FROM agent_prompts WHERE agent_id=agents.id),$2,'test','test' FROM agents WHERE key=$1 RETURNING id`,
			db.SecurityArchitectAgentKey, text).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if _, err := f.m.pg.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE key=$2`, id, db.SecurityArchitectAgentKey); err != nil {
			t.Fatal(err)
		}
		_, _ = f.m.pg.Exec(`DELETE FROM settings WHERE key='security_architect_prompt_v2'`)
	}
	t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM settings WHERE key='security_architect_prompt_v2'`) })
	setPrompt(agent.SecurityArchitectPromptV1)
	f.s.upgradeSecurityArchitectPrompt()
	if current() != agent.SecurityArchitectDefaultPrompt {
		t.Fatal("the unchanged v1 prompt was not upgraded")
	}
	setPrompt(agent.SecurityArchitectPromptV1 + "\nMy own rule.")
	f.s.upgradeSecurityArchitectPrompt()
	if !strings.HasSuffix(current(), "My own rule.") {
		t.Fatal("an edited prompt was replaced")
	}
}
