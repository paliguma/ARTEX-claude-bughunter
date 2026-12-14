package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
)

const docsGraphviz = `<svg xmlns="http://www.w3.org/2000/svg"><title>Flow</title>
<g class="node" id="n1"><title>gw</title><text>API Gateway</text></g>
<g class="node" id="n2"><title>pay</title><text>Payments Service</text></g>
<g class="node" id="n3"><title>ledger</title><text>Ledger Archive</text></g>
<g class="edge" id="e1"><title>gw-&gt;pay</title><text>mTLS</text></g></svg>`

func docsZip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	add := func(name, body string) {
		fw, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write([]byte(body))
	}
	add("arch/overview.md", "# Overview\n\nThe API Gateway forwards requests to the Payments Service.\nSee [auth](../security/auth.md#token-lifetime), [old](missing.md) and ![flow](../diagrams/flow.svg).\n\n## Deployment\n\nRuns in one Kubernetes cluster.\n")
	add("security/auth.md", "# Auth\n\n## Token lifetime\n\nTokens are JWT and live 15 minutes.\n\n## Roles\n\nAdmins manage users.\n")
	add("secrets/creds.md", "# Credentials\n\nclient_secret = hunter2hunter2SECRET\n")
	add("diagrams/flow.svg", docsGraphviz)
	add("../escape.md", "# escaped\n")
	add("tools/run.sh", "#!/bin/sh\n")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

var firstRefRE = regexp.MustCompile(`\b(S\d+)\b`)

// docReply plays the models of the review pipeline with JSON answers.
func docReply(req llm.CompletionRequest) string {
	sys := strings.Join(req.System, "\n")
	in := req.Messages[0].Text()
	data := in
	if i := strings.Index(in, "DATA BEGIN"); i >= 0 {
		data = in[i:] // refs in the instructions are examples
	}
	ref := "S1"
	if m := firstRefRE.FindString(data); m != "" {
		ref = m
	}
	switch {
	case strings.Contains(sys, "Task: classify"):
		ids := regexp.MustCompile(`(?m)^(F\d+) \|`).FindAllStringSubmatch(in, -1)
		var out []string
		for _, m := range ids {
			out = append(out, fmt.Sprintf(`{"file":%q,"category":"architecture_overview","security_relevance":"high","topics":["auth"]}`, m[1]))
		}
		return "[" + strings.Join(out, ",") + "]"
	case strings.Contains(sys, "Task: extract"):
		return fmt.Sprintf("```json\n{\"components\":[{\"name\":\"API Gateway\",\"type\":\"gateway\",\"refs\":[%q],\"evidence\":\"documented\"},{\"name\":\"Ghost\",\"refs\":[\"S999\"],\"evidence\":\"documented\"}],"+
			"\"data_flows\":[{\"from\":\"API Gateway\",\"to\":\"Payments Service\",\"data\":\"payment requests\",\"refs\":[%q],\"evidence\":\"documented\"}],"+
			"\"trust_boundaries\":[{\"name\":\"Internet edge\",\"between\":[\"Internet\",\"API Gateway\"],\"refs\":[%q]}],"+
			"\"authentication\":[{\"component\":\"API Gateway\",\"mechanism\":\"JWT\",\"refs\":[%q],\"evidence\":\"documented\"}],"+
			"\"gaps\":[{\"topic\":\"token revocation\",\"details\":\"not described\",\"refs\":[%q]}]}\n```", ref, ref, ref, ref, ref)
	case strings.Contains(sys, "security architect"):
		if strings.Contains(in, "QUESTION:") {
			return fmt.Sprintf("DOCUMENTED FACTS: tokens live 15 minutes [%s]. MISSING INFORMATION: revocation [S999].", ref)
		}
		return fmt.Sprintf(`{"threats":[{"id":"T1","stride":"Spoofing","target":"API Gateway","title":"Stolen JWT replay","description":"tokens valid 15 minutes","evidence_type":"fact","confidence":"high","likelihood":4,"impact":5,"refs":[%q],"asvs":["V3.5.3"],"mitigation":"bind tokens"},`+
			`{"id":"T2","stride":"I","target":"Payments Service","title":"Unencrypted ledger","evidence_type":"fact","confidence":"low","likelihood":"medium","impact":"3","refs":[]}],`+
			`"missing_requirements":[{"asvs":"V7.1","title":"Security logging","status":"missing","evidence_type":"missing_information","confidence":"medium","refs":[]}],`+
			`"inconsistencies":[],"recommendations":[{"id":"R9","title":"Short-lived bound tokens","priority":"P1","threats":["T1"],"refs":[%q]}],`+
			`"questions":[{"question":"How are tokens revoked?","why":"not documented","refs":[%q]}]}`, ref, ref, ref)
	case strings.Contains(sys, "quality check"):
		return "- every finding has a source"
	}
	return "answer"
}

func TestSecurityReviewOfDocumentationSet(t *testing.T) {
	f := newRoutingFixture(t)
	f.qwen.reply, f.sub.reply = docReply, docReply
	conv, err := f.m.pg.CreateConversation("auto", "synthetic documentation review", nil)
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
	if err := os.WriteFile(filepath.Join(up, "docs.zip"), docsZip(t), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(up, "extra.svg"), []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="x()"><script>x()</script><text>Edge Proxy</text></svg>`), 0o644); err != nil {
		t.Fatal(err)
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

	// 1. Build: ZIP structure kept, traversal and non-documentation entries skipped.
	out, isErr := call(`{"action":"docset_build"}`)
	if isErr || !strings.Contains(out, "3 Markdown and 2 SVG files") || !strings.Contains(out, "1 broken links") || !strings.Contains(out, "1 files flagged as sensitive") {
		t.Fatalf("build: %.2500s", out)
	}
	if !strings.Contains(out, "path traversal") || !strings.Contains(out, "not a documentation file") || !strings.Contains(out, `"path":"security/auth.md"`) {
		t.Fatalf("build summary: %.2500s", out)
	}
	for _, p := range []string{filepath.Join(session, "escape.md"), filepath.Join(session, "docsets", "escape.md"), filepath.Join(session, "docsets", "docs", "escape.md")} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("%s written outside the set", p)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(up, "extra.svg")); !strings.Contains(string(b), "<script>") {
		t.Fatal("the original upload was changed")
	}

	// 2. Search and read in code.
	out, _ = call(`{"action":"docset_search","query":"token lifetime"}`)
	if !strings.Contains(out, "security/auth.md#L3-L6 (§ Auth > Token lifetime)") {
		t.Fatalf("search: %.1500s", out)
	}
	out, _ = call(`{"action":"docset_read","path":"security/auth.md","section":"token-lifetime"}`)
	if !strings.Contains(out, "5| Tokens are JWT and live 15 minutes.") {
		t.Fatalf("read: %.1500s", out)
	}
	out, _ = call(`{"action":"docset_read","path":"extra.svg"}`)
	if !strings.Contains(out, "Edge Proxy") || !strings.Contains(out, "never executed") {
		t.Fatalf("read svg: %.1500s", out)
	}

	// 3. Default policy: nothing reaches the remote profile, even with routes set.
	f.route(t, "doc_classify", &f.claude, true)
	f.route(t, "architecture_review", &f.claude, true)
	f.route(t, "report_qa", &f.claude, true)
	out, isErr = call(`{"action":"security_review","quality_review":true,"vision":true}`)
	if isErr || f.sub.calls() != 0 {
		t.Fatalf("default policy: claude calls %d; %.2000s", f.sub.calls(), out)
	}
	if !strings.Contains(out, "STRIDE threats") || !strings.Contains(out, "reports/security-review-") {
		t.Fatalf("review: %.2500s", out)
	}
	report := latestReport(t, session)
	for _, want := range []string{"## 1. Inwentaryzacja komponentów", "## 2. Mapa zależności", "## 3. Granice zaufania", "## 4. Macierz zagrożeń STRIDE",
		"## 5. Macierz ryzyka", "## 6. Brakujące wymagania bezpieczeństwa (OWASP ASVS)", "## 7. Rekomendacje naprawcze", "## 8. Pytania do właściciela systemu",
		"overview.md#L1-L5 (§ Overview)", "Podszywanie (S)", "(obniżono z „faktu”: brak poprawnego źródła)", "| C2 | Ghost | – | – | – | tekst | Hipoteza |", "Odrzucone odwołania modeli do nieistniejących źródeł",
		"odnośnik do nieistniejącego pliku „missing.md”", "element diagramu „Ledger Archive”", "```mermaid", "| T1 | Podszywanie (S)", "20 krytyczne",
		"`secrets/creds.md` (secret_assignment)", "## 10. Ocena jakości raportu", "Brak informacji"} {
		if !strings.Contains(report, want) {
			t.Fatalf("report lacks %q:\n%.6000s", want, report)
		}
	}
	if strings.Contains(report, "hunter2") {
		t.Fatal("a secret value reached the report")
	}

	// 4. remote_allowed: non-sensitive classification may go remote; any call
	// whose input holds the sensitive file stays local.
	if err := f.m.pg.SetConversationLLMPrivacy(conv.ID, "remote_allowed"); err != nil {
		t.Fatal(err)
	}
	qBefore := f.qwen.calls()
	out, _ = call(`{"action":"security_review","quality_review":true}`)
	if f.sub.calls() == 0 {
		t.Fatalf("remote classification did not run: %.2000s", out)
	}
	for i, req := range f.sub.reqs {
		text := req.Messages[0].Text()
		if strings.Contains(text, "hunter2") || strings.Contains(text, "secrets/creds.md") {
			t.Fatalf("remote request %d carried the sensitive file", i)
		}
		if strings.Contains(strings.Join(req.System, ""), "security architect") || strings.Contains(strings.Join(req.System, ""), "quality check") {
			t.Fatalf("remote request %d ran a whole-set job while a sensitive file was in scope", i)
		}
	}
	// Unit results are reused by content (no model call); the stages that
	// still hold the sensitive file are forced local.
	if !strings.Contains(out, "forced to local models") || !strings.Contains(out, "reused from earlier runs") || f.qwen.calls() < qBefore {
		t.Fatalf("forced-local / reuse not reported: %.2500s", out)
	}

	// 5. The sensitive directory left out: the cross-document review may run remotely.
	subBefore := f.sub.calls()
	out, _ = call(`{"action":"security_review","paths":["arch","security","diagrams"],"classify":false,"language":"en"}`)
	sawReview := false
	for _, req := range f.sub.reqs[subBefore:] {
		if strings.Contains(strings.Join(req.System, ""), "security architect") {
			sawReview = true
		}
	}
	if !sawReview || !strings.Contains(latestReport(t, session), "## 4. STRIDE threat matrix") {
		t.Fatalf("remote review without sensitive files: %.2000s", out)
	}

	// 6. A question over several documents, answered with resolved sources.
	out, _ = call(`{"action":"docset_ask","question":"How long do tokens live and how are they revoked?"}`)
	if !strings.Contains(out, "security/auth.md#L") || !strings.Contains(out, "do not exist in the set") {
		t.Fatalf("ask: %.2500s", out)
	}
	var n int
	if err := f.m.pg.QueryRow(`SELECT count(DISTINCT job_kind) FROM llm_route_decisions WHERE conversation_id=$1 AND job_kind IN ('doc_extract','doc_classify','architecture_review','report_qa')`, conv.ID).Scan(&n); err != nil || n != 4 {
		t.Fatalf("audited job kinds = %d %v", n, err)
	}
	out, _ = call(`{"action":"report","chunk":0}`)
	if !strings.Contains(out, "part 1 of") {
		t.Fatalf("report action: %.500s", out)
	}
}

func latestReport(t *testing.T, session string) string {
	t.Helper()
	dir := filepath.Join(session, "docsets", "docs", "reports")
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("no report: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, entries[len(entries)-1].Name()))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A Security Architect conversation starts local_only, and one without an
// explicit policy is treated as local_only by the documentation jobs.
func TestSecurityArchitectConversationIsLocal(t *testing.T) {
	f := newRoutingFixture(t)
	if err := f.s.seedSecurityArchitect(); err != nil {
		t.Fatal(err)
	}
	a, err := f.m.pg.GetAgentByKey(db.SecurityArchitectAgentKey)
	if err != nil || a == nil || !a.Enabled {
		t.Fatalf("agent not seeded: %v %+v", err, a)
	}
	c, err := f.m.pg.CreateConversation(db.SecurityArchitectAgentKey, "review", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.m.pg.DeleteConversation(c.ID) })
	if sc := f.s.docsetScope(c.ID); !sc.ForceLocal {
		t.Fatal("an inherit policy must be treated as local_only")
	}
	f.s.defaultConversationPrivacy(c)
	if p, _ := f.m.pg.ConversationLLMPrivacy(c.ID); p != "local_only" {
		t.Fatalf("policy = %q", p)
	}
	if err := f.m.pg.SetConversationLLMPrivacy(c.ID, "remote_allowed"); err != nil {
		t.Fatal(err)
	}
	if sc := f.s.docsetScope(c.ID); sc.ForceLocal {
		t.Fatal("an explicit remote_allowed must be honored")
	}
	pol, err := f.s.llmJobPolicy(llmJobScope{ConversationID: c.ID, ForceLocal: true})
	if err != nil || pol != "local_only" {
		t.Fatalf("ForceLocal policy = %q %v", pol, err)
	}
}
