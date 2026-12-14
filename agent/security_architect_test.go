package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func namedTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{Name: name, Description: name, Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		}})
}

// The Security Architect agent gets analyze_attachment and nothing else,
// whatever the augment hook (skills, MCP) offers: no base tools, no WebFetch,
// no deferred tools.
func TestSecurityArchitectToolsAreOfflineOnly(t *testing.T) {
	key := db.SecurityArchitectAgentKey
	if !IsOfflineChatAgent(key) || IsOfflineChatAgent("auto") || IsOfflineChatAgent("pentest") {
		t.Fatal("offline agent classification")
	}
	if base := chatBaseTools(key, t.TempDir()); len(base) != 0 {
		t.Fatalf("offline agent got base tools: %d", len(base))
	}
	prev := ToolAugment()
	t.Cleanup(func() { SetToolAugment(prev) })
	SetToolAugment(func(ctx context.Context, agentKey string) ([]actool.CoreTool, DeferredInfo, func()) {
		return []actool.CoreTool{namedTool("analyze_attachment"), namedTool("Skill"), namedTool("mcp__net__fetch"), namedTool("Bash"), namedTool("spawn_task")},
			DeferredInfo{Deferred: []string{"mcp__net__fetch"}, GlobalNames: []string{"mcp__net__fetch"}, SkillIndex: "skills: x"}, nil
	})
	tools, def, cleanup := assembleChatTools(context.Background(), key, t.TempDir(), "127.0.0.1:1", "")
	if cleanup != nil {
		cleanup()
	}
	var names []string
	for _, tl := range tools {
		names = append(names, tl.Name())
	}
	if strings.Join(names, ",") != "analyze_attachment" {
		t.Fatalf("offline agent tools = %v", names)
	}
	if len(def.Deferred) != 0 || len(def.GlobalNames) != 0 || def.SkillIndex != "" || def.Unlock != nil || def.UnlockSkill != nil {
		t.Fatalf("offline agent kept deferred tools: %+v", def)
	}
	// An ordinary custom agent still gets its base tools and WebFetch.
	tools, _, _ = assembleChatTools(context.Background(), "my-agent", t.TempDir(), "127.0.0.1:1", "")
	if len(tools) <= 5 {
		t.Fatalf("custom agent lost its tools: %d", len(tools))
	}
	if sys := chatSystem(key, "/data", "/data/sessions/conv-1"); strings.Contains(sys, "/data/sessions/conv-1") {
		t.Fatal("offline agent prompt advertises a working directory")
	}
}

func TestVisionProviderRequest(t *testing.T) {
	png := []byte("\x89PNG\r\n\x1a\nfake")
	var got map[string]any
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		auth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"components\":[]}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":7,"completion_tokens":3}}`))
	}))
	defer srv.Close()
	p, err := NewVisionProvider(Config{Format: llm.FormatOpenAI, BaseURL: srv.URL + "/v1", APIKey: "k", Model: "vl"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithVisionImages(context.Background(), [][]byte{png})
	msg, stop, usage, err := p.Complete(ctx, llm.CompletionRequest{System: []string{"sys"}, Messages: []llm.Message{llm.UserText("labels")}, MaxTokens: 100})
	if err != nil || msg.Text() != `{"components":[]}` || stop != "end_turn" || usage.InputTokens != 7 {
		t.Fatalf("complete: %v %q %q %+v", err, msg.Text(), stop, usage)
	}
	if auth != "Bearer k" || got["model"] != "vl" || got["max_tokens"] != float64(100) {
		t.Fatalf("request: auth %q body %v", auth, got)
	}
	msgs := got["messages"].([]any)
	user := msgs[1].(map[string]any)["content"].([]any)
	img := user[1].(map[string]any)["image_url"].(map[string]any)["url"].(string)
	if !strings.HasPrefix(img, "data:image/png;base64,") {
		t.Fatalf("image part = %q", img)
	}
	if _, _, _, err := p.Complete(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("x")}, Tools: []llm.ToolSchema{{Name: "Bash"}}}); err == nil {
		t.Fatal("tools accepted")
	}
	if _, err := NewVisionProvider(Config{Format: FormatClaudeOAuth}); err == nil {
		t.Fatal("subscription profile accepted for images")
	}
	if _, err := NewVisionProvider(Config{Format: llm.FormatOpenAI}); err == nil {
		t.Fatal("a profile without base URL must not fall back to a public endpoint")
	}
	bad := WithVisionImages(context.Background(), [][]byte{[]byte("<svg/>")})
	if _, _, _, err := p.Complete(bad, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("x")}}); err == nil {
		t.Fatal("non-PNG image accepted")
	}
}
