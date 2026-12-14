package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"strings"

	"github.com/Autumn-27/norma/llm"
)

// Vision input for offline jobs (diagram_vision).
//
// The provider layer carries text only. A routed diagram_vision job attaches
// PNG images through the context (WithVisionImages) and runs on a
// visionProvider: one non-streaming OpenAI Chat Completions request whose
// user message carries the text and the images as data: URIs. The HTTP client
// is the same one NewProvider builds (proxy, guarded transport, same-origin
// redirects), so the request can only reach the profile's own endpoint. The
// server wraps it with the LLM recorder like any profile provider.

const (
	maxVisionImages     = 4
	maxVisionImageBytes = 8 << 20
	maxVisionResponse   = 8 << 20
)

type visionImagesKey struct{}

// WithVisionImages attaches PNG images to the next completion of a vision
// provider on ctx.
func WithVisionImages(ctx context.Context, pngs [][]byte) context.Context {
	return context.WithValue(ctx, visionImagesKey{}, pngs)
}

func visionImagesFrom(ctx context.Context) [][]byte {
	v, _ := ctx.Value(visionImagesKey{}).([][]byte)
	return v
}

// ErrVisionUnsupported is returned for a profile whose wire format cannot
// carry images here.
var ErrVisionUnsupported = errors.New("this profile's API format cannot carry images (needs an OpenAI-compatible or Ollama profile)")

type visionProvider struct {
	client    *http.Client
	baseURL   string
	apiKey    string
	model     string
	maxTokens string // request field for the output cap
}

// NewVisionProvider builds the image-capable provider for an OpenAI-compatible
// (or Ollama) profile. Other formats return ErrVisionUnsupported.
func NewVisionProvider(c Config) (llm.Provider, error) {
	if c.Format != llm.FormatOpenAI && c.Format != FormatOllama {
		return nil, ErrVisionUnsupported
	}
	baseURL, apiKey := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/"), c.APIKey
	if c.Format == FormatOllama {
		if baseURL == "" {
			baseURL = strings.TrimRight(DefaultOllamaBaseURL, "/")
		}
		if strings.TrimSpace(apiKey) == "" {
			apiKey = ollamaPlaceholderKey
		}
	}
	if baseURL == "" {
		// Never fall back to a public endpoint chosen by an SDK default.
		return nil, errors.New("the profile has no base URL")
	}
	client, err := quotaAwareHTTPClient(c.Proxy, "", c.UserAgent)
	if err != nil {
		return nil, err
	}
	if c.HTTPTransport != nil {
		qt := client.Transport.(quotaAwareTransport)
		qt.base = c.HTTPTransport
		client.Transport = qt
	}
	if c.RedirectPolicy != nil {
		client.CheckRedirect = c.RedirectPolicy.CheckRedirect
	} else {
		client.CheckRedirect = sameOriginRedirect
	}
	field := "max_tokens"
	if c.MaxTokensField == "max_completion_tokens" {
		field = c.MaxTokensField
	}
	return &visionProvider{client: client, baseURL: baseURL, apiKey: apiKey, model: c.Model, maxTokens: field}, nil
}

func (p *visionProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, errors.New("vision provider: streaming is not supported"))
	}
}

// Complete sends one request. Tools are refused: a vision job never acts.
func (p *visionProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if len(req.Tools) > 0 {
		return llm.Message{}, "", llm.Usage{}, errors.New("vision provider: tools are not allowed")
	}
	images := visionImagesFrom(ctx)
	if len(images) > maxVisionImages {
		return llm.Message{}, "", llm.Usage{}, fmt.Errorf("vision provider: at most %d images", maxVisionImages)
	}
	type part struct {
		Type     string            `json:"type"`
		Text     string            `json:"text,omitempty"`
		ImageURL map[string]string `json:"image_url,omitempty"`
	}
	type msg struct {
		Role    string `json:"role"`
		Content any    `json:"content"`
	}
	var msgs []msg
	if sys := strings.Join(req.System, "\n\n"); sys != "" {
		msgs = append(msgs, msg{Role: "system", Content: sys})
	}
	for i, m := range req.Messages {
		var parts []part
		for _, b := range m.Content {
			if b.Type == llm.BlockText && b.Text != "" {
				parts = append(parts, part{Type: "text", Text: b.Text})
			}
		}
		if i == len(req.Messages)-1 && m.Role == llm.RoleUser {
			for _, img := range images {
				if len(img) == 0 || len(img) > maxVisionImageBytes || !bytes.HasPrefix(img, []byte("\x89PNG\r\n\x1a\n")) {
					return llm.Message{}, "", llm.Usage{}, errors.New("vision provider: images must be PNG files of at most 8 MiB")
				}
				parts = append(parts, part{Type: "image_url", ImageURL: map[string]string{"url": "data:image/png;base64," + base64.StdEncoding.EncodeToString(img)}})
			}
		}
		msgs = append(msgs, msg{Role: string(m.Role), Content: parts})
	}
	body := map[string]any{"model": p.model, "messages": msgs, "stream": false}
	if req.MaxTokens > 0 {
		body[p.maxTokens] = req.MaxTokens
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/chat/completions", bytes.NewReader(raw))
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	hr.Header.Set("content-type", "application/json")
	hr.Header.Set("accept", "application/json")
	hr.Header.Set("authorization", "Bearer "+p.apiKey)
	resp, err := p.client.Do(hr)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxVisionResponse+1))
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	if len(data) > maxVisionResponse {
		return llm.Message{}, "", llm.Usage{}, errors.New("vision provider: response too large")
	}
	if resp.StatusCode/100 != 2 {
		return llm.Message{}, "", llm.Usage{}, fmt.Errorf("vision provider: status %d: %s", resp.StatusCode, clipVisionError(data))
	}
	return parseVisionResponse(data)
}

func parseVisionResponse(data []byte) (llm.Message, string, llm.Usage, error) {
	var r struct {
		Choices []struct {
			Message struct {
				// A string on most servers; some return a list of parts.
				Content   json.RawMessage `json:"content"`
				Refusal   string          `json:"refusal"`
				Reasoning string          `json:"reasoning"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return llm.Message{}, "", llm.Usage{}, fmt.Errorf("vision provider: invalid response: %w", err)
	}
	if r.Error != nil {
		return llm.Message{}, "", llm.Usage{}, fmt.Errorf("vision provider: %s", r.Error.Message)
	}
	if len(r.Choices) == 0 {
		return llm.Message{}, "", llm.Usage{}, errors.New("vision provider: empty response")
	}
	c := r.Choices[0]
	stop := "end_turn"
	if c.FinishReason == "length" {
		stop = "max_tokens"
	}
	text := visionContentText(c.Message.Content)
	if text == "" && c.Message.Refusal != "" {
		return llm.Message{}, "", llm.Usage{}, fmt.Errorf("vision provider: the model refused: %s", clipVisionError([]byte(c.Message.Refusal)))
	}
	if text == "" && stop == "max_tokens" {
		// A reasoning model spent the whole output budget before answering.
		return llm.Message{}, stop, llm.Usage{InputTokens: r.Usage.PromptTokens, OutputTokens: r.Usage.CompletionTokens},
			errors.New("vision provider: the output limit was reached before any answer (reasoning used the whole budget)")
	}
	msg := llm.Message{Role: llm.RoleAssistant}
	if text != "" {
		msg.Content = []llm.ContentBlock{llm.TextBlock(text)}
	}
	return msg, stop, llm.Usage{InputTokens: r.Usage.PromptTokens, OutputTokens: r.Usage.CompletionTokens}, nil
}

// visionContentText reads message content given as a string or as a list of
// {"type":"text","text":...} parts.
func visionContentText(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &parts) == nil {
		var b strings.Builder
		for _, p := range parts {
			if p.Text != "" && (p.Type == "" || p.Type == "text" || p.Type == "output_text") {
				b.WriteString(p.Text)
			}
		}
		return b.String()
	}
	return ""
}

func clipVisionError(b []byte) string {
	s := strings.ToValidUTF8(string(b), "?")
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}
