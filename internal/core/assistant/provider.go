package assistant

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/netguard"
)

// Bounds on a provider's answer (T153).
const (
	maxAnswerBytes = 96 << 10
	maxStreamBytes = 8 << 20
	maxEventBytes  = 1 << 20
	maxTokens      = 16_000
)

// anthropicVersion is the Messages API version the Claude requests are written
// for.
const anthropicVersion = "2026-10-21"

// fallbackModels are the models that take a server-side fallback when their
// safety classifiers decline a request.
var fallbackModels = []string{"claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-6", "claude-opus-5-5",
	"claude-opus-5", "claude-sonnet-5-6", "claude-sonnet-5-5"}

// failure is an error whose text may be shown to the user. It never holds the
// key or anything the provider sent.
type failure string

func (f failure) Error() string { return string(f) }

const (
	errRefused  = failure("The model declined this request.")
	errBadReply = failure("The provider’s answer could not be read. Check that the address and the provider match.")
	errCutShort = failure("The provider’s answer ended early.")
	errTooLong  = failure("The answer is too long.")
)

// statusFailure explains a provider's HTTP status.
func statusFailure(code int) failure {
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return "The provider refused the API key."
	case code == http.StatusNotFound:
		return "The provider knows no such model or address."
	case code == http.StatusTooManyRequests:
		return "The provider’s rate limit or quota is reached. Try again later."
	case code >= 300 && code < 400:
		return "The provider’s address redirects. Enter the address it redirects to."
	case code >= 500:
		return "The provider has a problem or is overloaded. Try again later."
	default:
		return failure("The provider refused the request (HTTP " + strconv.Itoa(code) + "). Check the model name and the API key.")
	}
}

// httpClient dials only what the guard allows, never through a proxy and never
// after a redirect (T151).
func (s *Service) httpClient(local, loopbackOnly bool) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			ForceAttemptHTTP2: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				host, p, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, fmt.Errorf("dialling the provider: %w", err)
				}
				port, err := strconv.Atoi(p)
				if err != nil {
					return nil, fmt.Errorf("dialling the provider: %w", err)
				}
				if loopbackOnly && !loopbackHost(host) {
					return nil, netguard.ErrDenied
				}
				if local && slices.Contains(s.OwnPorts, port) && s.onThisComputer(ctx, host) {
					return nil, netguard.ErrDenied
				}
				if local {
					return s.Guard.DialLocal(ctx, host, port)
				}
				c, _, err := s.Guard.Dial(ctx, host, port)
				return c, err
			},
			TLSHandshakeTimeout:    dialTimeout,
			ResponseHeaderTimeout:  2 * time.Minute,
			MaxResponseHeaderBytes: 64 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// takesFallback reports whether a request asks the provider to let another of
// its models answer when this one declines: only the Claude API itself.
func takesFallback(cfg Config) bool {
	return cfg.Provider == ProviderClaude && cfg.BaseURL == DefaultClaudeURL && slices.Contains(fallbackModels, cfg.Model)
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// newRequest builds the streaming request for p. key may be empty.
func newRequest(ctx context.Context, cfg Config, p Preview, key []byte) (*http.Request, error) {
	ep, err := parseEndpoint(cfg.Provider, cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"model": cfg.Model, "stream": true}
	header := http.Header{"Content-Type": {"application/json"}, "Accept": {"text/event-stream"}}
	if cfg.Provider == ProviderClaude {
		ep.url.Path += "/v1/messages"
		body["max_tokens"] = maxTokens
		body["system"] = p.System
		body["messages"] = []message{{"user", p.Message}}
		header.Set("Anthropic-Version", anthropicVersion)
		if len(key) > 0 {
			header.Set("X-Api-Key", string(key))
		}
		if takesFallback(cfg) {
			body["fallbacks"] = "default"
			header.Set("Anthropic-Beta", "server-side-fallback-2026-07-01")
		}
	} else {
		ep.url.Path += "/chat/completions"
		body["messages"] = []message{{"system", p.System}, {"user", p.Message}}
		if cfg.Provider == ProviderOpenAI {
			body["max_completion_tokens"] = maxTokens
		} else {
			body["max_tokens"] = maxTokens
		}
		if len(key) > 0 {
			header.Set("Authorization", "Bearer "+string(key))
		}
	}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("building the request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.url.String(), bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("building the request: %w", err)
	}
	req.Header = header
	return req, nil
}

// ask sends p and passes the answer's text to emit as it arrives. It reports
// whether the answer was cut at the length limit.
func (s *Service) ask(ctx context.Context, cfg Config, p Preview, key []byte, emit func(string) error) (bool, error) {
	req, err := newRequest(ctx, cfg, p, key)
	if err != nil {
		return false, err
	}
	res, err := s.httpClient(cfg.Provider == ProviderLocal, len(key) > 0 && req.URL.Scheme == "http").Do(req)
	if err != nil {
		return false, failure("The provider cannot be reached at its address.")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return false, statusFailure(res.StatusCode)
	}
	return readStream(io.LimitReader(res.Body, maxStreamBytes), cfg.Provider == ProviderClaude, emit)
}

// event covers the fields read from both kinds of stream.
type event struct {
	// Claude.
	Type  string `json:"type"`
	Delta struct {
		Type       string `json:"type"`
		Text       string `json:"text"`
		StopReason string `json:"stop_reason"`
	} `json:"delta"`
	// OpenAI-compatible.
	Choices []struct {
		Delta struct {
			Content string `json:"content"`
		} `json:"delta"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Error json.RawMessage `json:"error"`
}

// readStream reads a server-sent event stream of either kind. An answer that
// does not say it is complete is an error, never a short success.
func readStream(r io.Reader, claude bool, emit func(string) error) (truncated bool, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), maxEventBytes)
	finished := false
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data:")
		if !ok {
			continue
		}
		data = strings.TrimSpace(data)
		if data == "[DONE]" {
			if claude {
				return false, errBadReply
			}
			return truncated, nil
		}
		var e event
		if err := json.Unmarshal([]byte(data), &e); err != nil {
			return false, errBadReply
		}
		if e.Type == "error" || len(e.Error) > 0 && string(e.Error) != "null" {
			return false, failure("The provider reported an error while answering. Try again later.")
		}
		text, stop := "", ""
		if claude {
			switch e.Type {
			case "content_block_delta":
				if e.Delta.Type == "text_delta" {
					text = e.Delta.Text
				}
			case "message_delta":
				stop = e.Delta.StopReason
			case "message_stop":
				if !finished {
					return false, errBadReply
				}
				return truncated, nil
			}
		} else if len(e.Choices) > 0 {
			text, stop = e.Choices[0].Delta.Content, e.Choices[0].FinishReason
		}
		if text != "" {
			if err := emit(text); err != nil {
				return false, err
			}
		}
		switch stop {
		case "":
		case "refusal", "content_filter":
			return false, errRefused
		case "max_tokens", "length", "model_context_window_exceeded":
			finished, truncated = true, true
		default:
			finished = true
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return false, errBadReply
		}
		return false, errCutShort
	}
	// Some OpenAI-compatible servers end without [DONE].
	if !claude && finished {
		return truncated, nil
	}
	return false, errCutShort
}
