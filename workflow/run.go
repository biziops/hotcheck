package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"reflect"
	"strings"
	"time"
)

type Actors struct{ A, B, APIKey string }

func resolve(v any, vars map[string]string) (any, error) {
	switch x := v.(type) {
	case string:
		if strings.HasPrefix(x, "$") {
			r, ok := vars[x]
			if !ok {
				return nil, errors.New("undefined workflow variable")
			}
			return r, nil
		}
	case []any:
		out := make([]any, len(x))
		for i, v := range x {
			r, err := resolve(v, vars)
			if err != nil {
				return nil, err
			}
			out[i] = r
		}
		return out, nil
	case map[string]any:
		out := map[string]any{}
		for k, v := range x {
			r, err := resolve(v, vars)
			if err != nil {
				return nil, err
			}
			out[k] = r
		}
		return out, nil
	}
	return v, nil
}

func (p *Program) execute(ctx context.Context, s step, a Actors, vars map[string]string) error {
	payload, err := resolve(s.Body.Payload, vars)
	if err != nil {
		return err
	}
	if err = s.request.Validate(payload); err != nil {
		return errors.New("request schema mismatch")
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return errors.New("invalid payload")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(data))
	if err != nil {
		return errors.New("invalid request")
	}
	token := a.A
	if s.Actor == "b" {
		token = a.B
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if a.APIKey != "" {
		req.Header.Set("apikey", a.APIKey)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return errors.New("transport failure")
	}
	defer resp.Body.Close()
	const maxSize = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil || len(body) > maxSize {
		return errors.New("invalid response size")
	}
	if resp.StatusCode != s.status {
		return fmt.Errorf("expected HTTP %d, got %d", s.status, resp.StatusCode)
	}
	if s.response == nil && s.Expect == nil && len(s.Outputs) == 0 {
		return nil
	}
	var actual any
	if json.Unmarshal(body, &actual) != nil {
		return errors.New("invalid JSON")
	}
	// Capture generated IDs before validating the rest of the response so
	// compensation still runs on malformed representations of created data.
	for name, expr := range s.Outputs {
		value, ok := object(actual)[strings.TrimPrefix(expr, "$response.body#/")].(string)
		if !ok || value == "" {
			return errors.New("missing string output")
		}
		vars["$steps."+s.ID+".outputs."+name] = value
	}
	typ, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || typ != "application/json" {
		return errors.New("content type mismatch")
	}
	if s.response != nil && s.response.Validate(actual) != nil {
		return errors.New("response schema mismatch")
	}
	if s.Expect != nil {
		expected, err := resolve(s.Expect, vars)
		if err != nil || !reflect.DeepEqual(actual, expected) {
			return errors.New("unexpected response value")
		}
	}
	return nil
}

// Run uses two disposable actors owned by the caller. Failure responses contain
// step names only; caller credentials, record identifiers and bodies stay private.
func (p *Program) Run(ctx context.Context, a Actors, inputs map[string]string) error {
	if a.A == "" || a.B == "" || a.A == a.B {
		return errors.New("two distinct actors required")
	}
	raw := map[string]any{}
	vars := map[string]string{}
	for k, v := range inputs {
		raw[k] = v
		vars["$inputs."+k] = v
	}
	if p.inputs.Validate(raw) != nil {
		return errors.New("workflow input schema mismatch")
	}
	run := func(ctx context.Context, s step) error {
		if err := p.execute(ctx, s, a, vars); err != nil {
			return fmt.Errorf("step %s: %w", s.ID, err)
		}
		return nil
	}
	var result error
	for _, s := range p.steps[:p.beforeCleanup] {
		if result = run(ctx, s); result != nil {
			break
		}
	}
	// Always attempt the entire cleanup suffix, even after a cancelled request.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
	defer cancel()
	for _, s := range p.steps[p.beforeCleanup:] {
		result = errors.Join(result, run(cleanup, s))
	}
	return result
}
