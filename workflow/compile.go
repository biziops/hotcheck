// Package workflow compiles a deliberately closed Arazzo 1.1 subset. The caller
// supplies both trusted documents, an exact endpoint and disposable credentials.
// No file, URL or arbitrary expression in a workflow is executed.
package workflow

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	schema "github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

type document struct {
	Arazzo    string
	Info      struct{ Title, Version string }
	Sources   []struct{ Name, URL, Type string } `yaml:"sourceDescriptions"`
	Workflows []struct {
		ID      string `yaml:"workflowId"`
		Inputs  map[string]any
		Cleanup []string `yaml:"x-cleanup"`
		Steps   []step
	}
}
type step struct {
	ID                string                           `yaml:"stepId"`
	Operation         string                           `yaml:"operationId"`
	Actor             string                           `yaml:"x-actor"`
	Body              struct{ Payload map[string]any } `yaml:"requestBody"`
	Criteria          []struct{ Condition string }     `yaml:"successCriteria"`
	Outputs           map[string]string
	Expect            any `yaml:"x-expect"`
	status            int
	request, response *schema.Schema
}
type Program struct {
	steps         []step
	beforeCleanup int
	inputs        *schema.Schema
	endpoint      string
	client        *http.Client
}

func (p *Program) Steps() int { return len(p.steps) }

type offline struct{}

func (offline) Load(string) (any, error) { return nil, errors.New("external references disabled") }

func compileSchema(doc map[string]any, components any) (*schema.Schema, error) {
	if len(doc) == 0 {
		return nil, errors.New("missing schema")
	}
	obj := map[string]any{"components": components, "allOf": []any{doc}}
	raw, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	value, err := schema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	c := schema.NewCompiler()
	c.UseLoader(offline{})
	c.AssertFormat()
	const base = "https://contract.invalid/schema"
	if err = c.AddResource(base, value); err != nil {
		return nil, err
	}
	return c.Compile(base)
}

var condition = regexp.MustCompile(`^\$statusCode == ([2-5][0-9]{2})$`)
var ident = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]*$`)

func object(v any, path ...string) map[string]any {
	for _, s := range path {
		m, _ := v.(map[string]any)
		v = m[s]
	}
	m, _ := v.(map[string]any)
	return m
}

func Compile(arazzo, openapi []byte, endpoint string) (*Program, error) {
	var d document
	decoder := yaml.NewDecoder(bytes.NewReader(arazzo))
	decoder.KnownFields(true)
	if err := decoder.Decode(&d); err != nil {
		return nil, err
	}
	if decoder.Decode(new(any)) != io.EOF || d.Arazzo != "1.1.0" || d.Info.Title == "" || d.Info.Version == "" || len(d.Sources) != 1 || d.Sources[0].Name == "" || d.Sources[0].URL == "" || d.Sources[0].Type != "openapi" || len(d.Workflows) != 1 {
		return nil, errors.New("expected one Arazzo 1.1 workflow and one OpenAPI source")
	}
	var api map[string]any
	dec := yaml.NewDecoder(bytes.NewReader(openapi))
	if err := dec.Decode(&api); err != nil {
		return nil, err
	}
	u, err := url.Parse(endpoint)
	if dec.Decode(new(any)) != io.EOF || api["openapi"] != "3.1.0" || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("expected HTTPS endpoint and OpenAPI 3.1.0")
	}
	servers, _ := api["servers"].([]any)
	if len(servers) != 1 {
		return nil, errors.New("expected one server")
	}
	server, _ := object(servers[0])["url"].(string)
	var op map[string]any
	count := map[string]int{}
	for path, methods := range object(api, "paths") {
		for method, data := range object(methods) {
			id, _ := object(data)["operationId"].(string)
			count[id]++
			if method == "post" && server+path == endpoint {
				op = object(data)
			}
		}
	}
	id, _ := op["operationId"].(string)
	if id == "" || count[id] != 1 || server == "" {
		return nil, errors.New("unbound or ambiguous endpoint")
	}
	w := d.Workflows[0]
	n := len(w.Steps) - len(w.Cleanup)
	if !ident.MatchString(w.ID) || n < 1 || len(w.Cleanup) == 0 {
		return nil, errors.New("workflow must have a cleanup suffix")
	}
	inputs, err := compileSchema(w.Inputs, nil)
	if err != nil {
		return nil, err
	}
	request, err := compileSchema(object(op, "requestBody", "content", "application/json", "schema"), api["components"])
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	refs := map[string]string{}
	for name := range object(w.Inputs, "properties") {
		refs["$inputs."+name] = ""
	}
	for i := range w.Steps {
		s := &w.Steps[i]
		if !ident.MatchString(s.ID) || seen[s.ID] || s.Operation != id || (s.Actor != "a" && s.Actor != "b") || len(s.Criteria) != 1 || len(s.Body.Payload) == 0 {
			return nil, fmt.Errorf("invalid step %d", i)
		}
		seen[s.ID] = true
		if i >= n && w.Cleanup[i-n] != s.ID {
			return nil, errors.New("cleanup must be the exact step suffix")
		}
		matches := condition.FindStringSubmatch(s.Criteria[0].Condition)
		if matches == nil {
			return nil, errors.New("unsupported criterion")
		}
		s.status, _ = strconv.Atoi(matches[1])
		response := object(op, "responses", matches[1])
		if len(response) == 0 {
			return nil, fmt.Errorf("undocumented status at %s", s.ID)
		}
		s.request = request
		if response["content"] != nil || s.status < 300 {
			s.response, err = compileSchema(object(response, "content", "application/json", "schema"), api["components"])
			if err != nil {
				return nil, err
			}
		}
		if _, err = resolve(s.Body.Payload, refs); err != nil {
			return nil, err
		}
		for name, expr := range s.Outputs {
			if !ident.MatchString(name) || !strings.HasPrefix(expr, "$response.body#/") || !ident.MatchString(strings.TrimPrefix(expr, "$response.body#/")) {
				return nil, errors.New("invalid output expression")
			}
			refs["$steps."+s.ID+".outputs."+name] = ""
		}
		if _, err = resolve(s.Expect, refs); err != nil {
			return nil, err
		}
	}
	return &Program{w.Steps, n, inputs, endpoint, &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
