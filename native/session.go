// The session runner binds a closed Arazzo profile to the ordinary IdP.
// Only the private caller handles admin provisioning and deletion.
package native

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	schema "github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

type sessionTrace struct {
	Op      string
	Allowed *bool
}
type sessionInput struct {
	URL, APIKey, Email, Password, Subject, Arazzo, OpenAPI string
	Trace                                                  []sessionTrace
}
type sessionParam struct{ Name, In, Value string }
type sessionStep struct {
	ID         string `yaml:"stepId"`
	Operation  string `yaml:"operationId"`
	Bearer     string `yaml:"x-bearer"`
	Parameters []sessionParam
	Request    struct{ Payload map[string]string } `yaml:"requestBody"`
	Criteria   []struct{ Condition string }        `yaml:"successCriteria"`
	Outputs    map[string]string
}
type sessionWorkflow struct {
	Arazzo    string
	Info      map[string]string
	Sources   []struct{ Name, Type, URL string } `yaml:"sourceDescriptions"`
	Workflows []struct {
		ID     string `yaml:"workflowId"`
		Inputs map[string]any
		Steps  []sessionStep
	}
}
type sessionOffline struct{}

func (sessionOffline) Load(string) (any, error) { return nil, errors.New("remote schema disabled") }

func sessionMap(obj any, path ...string) map[string]any {
	for _, part := range path {
		m, _ := obj.(map[string]any)
		obj = m[part]
	}
	m, _ := obj.(map[string]any)
	return m
}

func sessionValid(doc, components map[string]any, payload any) bool {
	if len(doc) == 0 {
		return false
	}
	b, err := json.Marshal(map[string]any{"components": components, "allOf": []any{doc}})
	if err != nil {
		return false
	}
	value, err := schema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		return false
	}
	c := schema.NewCompiler()
	c.UseLoader(sessionOffline{})
	c.AssertFormat()
	const base = "https://contract.invalid/session"
	if c.AddResource(base, value) != nil {
		return false
	}
	spec, err := c.Compile(base)
	return err == nil && spec.Validate(payload) == nil
}

type sessionRoute struct {
	stepID, operation, path, method, bearer, condition string
	params                                             []sessionParam
	payload, outputs                                   map[string]string
	statuses                                           []int
}

func sessionRoutes(denial bool) []sessionRoute {
	if denial {
		return []sessionRoute{{"anonymous", "sessionSubject", "/user", "GET", "", "$statusCode == 401", nil, nil, nil, []int{401}}}
	}
	out := map[string]string{"access": "$response.body#/access_token", "refresh": "$response.body#/refresh_token"}
	grant := []sessionParam{{"grant_type", "query", "refresh_token"}}
	access := "$steps.refresh.outputs.access"
	ok := "$statusCode == 200"
	return []sessionRoute{
		{"login", "sessionGrant", "/token", "POST", "", ok, []sessionParam{{"grant_type", "query", "password"}}, map[string]string{"email": "$inputs.email", "password": "$inputs.password"}, out, []int{200}},
		{"initialUser", "sessionSubject", "/user", "GET", "$steps.login.outputs.access", ok, nil, nil, nil, []int{200}},
		{"refresh", "sessionGrant", "/token", "POST", "", ok, grant, map[string]string{"refresh_token": "$steps.login.outputs.refresh"}, out, []int{200}},
		{"refreshedUser", "sessionSubject", "/user", "GET", access, ok, nil, nil, nil, []int{200}},
		{"revoke", "revokeSession", "/logout", "POST", access, "$statusCode == 204", []sessionParam{{"scope", "query", "global"}}, nil, nil, []int{204}},
		{"denied", "sessionGrant", "/token", "POST", "", "$statusCode == 400 || $statusCode == 401", grant, map[string]string{"refresh_token": "$steps.refresh.outputs.refresh"}, nil, []int{400, 401}},
	}
}

func sessionCompile(s sessionInput, denial bool) ([]sessionRoute, map[string]any, error) {
	bad := errors.New("invalid session contract or trace")
	u, err := url.Parse(s.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/auth/v1" {
		return nil, nil, bad
	}
	var doc map[string]any
	var flow sessionWorkflow
	dec := yaml.NewDecoder(strings.NewReader(s.Arazzo))
	dec.KnownFields(true)
	if dec.Decode(&flow) != nil || dec.Decode(new(any)) != io.EOF || flow.Arazzo != "1.1.0" || len(flow.Sources) != 1 || flow.Sources[0].Type != "openapi" || flow.Sources[0].URL != "./session.openapi.yaml" || len(flow.Workflows) != 1 {
		return nil, nil, bad
	}
	if yaml.Unmarshal([]byte(s.OpenAPI), &doc) != nil || doc["openapi"] != "3.1.0" {
		return nil, nil, bad
	}
	servers, _ := doc["servers"].([]any)
	if len(servers) != 1 || sessionMap(servers[0])["url"] != s.URL {
		return nil, nil, bad
	}
	if denial {
		if flow.Workflows[0].ID != "sessionDenial" {
			return nil, nil, bad
		}
	} else {
		if flow.Workflows[0].ID != "sessionLifecycle" || s.Subject == "" || s.APIKey == "" || s.Email == "" || s.Password == "" || len(s.Trace) != 4 {
			return nil, nil, bad
		}
		for i, op := range []string{"login", "refresh", "revoke", "refresh"} {
			if s.Trace[i].Op != op || s.Trace[i].Allowed == nil || *s.Trace[i].Allowed != (i < 3) {
				return nil, nil, bad
			}
		}
	}
	routes := sessionRoutes(denial)
	steps := flow.Workflows[0].Steps
	if len(steps) != len(routes) {
		return nil, nil, bad
	}
	for i, r := range routes {
		st := steps[i]
		op := sessionMap(doc, "paths", r.path, strings.ToLower(r.method))
		if op["operationId"] != st.Operation || st.ID != r.stepID || st.Operation != r.operation || st.Bearer != r.bearer || !maps.Equal(st.Request.Payload, r.payload) || !maps.Equal(st.Outputs, r.outputs) || !slices.Equal(st.Parameters, r.params) || len(st.Criteria) != 1 || st.Criteria[0].Condition != r.condition {
			return nil, nil, bad
		}
		for _, status := range r.statuses {
			if len(sessionMap(op, "responses", fmt.Sprint(status))) == 0 {
				return nil, nil, bad
			}
		}
		params, _ := op["parameters"].([]any)
		if len(params) != len(r.params) {
			return nil, nil, bad
		}
		for j, p := range r.params {
			spec := sessionMap(params[j])
			if p.Name != spec["name"] || p.In != spec["in"] || !sessionValid(sessionMap(spec, "schema"), nil, p.Value) {
				return nil, nil, bad
			}
		}
	}
	return routes, doc, nil
}

func sessionRequest(ctx context.Context, client *http.Client, endpoint, method, key, token string, body any) (int, map[string]any, error) {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, errors.New("bad request")
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("apikey", key)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, errors.New("session transport failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode == 204 {
		return 204, nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	var response map[string]any
	typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || len(data) > 1<<20 || typ != "application/json" || json.Unmarshal(data, &response) != nil {
		return 0, nil, errors.New("invalid session response")
	}
	return resp.StatusCode, response, nil
}

func sessionClaims(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	if err != nil || json.Unmarshal(payload, &claims) != nil {
		return nil
	}
	return claims
}

func runSession(ctx context.Context, raw json.RawMessage, denial bool, client *http.Client) (runErr error) {
	var s sessionInput
	if json.Unmarshal(raw, &s) != nil {
		return errors.New("invalid session parameters")
	}
	routes, doc, err := sessionCompile(s, denial)
	if err != nil {
		return err
	}
	vars := map[string]string{"$inputs.email": s.Email, "$inputs.password": s.Password}
	var active string
	defer func() {
		if active != "" {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer cancel()
			code, _, err := sessionRequest(cleanup, client, s.URL+"/logout?scope=global", "POST", s.APIKey, active, nil)
			if err != nil || code != 204 {
				runErr = errors.Join(runErr, errors.New("session cleanup unverified"))
			}
		}
	}()
	components := sessionMap(doc, "components")
	for _, r := range routes {
		failure := fmt.Errorf("session contract mismatch at %s", r.stepID)
		endpoint := s.URL + r.path
		if len(r.params) > 0 {
			endpoint += "?" + r.params[0].Name + "=" + r.params[0].Value
		}
		op := sessionMap(doc, "paths", r.path, strings.ToLower(r.method))
		var body any
		if r.payload != nil {
			values := map[string]any{}
			for k, v := range r.payload {
				values[k] = vars[v]
			}
			if !sessionValid(sessionMap(op, "requestBody", "content", "application/json", "schema"), components, values) {
				return failure
			}
			body = values
		}
		apiKey := s.APIKey
		if denial {
			apiKey = ""
		}
		status, result, err := sessionRequest(ctx, client, endpoint, r.method, apiKey, vars[r.bearer], body)
		if err != nil {
			return fmt.Errorf("%s: %w", r.stepID, err)
		}
		// Never issue global logout for a credential outside the disposable subject.
		if token, ok := result["access_token"].(string); ok && r.path == "/token" && sessionClaims(token)["sub"] == s.Subject {
			active = token
		}
		if status != r.statuses[0] && status != r.statuses[len(r.statuses)-1] {
			return fmt.Errorf("%s HTTP %d", r.stepID, status)
		}
		if status == 204 {
			active = ""
			continue
		}
		if denial {
			return nil
		}
		if !sessionValid(sessionMap(op, "responses", fmt.Sprint(status), "content", "application/json", "schema"), components, result) {
			return failure
		}
		if r.stepID == "denied" {
			switch result["error_code"] {
			case "refresh_token_not_found", "refresh_token_already_used", "session_not_found", "session_expired":
			default:
				return failure
			}
		}
		if r.path == "/user" && result["id"] != s.Subject {
			return failure
		}
		if r.path == "/token" && status == 200 {
			token, _ := result["access_token"].(string)
			refresh, _ := result["refresh_token"].(string)
			claims := sessionClaims(token)
			if refresh == "" || claims["sub"] != s.Subject || claims["role"] != "authenticated" {
				return failure
			}
			vars["$steps."+r.stepID+".outputs.access"] = token
			vars["$steps."+r.stepID+".outputs.refresh"] = refresh
		}
	}
	return nil
}

func sessionClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Session validates the mandatory Lean trace using both old and rotated grants.
func Session(ctx context.Context, raw json.RawMessage) error {
	return runSession(ctx, raw, false, sessionClient())
}

// SessionDenial probes a separate anonymous actor without sending credentials.
func SessionDenial(ctx context.Context, raw json.RawMessage) error {
	return runSession(ctx, raw, true, sessionClient())
}
