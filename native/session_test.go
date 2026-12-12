package native

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"gopkg.in/yaml.v3"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testSessionSubject = "00000000-0000-4000-8000-000000000007"

func sessionFixture(t *testing.T, host string, denial bool) sessionInput {
	t.Helper()
	var input sessionInput
	input.URL = host + "/auth/v1"
	input.Subject = testSessionSubject
	input.APIKey = "client"
	input.Email = "session@example.invalid"
	input.Password = "test-only"
	if err := json.Unmarshal([]byte(`[{"op":"login","allowed":true},{"op":"refresh","allowed":true},{"op":"revoke","allowed":true},{"op":"refresh","allowed":false}]`), &input.Trace); err != nil {
		t.Fatal(err)
	}
	if dir := os.Getenv("HOTCHECK_SESSION_FIXTURE"); dir != "" {
		read := func(name string) string {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			return string(raw)
		}
		file := "session.arazzo.yaml"
		if denial {
			file = "session-denial.arazzo.yaml"
		}
		input.OpenAPI = strings.Replace(read("session.openapi.yaml"), "https://db-rw.re8ch.com", host, 1)
		input.Arazzo = read(file)
		return input
	}
	id := "sessionLifecycle"
	if denial {
		id = "sessionDenial"
	}
	steps := []sessionStep{}
	paths := map[string]any{}
	for _, route := range sessionRoutes(denial) {
		st := sessionStep{ID: route.stepID, Operation: route.operation, Bearer: route.bearer, Parameters: route.params, Outputs: route.outputs}
		st.Request.Payload = route.payload
		st.Criteria = []struct{ Condition string }{{route.condition}}
		steps = append(steps, st)
		op := sessionMap(paths, route.path, strings.ToLower(route.method))
		if op == nil {
			op = map[string]any{"operationId": route.operation, "responses": map[string]any{}}
			paths[route.path] = map[string]any{strings.ToLower(route.method): op}
		}
		if len(route.params) > 0 {
			op["parameters"] = []any{map[string]any{"name": route.params[0].Name, "in": "query", "schema": map[string]any{"type": "string"}}}
		}
		schema := map[string]any{"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object"}}}}
		op["requestBody"] = schema
		for _, status := range route.statuses {
			sessionMap(op, "responses")[fmt.Sprint(status)] = schema
		}
	}
	doc, err := yaml.Marshal(map[string]any{"openapi": "3.1.0", "servers": []any{map[string]string{"url": input.URL}}, "paths": paths})
	if err != nil {
		t.Fatal(err)
	}
	flow, err := yaml.Marshal(map[string]any{"arazzo": "1.1.0", "sourceDescriptions": []any{map[string]string{"type": "openapi", "url": "./session.openapi.yaml"}}, "workflows": []any{map[string]any{"workflowId": id, "steps": steps}}})
	if err != nil {
		t.Fatal(err)
	}
	input.OpenAPI = string(doc)
	input.Arazzo = string(flow)
	return input
}

func TestNativeSession(t *testing.T) {
	for _, scenario := range []string{"pass", "anonymous", "leak", "wrongUser", "weakenedModel", "replayAllowed", "invalidOperation", "role"} {
		t.Run(scenario, func(t *testing.T) {
			anonymous := scenario == "anonymous" || scenario == "leak"
			var logout, called bool
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				w.Header().Set("Content-Type", "application/json")
				if anonymous {
					if r.Header.Get("Authorization") != "" || r.Header.Get("apikey") != "" {
						t.Error("credentials in denial")
					}
					if scenario == "anonymous" {
						w.WriteHeader(401)
					}
					fmt.Fprint(w, "{}")
					return
				}
				switch r.URL.Path {
				case "/auth/v1/token":
					if logout && scenario != "replayAllowed" {
						w.WriteHeader(400)
						fmt.Fprint(w, `{"error_code":"refresh_token_not_found"}`)
						return
					}
					role := "authenticated"
					if scenario == "role" {
						role = "admin"
					}
					claims := fmt.Sprintf(`{"sub":%q,"role":%q}`, testSessionSubject, role)
					fmt.Fprintf(w, `{"access_token":"a.%s.z","refresh_token":"private-refresh"}`, base64.RawURLEncoding.EncodeToString([]byte(claims)))
				case "/auth/v1/user":
					subject := testSessionSubject
					if scenario == "wrongUser" {
						subject = "00000000-0000-4000-8000-000000000008"
					}
					fmt.Fprintf(w, `{"id":%q}`, subject)
				case "/auth/v1/logout":
					logout = true
					w.WriteHeader(204)
				default:
					t.Error("unexpected call")
					w.WriteHeader(500)
				}
			}))
			input := sessionFixture(t, srv.URL, anonymous)
			if scenario == "weakenedModel" {
				*input.Trace[3].Allowed = true
			}
			if scenario == "invalidOperation" {
				input.Arazzo = strings.ReplaceAll(input.Arazzo, "sessionGrant", "other")
			}
			raw, _ := json.Marshal(input)
			err := runSession(context.Background(), raw, anonymous, srv.Client())
			srv.Close()
			if (err == nil) != (scenario == "pass" || scenario == "anonymous") {
				t.Fatalf("unexpected outcome %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "private-refresh") {
				t.Fatal("leak")
			}
			if scenario == "invalidOperation" || scenario == "weakenedModel" {
				if called {
					t.Fatal("executed invalid scenario")
				}
			} else if !anonymous && !logout {
				t.Fatal("logout missing")
			}
		})
	}
}
