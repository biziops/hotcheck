package workflow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const spec = `openapi: 3.1.0
servers: [{url: https://example.org}]
paths:
  /items:
    post:
      operationId: items
      requestBody:
        content:
          application/json:
            schema:
              type: object
              required: [action]
              additionalProperties: false
              properties:
                action: {enum: [create, read, delete]}
                name: {type: string, minLength: 3}
                id: {type: string, format: uuid}
      responses:
        '200':
          content:
            application/json:
              schema: {$ref: '#/components/schemas/Item'}
        '404': {description: no access}
components:
  schemas:
    Item:
      type: object
      required: [id, name]
      additionalProperties: false
      properties:
        id: {type: string, format: uuid}
        name: {type: string}
`

const plan = `arazzo: 1.1.0
info: {title: items, version: 1.0.0}
sourceDescriptions: [{name: svc, type: openapi, url: ./api.yaml}]
workflows:
  - workflowId: item
    inputs:
      type: object
      properties: {name: {type: string}}
      required: [name]
    x-cleanup: [remove]
    steps:
      - stepId: add
        operationId: items
        requestBody: {payload: {action: create, name: $inputs.name}}
        x-actor: a
        x-expect: {id: $steps.add.outputs.id, name: $inputs.name}
        successCriteria: [{condition: '$statusCode == 200'}]
        outputs: {id: '$response.body#/id'}
      - stepId: other
        operationId: items
        requestBody: {payload: {action: read, id: $steps.add.outputs.id}}
        x-actor: b
        successCriteria: [{condition: '$statusCode == 404'}]
      - stepId: remove
        operationId: items
        requestBody: {payload: {action: delete, id: $steps.add.outputs.id}}
        x-actor: a
        successCriteria: [{condition: '$statusCode == 200'}]
`

func TestRejectInvalid(t *testing.T) {
	const endpoint = "https://example.org/items"
	for _, tc := range []struct{ a, b, c string }{
		{"arazzo: 1.1.0", "arazzo: 1.1.1", ""},
		{"operationId: items", "operationId: missing", ""},
		{"$inputs.name", "$inputs.unknown", ""},
		{"$steps.add.outputs.id", "$steps.future.outputs.id", ""},
		{"[remove]", "[other]", ""},
		{"404", "401", ""},
		{"x-actor: a", "x-actor: admin", ""},
		{"x-actor: a", "x-unsupported: true", ""},
		{"", "", "http://example.org/items"},
		{"", "", "https://example.org/items?target=other"},
	} {
		src := plan
		addr := tc.c
		if addr == "" {
			addr = endpoint
			src = strings.Replace(src, tc.a, tc.b, 1)
		}
		if _, err := Compile([]byte(src), []byte(spec), addr); err == nil {
			t.Errorf("accepted %+v", tc)
		}
	}
	if _, err := Compile([]byte(plan), []byte(strings.Replace(spec, "#/components/schemas/Item", "https://example.org/schema", 1)), endpoint); err == nil {
		t.Fatal("accepted external ref")
	}
}

func TestRun(t *testing.T) {
	for _, mode := range []string{"ok", "leak", "badSchema", "wrongValue", "badInput", "cleanupFailure", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			const id = "7b43c76e-6300-4000-a5ee-ab8486179272"
			removed := make(chan bool, 1)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
					return
				}
				auth := "Bearer alpha"
				if body["action"] == "read" {
					auth = "Bearer beta"
				}
				if r.Header.Get("Authorization") != auth || r.Header.Get("apikey") != "key" || r.Method != "POST" || r.URL.Path != "/items" {
					t.Error("incorrect actor or target")
				}
				if body["action"] != "create" && body["id"] != id {
					t.Error("incorrect captured id")
				}
				w.Header().Set("Content-Type", "application/json")
				out := map[string]string{"id": id, "name": "hello"}
				switch body["action"] {
				case "create":
					if mode == "badInput" {
						t.Error("invalid request sent")
					}
					if mode == "badSchema" {
						out["extra"] = "secret"
					}
					if mode == "wrongValue" {
						out["name"] = "invalid"
					}
				case "read":
					if mode == "cancel" {
						cancel()
					}
					if mode != "leak" {
						w.WriteHeader(404)
						return
					}
				case "delete":
					removed <- true
					if mode == "cleanupFailure" {
						w.WriteHeader(500)
						return
					}
				default:
					t.Error("unknown action")
				}
				json.NewEncoder(w).Encode(out)
			}))
			defer srv.Close()
			p, err := Compile([]byte(plan), []byte(strings.Replace(spec, "https://example.org", srv.URL, 1)), srv.URL+"/items")
			if err != nil {
				t.Fatal(err)
			}
			p.client.Transport = srv.Client().Transport
			if p.Steps() != 3 {
				t.Fatal("step count")
			}
			name := "hello"
			if mode == "badInput" {
				name = "x"
			}
			err = p.Run(ctx, Actors{"alpha", "beta", "key"}, map[string]string{"name": name})
			if (err == nil) != (mode == "ok") {
				t.Fatalf("unexpected outcome: %v", err)
			}
			if mode != "badInput" && len(removed) != 1 {
				t.Fatal("missing cleanup")
			}
			if err != nil && strings.Contains(err.Error(), "secret") {
				t.Fatal("body leaked")
			}
		})
	}
}
