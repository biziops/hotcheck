package main

import (
	"context"
	"encoding/json"
	"github.com/biziops/hotcheck/native"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPBoundary(t *testing.T) {
	calls := 0
	key := strings.Repeat("k", 32)
	h := handler{key: key, connect: func(ctx context.Context, commerce bool, token string) (native.MCPCall, func(), error) {
		calls++
		if !commerce || token != "scope-token" {
			t.Fatal("wrong audience")
		}
		return func(_ context.Context, name string, _ obj) (obj, error) {
			if name != "tools/list" {
				t.Fatal("unexpected operation")
			}
			return obj{"tools": []any{obj{"name": "bifurcate_catalog_action", "inputSchema": obj{"properties": obj{"action": obj{"enum": []any{"register"}}}}}}}, nil
		}, func() {}, nil
	}}
	for _, tc := range []struct {
		key, path, body string
		want            int
	}{
		{"", "/v1/catalog", "{}", 403}, {key, "/v1/catalog?token=x", "{}", 403}, {key, "/v1/catalog", "{}{}", 400}, {key, "/v1/catalog", `{"url":"https://elsewhere.invalid"}`, 400}, {key, "/v1/signup", "{}", 400}, {key, "/v1/catalog", "{}", 200},
	} {
		r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
		r.Header.Set("Authorization", "Bearer scope-token")
		r.Header.Set("X-Hotcheck-Key", tc.key)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want || strings.Contains(w.Body.String(), "scope-token") || tc.want == 200 && !strings.Contains(w.Body.String(), `"registerAdvertised":true`) {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if calls != 1 {
		t.Fatal("unexpected outbound calls")
	}
	var document struct{ Paths map[string]any }
	paths := []string{"directory", "probe-job", "discovery", "signup", "verify", "login", "context", "select", "catalog", "preview", "custody", "admin-check", "runtime"}
	if json.Unmarshal(spec, &document) != nil || len(document.Paths) != len(paths) {
		t.Fatal("spec")
	}
	for _, path := range paths {
		if document.Paths["/v1/"+path] == nil {
			t.Fatal(path)
		}
	}
}
func TestPreviews(t *testing.T) {
	p := Preview{Tenant: "demo", Namespace: "demo-dev", Name: "hc-api-preview", Image: "echo@sha256:" + strings.Repeat("b", 64), Service: "agent-card", StorageClass: "example", Port: 8080}
	for _, mismatch := range []bool{false, true} {
		n := 0
		call := func(_ context.Context, name string, a obj) (obj, error) {
			n++
			switch name {
			case "tenant_self_service_capabilities":
				return obj{"tenantRef": "demo", "readyNamespaces": []any{p.Namespace}, "capabilities": []any{obj{"id": "workload", "canWrite": true}, obj{"id": "storage", "canWrite": true}, obj{"id": "exposure", "canWrite": true}}}, nil
			case "tenant_kubernetes_apply", "tenant_exposure_create":
				if a["apply"] != false {
					t.Fatal("mutation")
				}
				if name == "tenant_exposure_create" {
					a["object"] = obj{"kind": "HTTPRoute"}
				}
				return obj{"applied": mismatch, "tenantRef": "demo", "namespace": p.Namespace, "name": p.Name, "object": a["object"]}, nil
			case "service_instance_plan":
				return obj{"decision": "preview", "resourceRef": "service://demo/hc-api-preview", "tenantRef": "demo", "requestHash": "hash", "credentialMaterialReturned": false}, nil
			default:
				t.Fatal("unknown tool")
				return nil, nil
			}
		}
		out, e := preview(context.Background(), call, p)
		if mismatch && (e == nil || n != 2) || !mismatch && (e != nil || n != 5 || out["applied"] != false) {
			t.Fatal(e, n)
		}
	}
}
func TestRuntime(t *testing.T) {
	in := request{Tenant: "demo", Name: "test-agent", RuntimeUID: "runtime"}
	row := obj{"metadata": obj{"name": in.Name, "uid": in.RuntimeUID, "labels": obj{"tenancy.re8ch.com/tenant": "demo"}}, "spec": obj{"serviceClass": "sandbox.runtime.v1", "tenantRef": "demo", "lifecycle": "Requested"}, "status": obj{"phase": "Ready", "access": obj{"providerSandboxId": "box", "providerState": "running"}}}
	rows := []any{row}
	call := func(ctx context.Context, n string, a obj) (obj, error) {
		if n != "service_instance_list" {
			t.Fatal(n)
		}
		return obj{"tenantRef": "demo", "instances": rows}, nil
	}
	if _, e := runtimeCheck(context.Background(), call, in); e != nil {
		t.Fatal(e)
	}
	rows = append(rows, row)
	if _, e := runtimeCheck(context.Background(), call, in); e == nil {
		t.Fatal("ambiguous")
	}
	rows = rows[:1]
	in.RuntimeUID = "different"
	if _, e := runtimeCheck(context.Background(), call, in); e == nil {
		t.Fatal("wrong UID")
	}
}
