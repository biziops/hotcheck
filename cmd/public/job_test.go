package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestProbeJob(t *testing.T) {
	var j obj
	if json.Unmarshal(jobTemplate, &j) != nil {
		t.Fatal("template")
	}
	in := request{Tenant: "demo", Namespace: "demo-dev"}
	call := func(ctx context.Context, n string, a obj) (obj, error) {
		if n == "tenant_self_service_capabilities" {
			return obj{"tenantRef": "demo"}, nil
		}
		if n != "tenant_kubernetes_apply" || a["apply"] != false {
			t.Fatal("unexpected write")
		}
		return obj{"object": a["object"], "applied": false, "tenantRef": "demo", "namespace": "demo-dev"}, nil
	}
	if out, e := probeJob(context.Background(), call, in); e != nil || out["applied"] != false {
		t.Fatal(e)
	}
	j["metadata"] = obj{"name": "job", "namespace": "demo-dev", "uid": "uid", "labels": obj{"tenancy.re8ch.com/tenant": "demo"}}
	j["status"] = obj{"succeeded": 1, "conditions": []obj{{"type": "Complete", "status": "True"}}}
	b, _ := json.Marshal(j)
	receipt := obj{"exit_code": float64(0), "namespace": "demo-dev", "tenantRef": "demo", "truncated": false, "stdout": string(b)}
	if id, ok, e := checkJob(in, "job", j, receipt); id != "uid" || !ok || e != nil {
		t.Fatal(e)
	}
	receipt["stdout"] = strings.Replace(string(b), "node:22", "other:22", 1)
	if _, _, e := checkJob(in, "job", j, receipt); e == nil {
		t.Fatal("replacement image")
	}
	receipt["stdout"] = string(b)
	receipt["tenantRef"] = "foreign"
	if _, _, e := checkJob(in, "job", j, receipt); e == nil {
		t.Fatal("foreign job")
	}
}

type probeTransport func(*http.Request) (*http.Response, error)

func (f probeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestDiscovery(t *testing.T) {
	for _, deny := range []bool{true, false} {
		n := 0
		tr := probeTransport(func(r *http.Request) (*http.Response, error) {
			n++
			if r.Header.Get("Authorization") != "" || r.URL.Scheme != "https" {
				t.Fatal("unexpected request")
			}
			code := 200
			var body string
			switch r.URL.Host {
			case "pillars.service.re8ch.com":
				body = `{"paths":{"/v1/entries":{}},"x-pillars":{"publisher":{"endpoint":"https://tools.service.re8ch.com/tenant-plugin/mcp"}}}`
			case "tools.service.re8ch.com":
				body = `{"resource":"https://tools.service.re8ch.com/tenant-plugin/mcp"}`
			case "api.re8ch.com":
				if r.Method == "GET" {
					body = `{"paths":{"/v1/catalog/tools":{"post":{"operationId":"bifurcate_catalog_action"}},"/v1/catalog/mcp":{"post":{"operationId":"bifurcate_catalog_mcp"}}}}`
				} else {
					if deny {
						code = 401
					}
					body = `{"error":"bearer_required"}`
				}
			default:
				t.Fatal("unapproved host")
			}
			return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		if discovery(context.Background(), tr)["verified"] != deny || n != 5 {
			t.Fatal("invalid discovery")
		}
	}
}
