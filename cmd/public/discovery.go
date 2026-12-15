package main

import (
	"bytes"
	"context"
	"encoding/json"
	"gopkg.in/yaml.v3"
	"io"
	"net/http"
	"time"
)

// Fixed, anonymous operations only. A denied write never substitutes for a successful write.
func discovery(ctx context.Context, rt http.RoundTripper) obj {
	client := http.Client{Transport: rt, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	checks := obj{}
	all := true
	check := func(name, method, url string, code int, valid func([]byte) bool) {
		req, _ := http.NewRequestWithContext(ctx, method, url, nil)
		if method == "POST" {
			req.Body = io.NopCloser(bytes.NewBufferString("{}"))
			req.ContentLength = 2
			req.Header.Set("Content-Type", "application/json")
		}
		res, e := client.Do(req)
		if e != nil {
			checks[name] = "transport_failed"
			all = false
			return
		}
		defer res.Body.Close()
		b, e := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		pass := e == nil && len(b) < 1<<20 && res.StatusCode == code && valid(b)
		checks[name] = obj{"http": res.StatusCode, "verified": pass}
		all = all && pass
	}
	check("pillars", "GET", "https://pillars.service.re8ch.com/openapi.json", 200, func(b []byte) bool {
		var v struct {
			Paths   map[string]obj
			Pillars struct{ Publisher struct{ Endpoint string } } `json:"x-pillars"`
		}
		return json.Unmarshal(b, &v) == nil && v.Paths["/v1/entries"] != nil && v.Pillars.Publisher.Endpoint == "https://tools.service.re8ch.com/tenant-plugin/mcp"
	})
	check("plugin", "GET", "https://tools.service.re8ch.com/.well-known/oauth-protected-resource/tenant-plugin/mcp", 200, func(b []byte) bool {
		var v struct{ Resource string }
		return json.Unmarshal(b, &v) == nil && v.Resource == "https://tools.service.re8ch.com/tenant-plugin/mcp"
	})
	check("commerce", "GET", "https://api.re8ch.com/commerce/v1/openapi.yaml", 200, func(b []byte) bool {
		var v struct {
			Paths map[string]map[string]struct {
				ID string `yaml:"operationId"`
			}
		}
		return yaml.Unmarshal(b, &v) == nil && v.Paths["/v1/catalog/tools"]["post"].ID == "bifurcate_catalog_action" && v.Paths["/v1/catalog/mcp"]["post"].ID == "bifurcate_catalog_mcp"
	})
	for _, path := range []string{"tools", "mcp"} {
		check(path+"Denied", "POST", "https://api.re8ch.com/commerce/v1/catalog/"+path, 401, func(b []byte) bool {
			var v struct{ Error string }
			return json.Unmarshal(b, &v) == nil && v.Error == "bearer_required"
		})
	}
	return obj{"checks": checks, "verified": all}
}
