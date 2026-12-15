package native

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPublicMCP(t *testing.T) {
	for _, mode := range []string{"json", "event", "session", "wrong-id", "tool-error", "rpc-error", "missing", "redirect"} {
		t.Run(mode, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var in struct {
					ID     int
					Method string
				}
				if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer ephemeral" || json.NewDecoder(r.Body).Decode(&in) != nil {
					t.Error("bad request")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if in.Method == "initialize" {
					w.Header().Set("Mcp-Session-Id", "session")
					fmt.Fprint(w, `{"id":1,"jsonrpc":"2.0","result":{"protocolVersion":"2025-06-18"}}`)
					return
				}
				if r.Header.Get("Mcp-Session-Id") != "session" || r.Header.Get("MCP-Protocol-Version") != "2025-06-18" {
					t.Error("missing handshake")
				}
				if in.Method == "notifications/initialized" {
					w.WriteHeader(202)
					return
				}
				if in.Method != "tools/call" || in.ID != 2 {
					t.Error("unexpected request")
				}
				out := `{"id":2,"jsonrpc":"2.0","result":{"structuredContent":{"ready":true}}}`
				switch mode {
				case "session":
					w.Header().Set("Mcp-Session-Id", "other")
				case "wrong-id":
					out = strings.Replace(out, "2,", "8,", 1)
				case "event":
					w.Header().Set("Content-Type", "text/event-stream")
					out = "data: " + out + "\n\n"
				case "tool-error":
					out = `{"id":2,"jsonrpc":"2.0","result":{"isError":true,"structuredContent":{"ready":true}}}`
				case "rpc-error":
					out = `{"id":2,"jsonrpc":"2.0","error":{"message":"ephemeral"}}`
				case "missing":
					out = "{}"
				case "redirect":
					w.Header().Set("Location", "/other")
					w.WriteHeader(307)
				}
				fmt.Fprint(w, out)
			}))
			defer srv.Close()
			client := srv.Client()
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			m := mcpHTTP{client: client, url: srv.URL, token: "ephemeral"}
			if e := m.open(context.Background()); e != nil {
				t.Fatal(e)
			}
			out, e := m.call(context.Background(), "tenant_self_service_capabilities", map[string]any{})
			if mode == "json" || mode == "event" {
				if e != nil || out["ready"] != true {
					t.Fatal(e)
				}
			} else if e == nil || strings.Contains(e.Error(), "ephemeral") {
				t.Fatal("accepted invalid receipt or leaked response")
			}
		})
	}
}
