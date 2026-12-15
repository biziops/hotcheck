// Command public exposes the API-only HOT CHECK runner on loopback.
package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/biziops/hotcheck/native"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type request struct {
	Tenant, UserID, Email, Password, OTP, Name, RuntimeUID, Namespace string
	Preview                                                           *Preview
	Boot                                                              *native.BootInput
	Confirm                                                           bool
}
type handler struct {
	key      string
	identity native.PublicIdentity
	connect  func(context.Context, bool, string) (native.MCPCall, func(), error)
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "GET" && r.URL.Path == "/openapi.json" {
		w.Write(spec)
		return
	}
	emit := func(code int, v obj) { w.WriteHeader(code); _ = json.NewEncoder(w).Encode(v) }
	if r.Method != "POST" || r.URL.RawQuery != "" || r.Header.Get("Origin") != "" || len(h.key) < 32 || subtle.ConstantTimeCompare([]byte(h.key), []byte(r.Header.Get("X-Hotcheck-Key"))) != 1 {
		emit(403, obj{"error": "access_denied"})
		return
	}
	if strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]) != "application/json" {
		emit(415, obj{"error": "expected_json"})
		return
	}
	var in *request
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || in == nil || d.Decode(new(any)) != io.EOF {
		emit(400, obj{"error": "invalid_payload"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	t := r.Header.Get("Authorization")
	token := ""
	if strings.HasPrefix(t, "Bearer ") {
		token = strings.TrimPrefix(t, "Bearer ")
	}
	out, err := h.run(ctx, r.URL.Path, *in, token, r.Header.Get("X-Admin-Token"))
	if err != nil {
		code := 502
		if errors.Is(err, bad) {
			code = 400
		}
		failure := obj{"ok": false, "error": err.Error()}
		if r.URL.Path == "/v1/discovery" {
			failure["checks"] = out["checks"]
		}
		if r.URL.Path == "/v1/probe-job" && out != nil {
			failure["job"] = out
		}
		emit(code, failure)
		return
	}
	if out == nil {
		out = obj{}
	}
	out["ok"] = true
	emit(200, out)
}

var bad = errors.New("missing inputs, unsupported operation or confirmation required")

func (h handler) run(ctx context.Context, path string, in request, token, admin string) (obj, error) {
	p := h.identity
	switch path {
	case "/v1/discovery":
		out := discovery(ctx, nil)
		if out["verified"] != true {
			return out, errors.New("discovery incomplete")
		}
		return out, nil
	case "/v1/signup":
		if !in.Confirm || in.Email == "" || in.Password == "" {
			return nil, bad
		}
		id, e := p.Signup(ctx, in.Email, in.Password)
		if e != nil {
			return nil, e
		}
		s, e := p.Login(ctx, in.Email, in.Password)
		if e == nil {
			if err := closeSession(ctx, p, s); err != nil {
				return nil, err
			}
		}
		if !errors.Is(e, native.ErrEmailNotConfirmed) {
			return nil, errors.New("pending login denial unverified; reconcile account")
		}
		return obj{"userId": id, "pending": true}, nil
	case "/v1/verify":
		if !in.Confirm || in.UserID == "" || in.OTP == "" || in.Email == "" || in.Password == "" {
			return nil, bad
		}
		s, e := p.VerifyOTP(ctx, in.Email, in.OTP)
		if e != nil {
			return nil, e
		}
		if err := closeSession(ctx, p, s); err != nil {
			return nil, err
		}
		if s.UserID != in.UserID {
			return nil, errors.New("OTP identity mismatch")
		}
		fallthrough
	case "/v1/login":
		if in.Email == "" || in.Password == "" || in.UserID == "" {
			return nil, bad
		}
		s, e := p.Login(ctx, in.Email, in.Password)
		if e != nil {
			return nil, e
		}
		u, e := p.User(ctx, s.AccessToken)
		if err := closeSession(ctx, p, s); err != nil {
			return nil, err
		}
		if e != nil || u.ID != in.UserID || s.UserID != u.ID || !strings.EqualFold(u.Email, in.Email) || !u.Confirmed {
			return nil, errors.New("user readback mismatch")
		}
		return obj{"sameSubject": true, "logout": true, "refreshDenied": true}, nil
	case "/v1/context", "/v1/select":
		if token == "" || in.UserID == "" || in.Tenant == "" {
			return nil, bad
		}
		u, e := p.User(ctx, token)
		if e != nil || u.ID != in.UserID {
			return nil, errors.New("session subject mismatch")
		}
		if path == "/v1/select" {
			if !in.Confirm {
				return nil, bad
			}
			if e := p.Select(ctx, token, in.Tenant); e != nil {
				return nil, e
			}
		}
		c, e := p.Context(ctx, token)
		if e != nil {
			return nil, e
		}
		if c.UserID != u.ID || c.TenantRef != in.Tenant {
			return nil, errors.New("active organization mismatch")
		}
		return obj{"tenant": c.TenantRef, "role": c.Role}, nil
	case "/v1/directory", "/v1/probe-job", "/v1/runtime", "/v1/admin-check", "/v1/preview", "/v1/custody", "/v1/catalog":
		if token == "" {
			return nil, bad
		}
		call, closeCall, e := h.connect(ctx, path == "/v1/catalog", token)
		if e != nil {
			return nil, e
		}
		defer closeCall()
		switch path {
		case "/v1/directory":
			if in.Tenant == "" {
				return nil, bad
			}
			d, err := call(ctx, "agent_directory_list", obj{})
			agents, ok := d["agents"].([]any)
			if err != nil || !ok || d["organizationRef"] != in.Tenant {
				return nil, errors.New("directory unavailable or wrong organization")
			}
			matches := 0
			for _, raw := range agents {
				agent, _ := raw.(obj)
				if in.Name != "" && agent["agentRef"] == in.Name {
					matches++
				}
			}
			if in.Name != "" && matches != 1 {
				return nil, errors.New("expected agent not uniquely visible")
			}
			return obj{"entries": len(agents), "matched": matches == 1}, nil
		case "/v1/probe-job":
			return probeJob(ctx, call, in)
		case "/v1/runtime":
			return runtimeCheck(ctx, call, in)
		case "/v1/admin-check":
			if !in.Confirm {
				return nil, bad
			}
			return nil, native.AdminSmoke(ctx, call)
		case "/v1/preview":
			if in.Preview == nil {
				return nil, bad
			}
			return preview(ctx, call, *in.Preview)
		case "/v1/custody":
			if in.Boot == nil || token == admin || admin == "" || in.Boot.LoginMethod != "one-time-link" || in.Boot.Apply && !in.Confirm {
				return nil, bad
			}
			var closeAdmin func()
			in.Boot.Admin, closeAdmin, e = h.connect(ctx, false, admin)
			if e != nil {
				return nil, e
			}
			defer closeAdmin()
			return native.Boot(ctx, call, *in.Boot)
		case "/v1/catalog":
			listing, e := call(ctx, "tools/list", obj{})
			if e != nil {
				return nil, e
			}
			tools, _ := listing["tools"].([]any)
			for _, raw := range tools {
				tool, _ := raw.(obj)
				if tool["name"] == "bifurcate_catalog_action" {
					schema, _ := tool["inputSchema"].(obj)
					props, _ := schema["properties"].(obj)
					action, _ := props["action"].(obj)
					verbs, _ := action["enum"].([]any)
					register := false
					for _, v := range verbs {
						if v == "register" {
							register = true
						}
					}
					return obj{"managementToolListed": true, "registerAdvertised": register}, nil
				}
			}
			return nil, errors.New("catalog manager not visible")
		}
	}
	return nil, bad
}
func closeSession(ctx context.Context, p native.PublicIdentity, s native.PublicSession) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 70*time.Second)
	defer cancel()
	return p.Logout(cleanup, s)
}
func main() {
	key := os.Getenv("HOTCHECK_KEY")
	if len(key) < 32 {
		fmt.Fprintln(os.Stderr, "HOTCHECK_KEY requires at least 32 bytes")
		os.Exit(1)
	}
	s := http.Server{Addr: "127.0.0.1:17843", Handler: handler{key: key, identity: native.PublicIdentity{APIKey: os.Getenv("HOTCHECK_IDENTITY_API_KEY")}, connect: native.PublicMCP}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 7 * time.Minute, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 64 << 10}
	if err := s.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "listener stopped")
		os.Exit(1)
	}
}
