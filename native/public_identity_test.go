package native

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func identityServer(t *testing.T, h http.HandlerFunc) PublicIdentity {
	t.Helper()
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	return PublicIdentity{AuthURL: s.URL + "/auth", ContextURL: s.URL + "/context", SelectURL: s.URL + "/select", Client: s.Client(), APIKey: "test-key"}
}

func TestPublicIdentityLifecycle(t *testing.T) {
	ctx := context.Background()
	var confirmed atomic.Bool
	var revoked atomic.Int32
	p := identityServer(t, func(w http.ResponseWriter, r *http.Request) {
		var d map[string]string
		if r.Method == "POST" {
			if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
				t.Error(err)
			}
		}
		auth := r.Header.Get("Authorization")
		if r.URL.Path == "/context" {
			if r.Header.Get("apikey") != "" {
				t.Error("key leaked to context")
			}
		} else if r.Header.Get("apikey") != "test-key" {
			t.Error("missing key")
		}
		switch r.URL.RequestURI() {
		case "/auth/signup":
			if d["email"] != "a@example.invalid" || d["password"] != "private" {
				t.Error("signup input")
			}
			fmt.Fprint(w, `{"id":"u","email":"a@example.invalid","identities":[{"id":"i"}]}`)
		case "/auth/verify", "/auth/token?grant_type=password":
			if r.URL.Path == "/auth/verify" {
				if d["type"] != "signup" || d["token"] != "123456" {
					t.Error("verify input")
				}
				confirmed.Store(true)
			}
			if !confirmed.Load() {
				w.WriteHeader(400)
				fmt.Fprint(w, `{"error_code":"email_not_confirmed"}`)
				return
			}
			fmt.Fprint(w, `{"access_token":"secret","refresh_token":"refresh","user":{"id":"u","email":"a@example.invalid"}}`)
		case "/auth/user":
			if auth != "Bearer secret" || r.Method != "GET" {
				t.Error("user auth")
			}
			fmt.Fprint(w, `{"id":"u","email":"a@example.invalid","email_confirmed_at":"confirmed"}`)
		case "/select":
			if auth != "Bearer secret" || d["p_tenant_ref"] != "org" {
				t.Error("selection")
			}
			fmt.Fprint(w, `{"active":true,"tenantRef":"org"}`)
		case "/context":
			if auth != "Bearer secret" || r.Method != "GET" {
				t.Error("context auth")
			}
			fmt.Fprint(w, `{"userId":"u","activeTenantRef":"org","memberships":[{"tenantRef":"org","status":"active","role":"admin"}]}`)
		case "/auth/logout?scope=local":
			if auth != "Bearer secret" {
				t.Error("logout auth")
			}
			revoked.Add(1)
			w.WriteHeader(204)
		case "/auth/token?grant_type=refresh_token":
			if auth != "" || d["refresh_token"] != "refresh" || revoked.Load() == 0 {
				t.Error("refresh inputs")
			}
			w.WriteHeader(400)
			fmt.Fprint(w, `{"error_code":"refresh_token_not_found"}`)
		default:
			t.Error("unexpected endpoint")
			w.WriteHeader(500)
		}
	})
	email := "a@example.invalid"
	id, e := p.Signup(ctx, email, "private")
	if e != nil || id != "u" {
		t.Fatal(e)
	}
	if _, e = p.Login(ctx, email, "private"); !errors.Is(e, ErrEmailNotConfirmed) {
		t.Fatal("missing pre-confirmation denial")
	}
	v, e := p.VerifyOTP(ctx, email, "123456")
	if e != nil || v.UserID != id {
		t.Fatal(e)
	}
	if e = p.Logout(ctx, v); e != nil {
		t.Fatal(e)
	}
	s, e := p.Login(ctx, email, "private")
	if e != nil || s.UserID != id {
		t.Fatal(e)
	}
	u, e := p.User(ctx, s.AccessToken)
	if e != nil || !u.Confirmed || u.ID != id || u.Email != email {
		t.Fatal(e)
	}
	if e = p.Select(ctx, s.AccessToken, "org"); e != nil {
		t.Fatal(e)
	}
	m, e := p.Context(ctx, s.AccessToken)
	if e != nil || m != (PublicContext{"u", "org", "admin"}) {
		t.Fatal(e)
	}
	if e = p.Logout(ctx, s); e != nil || revoked.Load() != 2 {
		t.Fatal(e)
	}
	data, _ := json.Marshal(s)
	if string(data) != "{}" || strings.Contains(fmt.Sprintf("%v %#v", s, s), "secret") {
		t.Fatal("session exposed")
	}
}

func TestPublicIdentityContextOnly(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		ok     bool
	}{
		{200, `{"userId":"u","activeTenantRef":"t","memberships":[{"tenantRef":"t","status":"active","role":"member"}]}`, true},
		{200, `{"userId":"u","activeTenantRef":"t","memberships":[{"tenantRef":"x","status":"active","role":"admin"}]}`, false},
		{200, `{"userId":"u","activeTenantRef":"t","memberships":[{"tenantRef":"t","status":"suspended","role":"admin"}]}`, false},
		{503, `{"error":{"code":"identity_projection_unavailable","message":"private"}}`, false},
		{401, `{"error":{"code":"private"}}`, false},
		{302, "", false},
	} {
		var count atomic.Int32
		p := identityServer(t, func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			if r.Method != "GET" || r.URL.Path != "/context" || r.Header.Get("Authorization") != "Bearer private" {
				t.Error("unexpected call")
			}
			w.Header().Set("Location", "/other")
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
		})
		_, e := p.Context(context.Background(), "private")
		if count.Load() != 1 || (e == nil) != tc.ok || e != nil && strings.Contains(e.Error(), "private") {
			t.Fatal("unexpected context result")
		}
	}
}

func TestPublicIdentityFailClosed(t *testing.T) {
	ctx := context.Background()
	var replacement atomic.Bool
	p := identityServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/logout":
			if r.Header.Get("Authorization") == "Bearer replacement" {
				replacement.Store(true)
			}
			w.WriteHeader(204)
		case "/auth/token":
			fmt.Fprint(w, `{"access_token":"replacement"}`)
		case "/select":
			fmt.Fprint(w, `{"active":true,"tenantRef":"other"}`)
		default:
			t.Error("unexpected call")
		}
	})
	if p.Logout(ctx, PublicSession{"a", "r", "u"}) == nil || !replacement.Load() {
		t.Fatal("replacement session not cleaned")
	}
	if p.Select(ctx, "a", "t") == nil {
		t.Fatal("accepted wrong tenant")
	}
	if _, e := p.VerifyOTP(ctx, "a@example.invalid", "invalid"); e == nil {
		t.Fatal("accepted invalid OTP")
	}
	p.ContextURL = "http://example.invalid/context"
	if _, e := p.Context(ctx, "a"); e == nil {
		t.Fatal("accepted plaintext")
	}
}
