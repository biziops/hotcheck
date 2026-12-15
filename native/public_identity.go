package native

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// PublicIdentity uses trusted operator-supplied HTTPS URLs. AuthURL is the
// GoTrue base; ContextURL and SelectURL are complete operation URLs.
type PublicIdentity struct {
	AuthURL, ContextURL, SelectURL string
	APIKey                         string       `json:"-"`
	Client                         *http.Client `json:"-"`
}

// PublicSession must stay in memory. Never include it in evidence.
type PublicSession struct {
	AccessToken, RefreshToken, UserID string `json:"-"`
}

func (PublicSession) String() string   { return "[redacted session]" }
func (PublicSession) GoString() string { return "[redacted session]" }

type PublicUser struct {
	ID, Email string
	Confirmed bool
}
type PublicContext struct{ UserID, TenantRef, Role string }

var ErrEmailNotConfirmed = errors.New("email_not_confirmed")
var publicOTP = regexp.MustCompile("^[0-9]{6,10}$")

func (p PublicIdentity) auth(path string) string {
	base := p.AuthURL
	if base == "" {
		base = "https://db-rw.re8ch.com/auth/v1"
	}
	return strings.TrimRight(base, "/") + path
}

func (p PublicIdentity) request(ctx context.Context, op, endpoint, bearer string, body any) (int, []byte, error) {
	u, e := url.Parse(endpoint)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return 0, nil, errors.New("invalid HTTPS endpoint")
	}
	var reader io.Reader
	method := http.MethodGet
	if body != nil {
		data, e := json.Marshal(body)
		if e != nil {
			return 0, nil, errors.New("invalid identity request")
		}
		reader = bytes.NewReader(data)
		method = http.MethodPost
	}
	req, e := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if e != nil {
		return 0, nil, errors.New("invalid identity endpoint")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if p.APIKey != "" && (strings.HasPrefix(endpoint, p.auth("/")) || op == "select") {
		req.Header.Set("apikey", p.APIKey)
	}
	var client http.Client
	if p.Client != nil {
		client = *p.Client
	}
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if client.Timeout == 0 {
		client.Timeout = 30 * time.Second
	}
	resp, e := client.Do(req)
	if e != nil {
		return 0, nil, fmt.Errorf("%s transport failed", op)
	}
	defer resp.Body.Close()
	data, e := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if e != nil || len(data) > 1<<20 {
		return resp.StatusCode, nil, fmt.Errorf("%s response unavailable", op)
	}
	return resp.StatusCode, data, nil
}

func (p PublicIdentity) invoke(ctx context.Context, op, endpoint, bearer string, body, out any) error {
	status, data, e := p.request(ctx, op, endpoint, bearer, body)
	if e != nil {
		return e
	}
	if status != 200 {
		var d struct {
			Code  string `json:"error_code"`
			Error struct{ Code string }
		}
		if json.Unmarshal(data, &d) == nil {
			if op == "login" && status == 400 && d.Code == "email_not_confirmed" {
				return ErrEmailNotConfirmed
			}
			if op == "context" {
				switch d.Error.Code {
				case "identity_projection_unavailable", "identity_unavailable", "unauthorized", "active_organization_required":
					return fmt.Errorf("context HTTP %d %s", status, d.Error.Code)
				}
			}
		}
		return fmt.Errorf("%s HTTP %d", op, status)
	}
	if json.Unmarshal(data, out) != nil {
		return fmt.Errorf("%s invalid response", op)
	}
	return nil
}

// Signup requires an unconfirmed, new account. The caller supplies the owned test mailbox.
func (p PublicIdentity) Signup(ctx context.Context, email, password string) (string, error) {
	var u struct {
		ID, Email  string
		Identities []json.RawMessage
		Access     string `json:"access_token"`
		Confirmed  string `json:"email_confirmed_at"`
	}
	if email == "" || password == "" {
		return "", errors.New("missing signup inputs")
	}
	if e := p.invoke(ctx, "signup", p.auth("/signup"), "", map[string]string{"email": email, "password": password}, &u); e != nil {
		return "", e
	}
	if u.ID == "" || !strings.EqualFold(u.Email, email) || len(u.Identities) == 0 || u.Access != "" || u.Confirmed != "" {
		return "", errors.New("expected pending signup")
	}
	return u.ID, nil
}

func (p PublicIdentity) issue(ctx context.Context, op, path, email string, body map[string]string) (PublicSession, error) {
	var d struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		User    struct{ ID, Email string }
	}
	if e := p.invoke(ctx, op, p.auth(path), "", body, &d); e != nil {
		return PublicSession{}, e
	}
	if d.Access == "" || d.Refresh == "" || d.User.ID == "" || email == "" || !strings.EqualFold(d.User.Email, email) {
		if d.Access != "" {
			_ = p.logout(ctx, d.Access)
		}
		return PublicSession{}, errors.New("invalid session binding")
	}
	return PublicSession{d.Access, d.Refresh, d.User.ID}, nil
}

func (p PublicIdentity) VerifyOTP(ctx context.Context, email, otp string) (PublicSession, error) {
	if !publicOTP.MatchString(otp) {
		return PublicSession{}, errors.New("invalid OTP format")
	}
	return p.issue(ctx, "verify", "/verify", email, map[string]string{"type": "signup", "email": email, "token": otp})
}

func (p PublicIdentity) Login(ctx context.Context, email, password string) (PublicSession, error) {
	return p.issue(ctx, "login", "/token?grant_type=password", email, map[string]string{"email": email, "password": password})
}

func (p PublicIdentity) User(ctx context.Context, token string) (PublicUser, error) {
	var u struct {
		ID, Email string
		Confirmed string `json:"email_confirmed_at"`
	}
	if token == "" {
		return PublicUser{}, errors.New("missing session")
	}
	if e := p.invoke(ctx, "user", p.auth("/user"), token, nil, &u); e != nil {
		return PublicUser{}, e
	}
	if u.ID == "" {
		return PublicUser{}, errors.New("missing user identity")
	}
	return PublicUser{u.ID, u.Email, u.Confirmed != ""}, nil
}

// Select changes the account-wide active organization. Read Context after selection.
func (p PublicIdentity) Select(ctx context.Context, token, tenant string) error {
	if token == "" || tenant == "" {
		return errors.New("missing selection inputs")
	}
	endpoint := p.SelectURL
	if endpoint == "" {
		endpoint = "https://db-rw.re8ch.com/identity/rest/v1/rpc/select_active_organization"
	}
	var r struct {
		TenantRef string
		Active    bool
	}
	if e := p.invoke(ctx, "select", endpoint, token, map[string]string{"p_tenant_ref": tenant}, &r); e != nil {
		return e
	}
	if r.TenantRef != tenant || !r.Active {
		return errors.New("selection mismatch")
	}
	return nil
}

// Context is read-only and accepts an existing bearer without credentials or refresh tokens.
func (p PublicIdentity) Context(ctx context.Context, token string) (PublicContext, error) {
	if token == "" {
		return PublicContext{}, errors.New("missing session")
	}
	endpoint := p.ContextURL
	if endpoint == "" {
		endpoint = "https://api.re8ch.com/auth/v2/catalog-context"
	}
	var d struct {
		UserID, ActiveTenantRef string
		Memberships             []struct{ TenantRef, Role, Status string }
	}
	if e := p.invoke(ctx, "context", endpoint, token, nil, &d); e != nil {
		return PublicContext{}, e
	}
	role := ""
	for _, m := range d.Memberships {
		if m.TenantRef == d.ActiveTenantRef && m.Status == "active" {
			if role != "" || m.Role == "" {
				return PublicContext{}, errors.New("ambiguous membership")
			}
			role = m.Role
		}
	}
	if d.UserID == "" || d.ActiveTenantRef == "" || role == "" {
		return PublicContext{}, errors.New("no active membership")
	}
	return PublicContext{d.UserID, d.ActiveTenantRef, role}, nil
}

func (p PublicIdentity) logout(ctx context.Context, access string) error {
	status, _, e := p.request(ctx, "logout", p.auth("/logout?scope=local"), access, struct{}{})
	if e != nil {
		return e
	}
	if status != 204 && status != 200 {
		return fmt.Errorf("logout HTTP %d", status)
	}
	return nil
}

// Logout succeeds only when a refresh with the old token is explicitly denied.
func (p PublicIdentity) Logout(ctx context.Context, s PublicSession) error {
	if s.AccessToken == "" || s.RefreshToken == "" {
		return errors.New("incomplete session")
	}
	if e := p.logout(ctx, s.AccessToken); e != nil {
		return e
	}
	status, data, e := p.request(ctx, "refresh", p.auth("/token?grant_type=refresh_token"), "", map[string]string{"refresh_token": s.RefreshToken})
	if e != nil {
		return e
	}
	var d struct {
		Code   string `json:"error_code"`
		Access string `json:"access_token"`
	}
	if json.Unmarshal(data, &d) != nil {
		return errors.New("invalid refresh response")
	}
	if status == 200 || d.Access != "" {
		if d.Access != "" {
			if e := p.logout(ctx, d.Access); e != nil {
				return errors.New("replacement session cleanup failed")
			}
		}
		return errors.New("logout did not revoke refresh")
	}
	if status == 400 || status == 401 || status == 403 {
		switch d.Code {
		case "refresh_token_not_found", "refresh_token_already_used", "session_not_found", "session_expired":
			return nil
		}
	}
	return fmt.Errorf("refresh rejection unverified HTTP %d", status)
}
