package native

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"regexp"
	"time"
)

var smokeUserID = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

func smokeAdmin(ctx context.Context, call MCPCall) bool {
	if call == nil {
		return false
	}
	r, e := call(ctx, "tenant_organization_context_list", map[string]any{})
	if e != nil {
		return false
	}
	rows, ok := r["organizations"].([]any)
	if !ok {
		return false
	}
	found := false
	for _, row := range rows {
		m, ok := row.(map[string]any)
		if !ok {
			return false
		}
		if m["active"] == false {
			continue
		}
		if found || m["active"] != true || m["tenantRef"] != "admin" || m["kind"] != "system" || (m["role"] != "admin" && m["role"] != "owner") {
			return false
		}
		found = true
	}
	return found
}

// AdminSmoke requires an existing admin session. It never switches organizations,
// invites a member, confirms an email or uses a caller-supplied resource ID.
func AdminSmoke(ctx context.Context, call MCPCall) (err error) {
	if !smokeAdmin(ctx, call) {
		return errors.New("admin context required")
	}
	var nonce [12]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return errors.New("run identifier unavailable")
	}
	ref := "hc-" + hex.EncodeToString(nonce[:])
	email, label := ref+"@example.invalid", ref+" updated"
	var uid string
	owned, member := false, false
	user := func(c context.Context, action string, args map[string]any) (map[string]any, error) {
		if args == nil {
			args = map[string]any{}
		}
		args["action"] = action
		if action != "create" {
			args["userId"] = uid
		}
		return call(c, "platform_user", args)
	}
	org := func(c context.Context, action string, args map[string]any) (map[string]any, error) {
		if args == nil {
			args = map[string]any{}
		}
		args["action"], args["tenantRef"] = action, ref
		return call(c, "platform_organization", args)
	}
	readUser := func(c context.Context, updated bool) bool {
		u, e := user(c, "get", nil)
		return e == nil && u["id"] == uid && u["email"] == email && u["deleted"] == false && u["emailConfirmed"] == false && (u["displayName"] == label || !updated && u["displayName"] == ref)
	}
	readOrg := func(c context.Context, state string, updated bool) bool {
		o, e := org(c, "get", nil)
		return e == nil && o["tenantRef"] == ref && o["status"] == state && (o["displayName"] == label || !updated && o["displayName"] == ref)
	}
	checkMember := func(c context.Context, role, status string) bool {
		r, e := org(c, "members", nil)
		rows, ok := r["members"].([]any)
		if e != nil || !ok || r["tenantRef"] != ref {
			return false
		}
		for _, raw := range rows {
			row, ok := raw.(map[string]any)
			if ok && row["userId"] == uid {
				return row["role"] == role && row["status"] == status
			}
		}
		return false
	}
	defer func() {
		if uid == "" {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Minute)
		defer cancel()
		if !smokeAdmin(cleanup, call) {
			err = errors.Join(err, errors.New("cleanup blocked by context drift"))
			return
		}
		userOwned := readUser(cleanup, false)
		orgOwned := owned && readOrg(cleanup, "active", false)
		if owned && !orgOwned {
			err = errors.Join(err, errors.New("organization cleanup ownership unverified"))
		}
		if member && userOwned && orgOwned {
			m, e := org(cleanup, "remove_member", map[string]any{"userId": uid})
			if e != nil || m["status"] != "suspended" || m["userId"] != uid || m["tenantRef"] != ref {
				err = errors.Join(err, errors.New("member removal unverified"))
			}
		}
		if orgOwned {
			o, e := org(cleanup, "archive", nil)
			if e != nil || o["status"] != "suspended" || o["tenantRef"] != ref || !readOrg(cleanup, "suspended", false) {
				err = errors.Join(err, errors.New("organization archival unverified"))
			}
		}
		if !userOwned {
			err = errors.Join(err, errors.New("account cleanup ownership unverified"))
			return
		}
		// A deleted account may no longer be readable. Require the exact deletion receipt.
		u, e := user(cleanup, "delete", nil)
		if e != nil || u["deleted"] != true || u["id"] != uid {
			err = errors.Join(err, errors.New("soft deletion unverified"))
		}
	}()
	u, e := user(ctx, "create", map[string]any{"email": email, "displayName": ref})
	id, ok := u["id"].(string)
	if e != nil || !ok || !smokeUserID.MatchString(id) || u["email"] != email || u["displayName"] != ref || u["emailConfirmed"] != false || u["deleted"] != false {
		return errors.New("account creation unverified")
	}
	uid = id
	o, e := org(ctx, "create", map[string]any{"displayName": ref})
	if e != nil || o["tenantRef"] != ref {
		return errors.New("organization creation unverified")
	}
	owned = true
	if !readUser(ctx, false) || !readOrg(ctx, "active", false) {
		return errors.New("creation readback failed")
	}
	if _, e = user(ctx, "update", map[string]any{"displayName": label}); e != nil || !readUser(ctx, true) {
		return errors.New("account update unverified")
	}
	if _, e = org(ctx, "rename", map[string]any{"displayName": label}); e != nil || !readOrg(ctx, "active", true) {
		return errors.New("organization rename unverified")
	}
	member = true // A response can be lost after the write. Both endpoints belong to this run.
	for _, step := range []struct{ action, role string }{{"add_member", "member"}, {"set_member_role", "billing"}} {
		m, e := org(ctx, step.action, map[string]any{"userId": uid, "role": step.role})
		if e != nil || m["tenantRef"] != ref || m["userId"] != uid || m["role"] != step.role || !checkMember(ctx, step.role, "active") {
			return errors.New("membership change unverified")
		}
	}
	return nil
}
