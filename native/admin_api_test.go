package native

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestAdminSmoke(t *testing.T) {
	for _, mode := range []string{"success", "wrong-context", "wrong-user", "wrong-org", "rename-failed", "lost-join", "cancel", "membership-drift", "archive-failed", "archive-readback", "delete-mismatch", "context-drift", "account-drift"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			const id = "12345678-1111-4222-8333-123456789abc"
			var ref, email, username, orgname, role string
			var removed, archived, deleted bool
			reads := 0
			call := func(c context.Context, tool string, a map[string]any) (map[string]any, error) {
				if c.Err() != nil {
					t.Fatal("cancelled cleanup")
				}
				if tool == "tenant_organization_context_list" {
					reads++
					ok := mode != "wrong-context" && !(mode == "context-drift" && reads > 1)
					return map[string]any{"organizations": []any{map[string]any{"active": ok, "tenantRef": "admin", "kind": "system", "role": "admin"}}}, nil
				}
				if mode == "wrong-context" {
					t.Fatal("admin required")
				}
				action := a["action"].(string)
				if tool == "platform_user" {
					if action == "create" {
						ref = a["displayName"].(string)
						username = ref
						email = a["email"].(string)
						if !strings.HasPrefix(ref, "hc-") || len(ref) != 27 || email != ref+"@example.invalid" {
							t.Fatal("unsafe identity")
						}
					} else if a["userId"] != id || mode == "wrong-user" {
						t.Fatal("foreign account")
					}
					switch action {
					case "create", "get":
						r := map[string]any{"id": id, "displayName": username, "email": email, "deleted": false, "emailConfirmed": false}
						if mode == "wrong-user" || mode == "account-drift" && reads > 1 {
							r["email"] = "PRIVATE"
						}
						return r, nil
					case "update":
						username = a["displayName"].(string)
						return nil, nil
					case "delete":
						deleted = true
						return map[string]any{"deleted": true, "id": map[bool]string{true: "other", false: id}[mode == "delete-mismatch"]}, nil
					}
				}
				if tool != "platform_organization" || a["tenantRef"] != ref || mode == "wrong-org" && action != "create" {
					t.Fatal("foreign organization")
				}
				r := map[string]any{"tenantRef": ref}
				switch action {
				case "create":
					orgname = a["displayName"].(string)
					if mode == "wrong-org" {
						r["tenantRef"] = "other"
					}
				case "get":
					r["displayName"] = orgname
					r["status"] = "active"
					if archived && mode != "archive-readback" {
						r["status"] = "suspended"
					}
				case "rename":
					if mode == "rename-failed" {
						return nil, errors.New("PRIVATE")
					}
					orgname = a["displayName"].(string)
				case "add_member", "set_member_role", "remove_member":
					if a["userId"] != id {
						t.Fatal("foreign member")
					}
					r["userId"] = id
					if action == "remove_member" {
						removed = true
						r["status"] = "suspended"
						break
					}
					role = a["role"].(string)
					if mode == "lost-join" {
						return nil, errors.New("PRIVATE")
					}
					if mode == "cancel" {
						cancel()
						return nil, ctx.Err()
					}
					r["role"] = role
				case "members":
					status := "active"
					if mode == "membership-drift" {
						status = "suspended"
					}
					r["members"] = []any{map[string]any{"userId": id, "role": role, "status": status}}
				case "archive":
					archived = true
					if mode == "archive-failed" {
						return nil, errors.New("PRIVATE")
					}
					r["status"] = "suspended"
				default:
					t.Fatal("unexpected operation")
				}
				return r, nil
			}
			e := AdminSmoke(ctx, call)
			if (e == nil) != (mode == "success") || e != nil && (strings.Contains(e.Error(), "PRIVATE") || strings.Contains(e.Error(), id) || ref != "" && strings.Contains(e.Error(), ref)) {
				t.Fatal("invalid result or private error")
			}
			noWrite := mode == "wrong-context" || mode == "wrong-user" || mode == "context-drift"
			if deleted != (!noWrite && mode != "account-drift") || archived != (!noWrite && mode != "wrong-org") || removed != (!noWrite && mode != "wrong-org" && mode != "rename-failed" && mode != "account-drift") {
				t.Fatal("cleanup mismatch")
			}
		})
	}
}
