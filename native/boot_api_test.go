package native

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestBootCustody(t *testing.T) {
	for _, mode := range []string{"plan", "apply", "emptyEmail", "foreign", "missing", "ambiguous", "wrongOwner", "failed", "missingAdmin", "incorrectDigest", "changedKey", "expired", "wrongRef", "error", "cancel", "sealMismatch"} {
		t.Run(mode, func(t *testing.T) {
			hash := strings.Repeat("a", 64)
			in := BootInput{OrganizationRef: "demo", UserID: "11111111-1111-4111-8111-111111111111", RuntimeUID: "22222222-2222-4222-8222-222222222222", ExpectedEmail: "test@example.invalid", ProviderSandboxID: "demo-box", IdempotencyKey: "demo-idempotency-key", Apply: mode != "plan", LoginMethod: "one-time-link"}
			if in.Apply {
				in.PlanHash = hash
			}
			if mode == "emptyEmail" {
				in.ExpectedEmail = ""
			}
			if mode == "changedKey" {
				in.IdempotencyKey += "2"
			}
			mk := func(class string, access map[string]any) map[string]any {
				return map[string]any{
					"metadata": map[string]any{"labels": map[string]any{"tenancy.re8ch.com/tenant": "demo"}},
					"spec":     map[string]any{"tenantRef": "demo", "lifecycle": "Requested", "serviceClass": class},
					"status":   map[string]any{"phase": "Ready", "access": access}}
			}
			runtime := mk("sandbox.runtime.v1", map[string]any{"providerSandboxId": in.ProviderSandboxID})
			runtime["metadata"].(map[string]any)["uid"] = in.RuntimeUID
			owner := in.UserID
			if mode == "wrongOwner" {
				owner = "other"
			}
			box := mk("collaboration.stalwart.v1", map[string]any{"email": in.ExpectedEmail})
			box["status"].(map[string]any)["phase"] = "AuthorizationRequired"
			box["spec"].(map[string]any)["parameters"] = map[string]any{"identityUserRef": owner}
			items := []any{runtime, box}
			if mode == "foreign" {
				box["spec"].(map[string]any)["tenantRef"] = "foreign"
			}
			if mode == "failed" {
				runtime["status"].(map[string]any)["phase"] = "Failed"
			}
			if mode == "missing" {
				items = items[:1]
			}
			if mode == "ambiguous" {
				items = append(items, runtime)
			}
			tenant := func(_ context.Context, name string, a map[string]any) (map[string]any, error) {
				if name != "service_instance_list" || len(a) > 0 {
					t.Fatal("unexpected tenant call")
				}
				return map[string]any{"tenantRef": "demo", "instances": items}, nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			in.Admin = func(_ context.Context, name string, a map[string]any) (map[string]any, error) {
				calls++
				if name != "platform_agent_session_bootstrap" || a["idempotencyKey"] != in.IdempotencyKey || a["agentManaged"] != true || a["runtimeUID"] != in.RuntimeUID {
					t.Fatal("wrong admin request")
				}
				if mode == "error" {
					return nil, errors.New("private-response")
				}
				state := "planned"
				digest := hash
				if mode == "incorrectDigest" || mode == "changedKey" {
					digest = strings.Repeat("b", 64)
				}
				if a["apply"] == true {
					if calls != 2 || a["planHash"] != hash {
						t.Fatal("plan missing")
					}
					state = "sealed"
					if mode == "sealMismatch" {
						digest = strings.Repeat("c", 64)
					}
				}
				expiry := time.Now().Add(time.Minute)
				if mode == "expired" {
					expiry = time.Now().Add(-time.Minute)
				}
				if mode == "cancel" {
					cancel()
				}
				ref := "credential://agent-session/" + in.RuntimeUID
				if mode == "wrongRef" {
					ref = "foreign"
				}
				return map[string]any{"planHash": digest, "expiresAt": expiry.Format(time.RFC3339), "state": state, "custodyRef": ref, "access_token": "private-response"}, nil
			}
			if mode == "missingAdmin" {
				in.Admin = nil
			}
			r, err := Boot(ctx, tenant, in)
			if mode == "plan" || mode == "apply" {
				if err != nil || len(r) != 4 || r["access_token"] != nil || r["planHash"] != hash || calls != map[string]int{"plan": 1, "apply": 2}[mode] {
					t.Fatal("unexpected receipt")
				}
			} else if err == nil || r != nil || strings.Contains(err.Error(), "private-response") || (calls > 1 && mode != "sealMismatch") {
				t.Fatal("invalid bootstrap accepted")
			}
		})
	}
}
