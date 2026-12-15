package native

import (
	"context"
	"errors"
	"net/mail"
	"regexp"
	"strings"
	"time"
)

// Admin is a separate human administrator session. It is never used for
// tenant discovery and must not be forwarded to the guest.
type BootInput struct {
	Admin             MCPCall `json:"-"`
	OrganizationRef   string  `json:"organizationRef"`
	UserID            string  `json:"userId"`
	ExpectedEmail     string  `json:"expectedEmail"`
	RuntimeUID        string  `json:"runtimeUID"`
	ProviderSandboxID string  `json:"providerSandboxId"`
	IdempotencyKey    string  `json:"idempotencyKey"`
	PlanHash          string  `json:"planHash,omitempty"`
	LoginMethod       string  `json:"loginMethod,omitempty"`
	Apply             bool    `json:"apply"`
}

var bootUUID = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
var bootDigest = regexp.MustCompile("^[0-9a-f]{64}$")
var bootOrg = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,127}$")

func bootOwned(list map[string]any, in BootInput) bool {
	if list["tenantRef"] != in.OrganizationRef {
		return false
	}
	items, _ := list["instances"].([]any)
	runtime, mailbox := 0, 0
	for _, raw := range items {
		item, _ := raw.(map[string]any)
		meta, _ := item["metadata"].(map[string]any)
		spec, _ := item["spec"].(map[string]any)
		status, _ := item["status"].(map[string]any)
		access, _ := status["access"].(map[string]any)
		switch {
		case meta["uid"] == in.RuntimeUID || access["providerSandboxId"] == in.ProviderSandboxID:
			if status["phase"] != "Ready" || spec["serviceClass"] != "sandbox.runtime.v1" || meta["uid"] != in.RuntimeUID || access["providerSandboxId"] != in.ProviderSandboxID {
				return false
			}
			runtime++
		case access["email"] == in.ExpectedEmail:
			params, _ := spec["parameters"].(map[string]any)
			// An owned mailbox may still await workload authorization. It is
			// not a mail access receipt and does not block the custody preflight.
			if (status["phase"] != "Ready" && status["phase"] != "AuthorizationRequired") || spec["serviceClass"] != "collaboration.stalwart.v1" || params["identityUserRef"] != in.UserID {
				return false
			}
			mailbox++
		default:
			continue
		}
		labels, _ := meta["labels"].(map[string]any)
		if labels["tenancy.re8ch.com/tenant"] != in.OrganizationRef || spec["tenantRef"] != in.OrganizationRef ||
			spec["lifecycle"] != "Requested" || item["fulfillmentState"] == "legacy-intent-only" || item["provisioned"] == false {
			return false
		}
	}
	return runtime == 1 && mailbox == 1
}

// Boot verifies ownership and obtains only a custody receipt. Apply requires
// the previously reviewed digest, recomputed by the authority with the same key.
func Boot(ctx context.Context, call MCPCall, in BootInput) (map[string]any, error) {
	addr, err := mail.ParseAddress(in.ExpectedEmail)
	if err != nil || addr.Address != in.ExpectedEmail || len(in.ExpectedEmail) > 254 {
		return nil, errors.New("bootstrap requires a bound mailbox; UID-only accounts are unsupported")
	}
	if call == nil || in.Admin == nil || !bootOrg.MatchString(in.OrganizationRef) || in.OrganizationRef == "admin" ||
		!bootUUID.MatchString(in.UserID) || !bootUUID.MatchString(in.RuntimeUID) || strings.TrimSpace(in.ProviderSandboxID) == "" ||
		len(in.ProviderSandboxID) > 128 || len(in.IdempotencyKey) < 16 || len(in.IdempotencyKey) > 128 ||
		(in.LoginMethod != "" && in.LoginMethod != "password" && in.LoginMethod != "one-time-link") ||
		(in.Apply && !bootDigest.MatchString(in.PlanHash)) || (!in.Apply && in.PlanHash != "") {
		return nil, errors.New("invalid bootstrap target, authorization or plan")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	list, err := call(ctx, "service_instance_list", map[string]any{})
	if err != nil || !bootOwned(list, in) {
		return nil, errors.New("tenant runtime and mailbox ownership not verified")
	}
	invoke := func(apply bool) (map[string]any, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		args := map[string]any{"userId": in.UserID, "organizationRef": in.OrganizationRef, "expectedEmail": in.ExpectedEmail, "runtimeUID": in.RuntimeUID, "providerSandboxId": in.ProviderSandboxID, "agentManaged": true, "apply": apply, "idempotencyKey": in.IdempotencyKey}
		if in.LoginMethod != "" {
			args["loginMethod"] = in.LoginMethod
		}
		state := "planned"
		if apply {
			state = "sealed"
			args["planHash"] = in.PlanHash
		}
		r, e := in.Admin(ctx, "platform_agent_session_bootstrap", args)
		hash, _ := r["planHash"].(string)
		expiry, _ := r["expiresAt"].(string)
		expires, parseErr := time.Parse(time.RFC3339, expiry)
		ref := "credential://agent-session/" + in.RuntimeUID
		if e != nil || r["state"] != state || r["custodyRef"] != ref || !bootDigest.MatchString(hash) || parseErr != nil || !expires.After(time.Now()) || (in.Apply && hash != in.PlanHash) {
			return nil, errors.New("bootstrap receipt unverified; reconcile before retry")
		}
		return map[string]any{"state": state, "custodyRef": ref, "planHash": hash, "expiresAt": expiry}, nil
	}
	plan, err := invoke(false)
	if err != nil || !in.Apply {
		return plan, err
	}
	return invoke(true)
}
