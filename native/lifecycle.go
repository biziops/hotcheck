package native

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// LifecycleStep is an operation in a run-scoped public adapter. The adapter
// owns identities, conditional writes, exact resource IDs and response checks.
// It must reject unexpected denials and ambiguous write outcomes.
type LifecycleStep func(context.Context, string) error

type lifecycle struct{ steps, cleanup []string }

var lifecycles = map[string]lifecycle{
	"signup": {
		[]string{"signup.absent", "signup.request_challenge", "signup.unconfirmed_login_denied", "signup.receive_mailbox_otp", "signup.confirm_same_subject", "signup.close_confirmation_session", "signup.password_login", "signup.verify_subject", "signup.logout", "signup.refresh_denied"},
		[]string{"signup.reconcile_owned", "signup.close_owned_sessions", "signup.delete_owned", "signup.verify_deleted"}},
	"account": {
		[]string{"account.absent", "account.create_unverified", "account.read_id", "account.update_display", "account.verify_display", "account.foreign_denied"},
		[]string{"account.delete_owned", "account.verify_deleted"}},
	"organization": {
		[]string{"org.absent", "org.create", "org.read_id", "org.rename", "org.verify_name", "member.add", "member.verify", "member.change_role", "member.verify_role", "org.foreign_denied"},
		[]string{"member.remove_owned", "member.verify_absent", "org.archive_owned", "org.verify_archived"}},
	"tool": {
		[]string{"tool.absent", "tool.submit_revision", "tool.request_registration", "tool.validate", "tool.self_approval_denied", "tool.approve", "tool.publish", "tool.activate", "tool.verify_status", "tool.discover", "tool.call", "tool.foreign_denied", "tool.update_revision", "tool.verify_new_call"},
		[]string{"tool.withdraw_owned", "tool.verify_absent", "tool.cached_call_denied"}},
	"endpoint": {
		[]string{"endpoint.absent", "endpoint.preview", "endpoint.create", "endpoint.verify_https", "endpoint.foreign_denied", "endpoint.preview_update", "endpoint.update_if_current", "endpoint.verify_new_path", "endpoint.verify_old_path_absent"},
		[]string{"endpoint.delete_owned", "endpoint.verify_https_absent", "endpoint.verify_baseline"}},
}

// RunLifecycle never reuses evidence. Cleanup must only act on recorded
// run-owned IDs, including after cancellation or a lost response.
func RunLifecycle(ctx context.Context, kind string, run LifecycleStep) (err error) {
	p, ok := lifecycles[kind]
	if !ok || run == nil {
		return errors.New("invalid lifecycle")
	}
	step := func(c context.Context, op string) error {
		if e := c.Err(); e != nil {
			return e
		}
		if run(c, op) != nil {
			return fmt.Errorf("lifecycle failed at %s", op)
		}
		return nil
	}
	if err = step(ctx, p.steps[0]); err != nil {
		return err
	}
	defer func() {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		for _, op := range p.cleanup {
			err = errors.Join(err, step(c, op))
		}
	}()
	for _, op := range p.steps[1:] {
		if err = step(ctx, op); err != nil {
			return err
		}
	}
	return nil
}
