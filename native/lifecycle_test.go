package native

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestLifecycle(t *testing.T) {
	for k, p := range lifecycles {
		all := slices.Concat(p.steps, p.cleanup)
		for fail := -1; fail < len(all); fail++ {
			var seen []string
			err := RunLifecycle(context.Background(), k, func(_ context.Context, op string) error {
				seen = append(seen, op)
				if fail >= 0 && op == all[fail] {
					return errors.New("private response")
				}
				return nil
			})
			want := all
			if fail == 0 {
				want = all[:1]
			} else if fail > 0 && fail < len(p.steps) {
				want = slices.Concat(p.steps[:fail+1], p.cleanup)
			}
			if !slices.Equal(want, seen) || (err != nil) != (fail >= 0) || err != nil && strings.Contains(err.Error(), "private response") {
				t.Fatal(k, fail, seen, err)
			}
		}
	}
}
func TestLifecycleCancel(t *testing.T) {
	c, cancel := context.WithCancel(context.Background())
	defer cancel()
	cleaned := false
	err := RunLifecycle(c, "account", func(ctx context.Context, op string) error {
		if op == "account.create_unverified" {
			cancel()
		}
		if op == "account.delete_owned" {
			cleaned = ctx.Err() == nil
		}
		return nil
	})
	if err == nil || !cleaned {
		t.Fatal(err)
	}
}
