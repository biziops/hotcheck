package planner

import (
	"bytes"
	"encoding/hex"
	"slices"
	"testing"
	"time"
)

var key = bytes.Repeat([]byte{1}, 32)
var epoch = time.Unix(1700000000, 0)

func graph() []Node {
	return []Node{{ID: "leaf", Digest: "leaf-1", Depends: []string{"branch"}}, {ID: "branch", Digest: "branch-1", Depends: []string{"root"}}, {ID: "root", Digest: "root-1"}, {ID: "other", Digest: "other-1"}}
}
func mustPlan(t *testing.T, nodes []Node, prev []byte, age time.Duration) *PlanResult {
	t.Helper()
	p, err := Plan(nodes, "alpha", prev, key, epoch.Add(age), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func accept(t *testing.T, p *PlanResult) []byte {
	t.Helper()
	r, err := p.Accept(p.Run)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func TestGeneratedTable(t *testing.T) {
	for mask := 0; mask < 256; mask++ {
		bit := func(i int) bool { return mask&(1<<i) != 0 }
		if reusable(bit(0), bit(1), bit(2), bit(3), bit(4), bit(5), bit(6), bit(7)) != (mask == 127) {
			t.Fatalf("mask %d", mask)
		}
	}
}
func TestTransitiveInvalidation(t *testing.T) {
	p := mustPlan(t, graph(), nil, 0)
	if !slices.Equal(p.Run, []string{"root", "branch", "leaf", "other"}) {
		t.Fatal(p.Run)
	}
	r := accept(t, p)
	p = mustPlan(t, graph(), r, time.Minute)
	if len(p.Run) != 0 || !bytes.Equal(accept(t, p), r) {
		t.Fatal("cache hit renewed evidence")
	}

	g := graph()
	g[2].Digest = "root-2"
	p = mustPlan(t, g, r, 10*time.Minute)
	if !slices.Equal(p.Run, []string{"root", "branch", "leaf"}) || !slices.Equal(p.Reuse, []string{"other"}) {
		t.Fatal(p.Run, p.Reuse)
	}
	r2 := accept(t, p)
	p = mustPlan(t, g, r2, time.Hour)
	if !slices.Equal(p.Run, []string{"other"}) {
		t.Fatal("reused evidence must expire at original deadline", p.Run)
	}
	g = graph()
	g[2].Always = true
	if p = mustPlan(t, g, r, time.Minute); len(p.Run) != 3 {
		t.Fatal("mandatory check must invalidate descendants")
	}
	g = graph()
	g[1].Depends = []string{"other"}
	p = mustPlan(t, g, r, time.Minute)
	if !slices.Equal(p.Run, []string{"branch", "leaf"}) {
		t.Fatal("dependency edge replacement", p.Run)
	}
}
func TestTrustAndLifetimes(t *testing.T) {
	r := accept(t, mustPlan(t, graph(), nil, 0))
	wrong := bytes.Clone(r)
	wrong[bytes.Index(r, []byte("alpha"))] = 'x'
	for _, tc := range []struct {
		scope     string
		prev, key []byte
		now, ttl  time.Duration
	}{
		{"alpha", wrong, key, 0, time.Hour},
		{"xlpha", wrong, key, 0, time.Hour},
		{"beta", r, key, 0, time.Hour},
		{"alpha", r, bytes.Repeat([]byte{2}, 32), 0, time.Hour},
		{"alpha", r, key, -time.Second, time.Hour},
		{"alpha", r, key, time.Hour, 24 * time.Hour},
		{"alpha", r, key, time.Minute, time.Minute},
		{"alpha", []byte("bad"), key, 0, time.Hour},
	} {
		p, err := Plan(graph(), tc.scope, tc.prev, tc.key, epoch.Add(tc.now), tc.ttl)
		if err != nil || len(p.Reuse) != 0 {
			t.Fatal(tc.scope, err, p)
		}
	}
	for _, flag := range []string{"passed", "cleaned"} {
		a, _ := read(r, key)
		row := a.Records["root"]
		if flag == "passed" {
			row.Passed = false
		} else {
			row.Cleaned = false
		}
		a.Records["root"] = row
		modified := encode(envelope{Receipt: a, MAC: hex.EncodeToString(mac(a, key))})
		if p := mustPlan(t, graph(), modified, time.Minute); len(p.Run) != 3 {
			t.Fatal(flag, p.Run)
		}
	}
}
func TestRejectIncompleteOrStaleAcceptance(t *testing.T) {
	p := mustPlan(t, graph(), nil, 0)
	run := slices.Clone(p.Run)
	p.Run = nil
	for _, ids := range [][]string{nil, run[:3], {"root", "branch", "leaf", "leaf"}, {"root", "branch", "leaf", "bogus"}} {
		if _, err := p.Accept(ids); err == nil {
			t.Fatal("accepted", ids)
		}
	}
	p.start = time.Now().Add(-2 * time.Hour)
	if _, err := p.Accept(run); err == nil {
		t.Fatal("stale plan")
	}
}
func TestInvalidGraph(t *testing.T) {
	for _, dep := range [][]string{{"branch"}, {"missing"}, {"root", "root"}} {
		g := graph()
		g[2].Depends = dep
		if _, err := Plan(g, "alpha", nil, key, epoch, time.Hour); err == nil {
			t.Fatal(dep)
		}
	}
	g := graph()
	g[0].Revoked = true
	if _, err := Plan(g, "alpha", nil, key, epoch, time.Hour); err == nil {
		t.Fatal("revoked")
	}
}
