package main

import (
	"encoding/json"
	"testing"
)

func TestPolicyAndScope(t *testing.T) {
	key := make([]byte, 32)
	h := header{Service: "identity", Scope: "db-A", Endpoint: "https://example.org", Guard: json.RawMessage("{}"), LimitMS: 100}
	p, e := schedule(h, key)
	if e != nil || len(p.Run) != 2 {
		t.Fatal(e)
	}
	h.Previous, e = p.Accept(p.Run)
	if e != nil {
		t.Fatal(e)
	}
	h.LimitMS = 200
	p, e = schedule(h, key)
	if e != nil || len(p.Run) != 1 || p.Reuse[0] != "denial" {
		t.Fatal(e)
	}
	if _, e = p.Accept(nil); e == nil {
		t.Fatal("empty runtime evidence")
	}
	h.Scope = "db-B"
	p, e = schedule(h, key)
	if e != nil || len(p.Run) != 2 {
		t.Fatal("cross customer reuse")
	}
}
