// Package planner evaluates Lean's reuse predicate in dependency order.
// Callers serialize plan, execution and acceptance per installation. Persist
// only a successful candidate's receipt, using an atomic replace.
package planner

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

//go:embed reuse.bin
var table string

// Node.Digest must cover all effective local inputs, including workflow,
// model, implementation, routing and policy. The planner binds dependency
// IDs and their transitive digests separately. Revoked prohibits execution too.
type Node struct {
	ID      string
	Digest  string
	Depends []string
	Always  bool
	Revoked bool
}

type record struct {
	Digest  string `json:"digest"`
	Started int64  `json:"started_ns"`
	Expiry  int64  `json:"expiry_ns"`
	Passed  bool   `json:"passed"`
	Cleaned bool   `json:"cleaned"`
}

type receipt struct {
	Scope   string            `json:"scope"`
	Records map[string]record `json:"records"`
}

type envelope struct {
	Receipt receipt `json:"receipt"`
	MAC     string  `json:"hmac_sha256"`
}

// PlanResult keeps a private copy of the required check set. Editing Run
// or Reuse cannot reduce what must be presented at acceptance.
type PlanResult struct {
	Run, Reuse []string
	required   map[string]bool
	candidate  receipt
	key        []byte
	now, start time.Time
	ttl        time.Duration
}

func encode(v any) []byte {
	// All inputs are acyclic combinations of strings, int64 and bool.
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}

func mac(r receipt, key []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("biziops/hotcheck/evidence/v1\x00"))
	m.Write(encode(r))
	return m.Sum(nil)
}

func read(raw, key []byte) (receipt, bool) {
	var e envelope
	if json.Unmarshal(raw, &e) != nil || !bytes.Equal(bytes.TrimSpace(raw), encode(e)) {
		return receipt{}, false
	}
	tag, err := hex.DecodeString(e.MAC)
	if err != nil || !hmac.Equal(tag, mac(e.Receipt, key)) {
		return receipt{}, false
	}
	return e.Receipt, true
}

func valid(s string) bool { return strings.TrimSpace(s) != "" && utf8.ValidString(s) }

func fresh(r record, now int64, ttl time.Duration) bool {
	return r.Started > 0 && r.Started <= now && now < r.Expiry && now-r.Started < int64(ttl)
}

// Predicate order is part of the versioned Lean-to-Go ABI.
func reusable(trusted, matching, passed, cleaned, fresh, notRevoked, depsValid, forceLive bool) bool {
	mask := 0
	for i, v := range [...]bool{trusted, matching, passed, cleaned, fresh, notRevoked, depsValid, forceLive} {
		if v {
			mask |= 1 << i
		}
	}
	return table[mask] == '1'
}

// Plan evaluates a complete graph. Scope binds an installation, principal
// class, trust epoch and delegation. Rotate the key or epoch on revocation.
// Evidence has a maximum age even if its original expiry was more generous.
func Plan(nodes []Node, scope string, previous []byte, key []byte, now time.Time, ttl time.Duration) (*PlanResult, error) {
	if len(table) != 256 || table[127] != '1' || strings.Count(table, "1") != 1 || strings.Count(table, "0") != 255 {
		return nil, errors.New("invalid Lean decision table")
	}
	if len(nodes) == 0 || !valid(scope) || len(key) < 32 || ttl <= 0 || now.UnixNano() <= 0 || now.Add(ttl).UnixNano() <= now.UnixNano() {
		return nil, errors.New("invalid graph, scope, evidence key or lifetime")
	}
	p := &PlanResult{
		Run: []string{}, Reuse: []string{},
		candidate: receipt{Scope: scope, Records: map[string]record{}}, required: map[string]bool{},
		key: bytes.Clone(key), now: now, start: time.Now(), ttl: ttl,
	}
	prev, trusted := read(previous, key)
	graph := make(map[string]Node, len(nodes))
	for _, n := range nodes {
		if _, found := graph[n.ID]; found || !valid(n.ID) || !valid(n.Digest) {
			return nil, fmt.Errorf("invalid or duplicate check %q", n.ID)
		}
		graph[n.ID] = n
	}
	visiting := map[string]bool{}
	var visit func(string) error
	visit = func(id string) error {
		if _, done := p.candidate.Records[id]; done {
			return nil
		}
		n, ok := graph[id]
		if !ok || visiting[id] {
			return fmt.Errorf("missing or cyclic dependency %q", id)
		}
		visiting[id] = true
		deps := map[string]string{}
		depsValid := true
		for _, dep := range n.Depends {
			if _, dup := deps[dep]; dup {
				return fmt.Errorf("duplicate dependency %q", dep)
			}
			if err := visit(dep); err != nil {
				return err
			}
			deps[dep] = p.candidate.Records[dep].Digest
			if p.required[dep] {
				depsValid = false
			}
		}
		delete(visiting, id)
		sum := sha256.Sum256(encode([]any{"biziops/hotcheck/node/v1", id, n.Digest, deps}))
		digest := hex.EncodeToString(sum[:])
		r, exists := prev.Records[id]
		match := exists && prev.Scope == scope && r.Digest == digest
		skip := reusable(trusted, match, r.Passed, r.Cleaned, fresh(r, now.UnixNano(), ttl), !n.Revoked, depsValid, n.Always)
		if n.Revoked {
			return fmt.Errorf("revoked check %q", id)
		}
		if skip {
			p.Reuse = append(p.Reuse, id)
			p.candidate.Records[id] = r
		} else {
			p.Run = append(p.Run, id)
			p.required[id] = true
			p.candidate.Records[id] = record{Digest: digest, Started: now.UnixNano(), Expiry: now.Add(ttl).UnixNano()}
		}
		return nil
	}
	for _, n := range nodes {
		if err := visit(n.ID); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Accept authenticates the complete result only after every required check
// has passed and its cleanup was verified. Reused records keep their own
// timestamps. This API trusts the local executor, never the remote publisher.
func (p *PlanResult) Accept(passedAndCleaned []string) ([]byte, error) {
	if p == nil || len(p.key) < 32 || len(passedAndCleaned) != len(p.required) {
		return nil, errors.New("incomplete live evidence")
	}
	seen := map[string]bool{}
	for _, id := range passedAndCleaned {
		if seen[id] || !p.required[id] {
			return nil, fmt.Errorf("unexpected result %q", id)
		}
		seen[id] = true
	}
	current := p.now.Add(time.Since(p.start)).UnixNano()
	r := receipt{Scope: p.candidate.Scope, Records: map[string]record{}}
	for id, entry := range p.candidate.Records {
		if !fresh(entry, current, p.ttl) {
			return nil, fmt.Errorf("check %q expired during execution", id)
		}
		if seen[id] {
			entry.Passed, entry.Cleaned = true, true
		}
		r.Records[id] = entry
	}
	return encode(envelope{Receipt: r, MAC: hex.EncodeToString(mac(r, p.key))}), nil
}
