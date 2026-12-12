// Command live plans a customer-owned native workflow. No credentials in flags,
// stdout, receipts or errors. Signing requires a cleanup acknowledgement.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/biziops/hotcheck/native"
	"github.com/biziops/hotcheck/planner"
	"io"
	"os"
	"time"
)

type header struct {
	Service, Scope, Endpoint string
	Previous                 []byte
	Force                    bool
	LimitMS                  int
	Guard                    json.RawMessage
}

func fingerprint(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func schedule(h header, key []byte) (*planner.PlanResult, error) {
	switch h.Service {
	case "identity", "billing", "bifurcate":
	default:
		return nil, errors.New("unknown service")
	}
	if h.Scope == "" || h.Endpoint == "" || h.LimitMS < 1 || h.LimitMS > 600000 {
		return nil, errors.New("invalid policy")
	}
	scope := fingerprint([]string{"native/v1", h.Service, h.Scope, h.Endpoint})
	// An actual session/transaction is mandatory on every promotion. The
	// public denial is reusable only under the same implementation and grant.
	nodes := []planner.Node{
		{ID: "denial", Digest: fingerprint(h.Guard), Always: h.Force},
		{ID: h.Service, Digest: fingerprint(h.LimitMS), Depends: []string{"denial"}, Always: true},
	}
	return planner.Plan(nodes, scope, h.Previous, key, time.Now(), 30*time.Minute)
}
func run(in io.Reader, out io.Writer, key []byte) error {
	dec := json.NewDecoder(io.LimitReader(in, 8<<20))
	dec.DisallowUnknownFields()
	enc := json.NewEncoder(out)
	var h header
	if dec.Decode(&h) != nil {
		return errors.New("invalid header")
	}
	p, err := schedule(h, key)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	for _, id := range p.Run {
		if id == "denial" {
			if h.Service == "identity" {
				err = native.SessionDenial(ctx, h.Guard)
			} else {
				err = native.FinancialGuard(ctx, h.Service, h.Endpoint)
			}
			if err != nil {
				return fmt.Errorf("denial: %w", err)
			}
		}
	}
	if err = enc.Encode(map[string]any{"run": p.Run, "reuse": p.Reuse}); err != nil {
		return err
	}
	var data json.RawMessage
	if dec.Decode(&data) != nil {
		return errors.New("no ordinary user fixture")
	}
	start := time.Now()
	if h.Service == "identity" {
		err = native.Session(ctx, data)
	} else {
		var cfg native.Financial
		if json.Unmarshal(data, &cfg) != nil || cfg.Endpoint != h.Endpoint || cfg.Service != h.Service {
			return errors.New("mismatched customer")
		}
		_, err = native.RunFinancial(ctx, cfg)
	}
	if err != nil {
		return fmt.Errorf("native: %w", err)
	}
	elapsed := time.Since(start)
	if err = enc.Encode(map[string]any{"verified": true, "elapsed_ms": elapsed.Milliseconds()}); err != nil {
		return err
	}
	var ack struct{ Cleaned bool }
	if dec.Decode(&ack) != nil || !ack.Cleaned {
		return errors.New("cleanup unverified")
	}
	if elapsed > time.Duration(h.LimitMS)*time.Millisecond {
		return errors.New("live verification exceeded policy latency")
	}
	receipt, err := p.Accept(p.Run)
	if err != nil {
		return err
	}
	return enc.Encode(receipt)
}
func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: live EVIDENCE_KEY_FILE")
		os.Exit(2)
	}
	stat, err := os.Stat(os.Args[1])
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm()&0077 != 0 {
		os.Exit(2)
	}
	key, err := os.ReadFile(os.Args[1])
	if err != nil {
		os.Exit(2)
	}
	if err = run(os.Stdin, os.Stdout, key); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
