// Command hotcheck consumes operator-owned JSON over a private pipe. It never
// accepts an unsigned publisher's URL, actor, workflow or cache decision.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/biziops/hotcheck/planner"
	"github.com/biziops/hotcheck/workflow"
)

type check struct {
	ID       string
	Inputs   map[string]string
	Behavior string
	Depends  []string
}
type request struct {
	Endpoint, Scope, TokenA, TokenB, APIKey string
	Previous                                []byte
	Checks                                  []check
	Force                                   bool
}
type result struct {
	Run, Reuse []string
	Steps      int
}

func hash(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func run(ctx context.Context, in io.Reader, out io.Writer, paths []string) error {
	if len(paths) != 3 {
		return errors.New("usage: hotcheck workflow.arazzo.yaml openapi.yaml evidence-key-file")
	}
	files := make([][]byte, 3)
	for i, p := range paths {
		f, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files[i] = f
	}
	meta, err := os.Stat(paths[2])
	if err != nil || !meta.Mode().IsRegular() || meta.Mode().Perm()&0077 != 0 {
		return errors.New("insecure evidence key permissions")
	}
	var r request
	dec := json.NewDecoder(io.LimitReader(in, 4<<20))
	dec.DisallowUnknownFields()
	if dec.Decode(&r) != nil || r.Scope == "" || r.TokenA == "" || r.TokenB == "" || r.TokenA == r.TokenB {
		return errors.New("invalid operator request")
	}
	p, err := workflow.Compile(files[0], files[1], r.Endpoint)
	if err != nil {
		return fmt.Errorf("compile: %w", err)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	scope := hash([]any{r.Scope, r.Endpoint, files[0], files[1], sha256.Sum256(binary)})
	nodes := []planner.Node{}
	inputs := map[string]map[string]string{}
	for _, c := range r.Checks {
		if c.Behavior == "" || len(c.Inputs) == 0 {
			return errors.New("incomplete behavior")
		}
		nodes = append(nodes, planner.Node{ID: c.ID, Digest: hash(c), Depends: c.Depends, Always: r.Force})
		inputs[c.ID] = c.Inputs
	}
	plan, err := planner.Plan(nodes, scope, r.Previous, files[2], time.Now(), 30*time.Minute)
	if err != nil {
		return err
	}
	actors := workflow.Actors{A: r.TokenA, B: r.TokenB, APIKey: r.APIKey}
	enc := json.NewEncoder(out)
	for _, id := range plan.Run {
		if err := p.Run(ctx, actors, inputs[id]); err != nil {
			return fmt.Errorf("live workflow failed for %s: %w", id, err)
		}
	}
	if err := enc.Encode(result{plan.Run, plan.Reuse, len(plan.Run) * p.Steps()}); err != nil {
		return err
	}
	var ack struct{ Cleaned bool }
	if dec.Decode(&ack) != nil || !ack.Cleaned {
		return errors.New("no cleanup confirmation")
	}
	receipt, err := plan.Accept(plan.Run)
	if err != nil {
		return err
	}
	return enc.Encode(receipt)
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := run(ctx, os.Stdin, os.Stdout, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
