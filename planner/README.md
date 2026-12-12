# Evidence reuse

A node can skip execution only when the Lean table accepts its inputs.
The table is indexed by eight flags in this order, least significant bit
first: trusted, matched, passed, cleaned, fresh, not revoked, dependencies
reusable, forced live. The generated table is embedded into the Go binary.
A malformed table stops planning.

The runtime computes a SHA-256 digest over the node ID, caller-supplied
behavior digest and a canonical mapping from each direct dependency's ID
to its transitive digest. A dependency that runs forces its dependents to
run even if their implementation digests are unchanged. Cycles, missing
dependencies and duplicate IDs are errors. Independent siblings remain
eligible for reuse.

Acceptance requires exactly the set of successfully executed and cleaned
IDs. Reused records retain both original timestamps. The execution must
end before either the recorded expiry or the current maximum age. Lost,
malformed, wrong-key or invalid-MAC evidence yields no skips.

## Trust assumptions

- A trusted operator controls the graph, complete dependency fingerprints,
  deployment scope, wall clock and cleanup acknowledgement. Include a trust
  epoch in scope and rotate it or the key when prior evidence is invalidated.
- Generate at least 32 random bytes for the local key. HMAC authenticates
  evidence within that trust domain. It is not a publicly verifiable signature.
- Store only the accepted receipt. Serialize activation and verification per
  installation, keep the previous receipt on failure and replace atomically
  after commit. A MAC alone cannot detect replacement by a previously valid
  receipt within its lifetime. Bind a locally protected epoch into the scope
  if this rollback threat is in scope.
- The Lean predicate assumes correct inputs. Its proof does not infer omitted
  dependencies or establish that two arbitrary programs are equivalent.
