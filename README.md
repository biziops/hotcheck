# Hotcheck

Run a constrained Arazzo workflow against an OpenAPI operation under two real,
ordinary identities. A Lean-generated truth table decides whether authenticated
evidence can replace an execution. This is a customer-operated CLI, not a
network service.

## Build and verify

Use the Lean version in `formal/lean-toolchain` and the Go version in go.mod.

```sh
bash formal/check.sh
go test -race ./...
go build -trimpath -o hotcheck ./cmd/hotcheck
```

## Trust boundary

The customer installs the binary, contract, workflow, and a private random
key of at least 32 bytes. Keep the signing key for product releases separate.
Start `hotcheck workflow.arazzo.yaml openapi.yaml evidence-key-file` with
private stdin/stdout pipes. Never log the input. The trusted operator supplies
Endpoint, Scope, TokenA, TokenB, APIKey, Force, Previous (base64), and Checks.
Each check has ID, Inputs, Behavior (effective implementation fingerprint)
and Depends (IDs). Never accept these fields directly from a release feed.

The first response reports Run, Reuse and Steps. After deleting business
records and cleaning up the actors, the operator sends `{"Cleaned":true}`.
Only then is the second response, a base64 authenticated receipt, emitted.
Persist it atomically with the accepted release. Drop it on failure, revoke
trust by rotating the key or epoch, and force full live checks on rollback.
A reused observation keeps its original expiry. Maximum age is 30 minutes.

The engine binds executable bytes, OpenAPI, Arazzo, endpoint, scope, inputs,
behavior and transitive dependencies. It cannot infer SQL, deployment or
policy changes that an adapter fails to declare. A dependency miss invalidates
its consumers. Missing or cyclic nodes stop execution. Evidence is local
HMAC authentication, not public nonrepudiation. Lean proves the decision
predicate and graph properties under its assumptions, not the truth of an
operator's measurements or refinement of the HTTP or Go implementation.

See [the Identity subscription](https://github.com/biziops/identity-gitops/tree/main/operations/subscription)
for the customer adapter. This implementation supports a bounded workflow
subset. It is not a general Arazzo interpreter.
