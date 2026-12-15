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

## Native service profiles

The live executable in cmd/live has an independent entry for identity,
billing and bifurcate. The trusted local operator passes one header, waits for
the selected plan, then provides ordinary disposable credentials on stdin.
Only the anonymous denial probe can be reused. The stateful chain runs on
every promotion and forced verification. The latency budget applies to the
native chain. A missing cleanup acknowledgment or exceeded budget produces no
receipt. The operator owns PostgreSQL persistence, compensation and rollback.

The session workflow binds grant, user and global logout to a stable subject.
Financial profiles require a pinned Arazzo digest, service-specific steps,
an OpenAPI route, typed JSON, two pre-funded internal wallets in the HOTCHECK
denomination and an independent ordinary observer. The customer operator
must guarantee the funding boundary and retire the synthetic positions.
Physical resource observations are never fabricated. The Go worker never
receives a privileged database or identity credential.

Run the linked product contract tests with the Identity GitOps checkout:
```sh
HOTCHECK_SESSION_FIXTURE="$IDENTITY_GITOPS/hotcheck" HOTCHECK_FINANCIAL_FIXTURE="$IDENTITY_GITOPS" go test -race ./native
```

## Public lifecycle checks

The library entry point `native.RunLifecycle` defines five fresh checks. Supply an authenticated adapter that verifies the actual result of each named step and returns an error for unsupported operations. The runner executes cleanup even after cancellation. Cleanup must be idempotent and conditional on ownership. A failed or ambiguous write requires reconciliation by the operator. Do not issue an execution receipt from a smoke test.

| Kind | Readback and cleanup |
| --- | --- |
| signup | Register from a fresh test mailbox, reject unconfirmed login, consume the actual mailbox challenge, verify the same subject at password login and reject refresh after logout. Reconcile and remove only the owned test account. |
| account | Create an unverified disposable account, update its name, verify the same ID, check foreign denial and soft deletion. |
| organization | Create and rename a run-owned organization, change a disposable member's role, verify isolation, remove the member and archive the organization. |
| tool | Submit and validate an immutable revision, reject self-approval, independently approve and publish, discover and invoke it, check foreign denial, update behavior, withdraw and reject cached calls. |
| endpoint | Preview, create, check TLS and application content, narrow the path with a revision guard, verify the former path is absent, delete and compare the baseline. |

The separate `examples/identity.mjs` smoke adapter uses a customer-supplied authenticated MCP call function returning structured content. Use an isolated administration session and a fresh hc-prefixed random identifier. It creates an unverified example.invalid account, sends no invitations and does not set credentials. Archive and membership removal return suspended status. Never reuse an ID after a lost response. This example does not verify self-service signup, a second identity or revocation of an active login.

Run `node --test examples/identity.test.mjs` for offline cases and `go test ./...` for the runner.

## API-only checks

Build with `go build -trimpath -o hotcheck-public ./cmd/public`. Provide a fresh random
`HOTCHECK_KEY` of at least 32 bytes through the service environment. Use
`HOTCHECK_IDENTITY_API_KEY` only when the configured identity authority requires it.
The listener binds to 127.0.0.1:17843. GET /openapi.json describes every POST.
For use beyond loopback, terminate TLS and authenticate operators before routing
to this listener. Disable body and header logging. Do not publish the listener directly.

Send application/json and X-Hotcheck-Key. Where indicated, supply an independently
issued Authorization Bearer for the exact resource. The runner does not persist or
return bearer credentials. One tenant check cannot substitute for three guest sessions.
Route names below are relative to /v1/.

| Route | Resource authorization and result |
| --- | --- |
| discovery | No user bearer. Check Pillars and OAuth discovery, Commerce OpenAPI and two explicit anonymous denials. |
| probe-job | Re8ch OAuth. Preview by default. With confirm=true, run the same five public probes as a fixed, metered tenant Job, without an API token in the workload. Results require matching identity, image, command and Complete status. The Job has a 210 second active deadline, zero retries and 180 second cleanup TTL. Reconcile by returned name if uncertain. |
| preview | Re8ch OAuth. Dry-run a 1 GiB volume, a Job, a managed HTTPS exposure and a finite Cube plan. No resource is created. The plan is not a permanent Sandbox. |
| runtime | Re8ch OAuth. Require the exact UID and tenant of a running, Ready service instance. No mailbox needed. No guest login claim. |
| directory | Re8ch OAuth. Check the current organization and optional exact agentRef. Only counts and match status are returned. |
| signup, verify, login | Test-owned mailbox only. Signup returns the pending userId after unconfirmed denial. Supply the delivered OTP separately for verify. Verify and login close created sessions and check rejection of old refresh tokens. The account persists. Reconcile by UID before cleanup. |
| context, select | Identity bearer. Check the expected UID and tenant. Select with confirm=true changes the active organization account-wide. |
| admin-check | Dedicated platform-admin OAuth session and confirm=true. Create, update, verify and clean up an isolated user, organization and membership. No confirmation override. |
| custody | Optional existing one-time-link integration. Supply separate tenant and human admin OAuth sessions via Authorization and X-Admin-Token. Requires a mailbox binding in this provider. Request a plan, then reuse the original key and exact planHash with apply=true and confirm=true. A sealed receipt does not establish that a guest process started. |
| catalog | Commerce bearer. Check authenticated MCP discovery and separately report whether register is advertised. For actual registration and cached-call denial, use the independent AgentTown handoff runner. |

A successful HTTP response proves only the stated operation. Creation of a UID
without email, a guest process launch and mailbox delivery need independent upstream
evidence. No SSH, container exec, database connection, browser cookie or operator
impersonation is used. Never retry uncertain mutations blindly.
