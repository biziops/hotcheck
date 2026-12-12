# Evidence reuse

Run `formal/check.sh` with elan. The pinned Lean toolchain checks the proofs
and concrete counterexamples and regenerates the table into a temporary file.
Use `formal/check.sh --write` for an intentional format or policy change,
then review the diff and run `go test ./planner`. Go embeds the checked-in
256-byte table, so the customer host does not need Lean.

## What the decision means

Each obligation has a customer scope, identifier and digest of effective
inputs. The signed receipt has an issue time and a hard expiry. The current
policy may shorten its lifetime. Reuse requires a positive issue time no later
than now, and both the original deadline and the current age limit strictly
in the future. Reuse does not start another validity period.

The planner indexes the ASCII table by a single byte. From least to most
significant bit the gates represent authenticated evidence, matching key,
successful outcome, successful cleanup, freshness, current permission,
reusable dependencies and mandatory live execution. Only index 127 permits
reuse. A denied permission also blocks execution in the Go planner.

* `roundTrip` and `wireCorrect` verify encoding and the lookup for all bitsets.
* `skipIff` and `wireIff` characterize reuse in both directions. Every reachable
  obligation must be eligible and every dependency walk shorter than the
  available fuel. On a finite DAG the number of nodes suffices.
* `transitiveInvalidation` rules out skipping a dependent at any distance
  when a prerequisite loses eligibility. `cycleFails` rejects cycles for any
  finite bound. The Go implementation rejects malformed graphs before accepting
  evidence and memoizes valid DAGs instead of unrolling them.
* `locality` proves that changes outside the dependency closure preserve the
  decision when all reachable eligibility predicates and edges stay equivalent.
* `expiredAtDeadline` rules out extending the signed expiry by relaxing the
  local policy.

## Assumptions

The proof takes the dependency graph, effective fingerprints, verified
authentication bit, permission, clock and recorded outcomes as inputs. It
does not establish completeness of the dependency inventory, correctness of
the caller's digest projections, cryptographic security, clock integrity,
or equivalence of the Go code and the Lean evaluator. In particular, a reused
result makes no fresh observation of a production service. Use mandatory
live checks for properties that require current measurements.
