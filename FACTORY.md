# FACTORY · PARALLAX

## 1. The task

The published Exposure specification asks for a self-contained service that turns fleet inventory and advisory information into upgrade decisions. The Foreman received one dispatch naming the four official specifications in order. The accepted product revisions and stage outcomes are below.

## 2. The band

| Seat | Harness and model | Responsibilities |
| --- | --- | --- |
| Foreman | Codex App Server · `gpt-6.2-sol` | Plan, clause ledger, same-revision stage gate and final report |
| Builder | Codex App Server · `gpt-6.2-sol` | Product and Builder tests in `stage-*/` |
| Verifier | Antigravity ACP · `gemini-4-hydrogen` | Specification-derived acceptance suites in `verify/` and Verifier verdicts |
| Breaker | Codex App Server · `gpt-6.2-sol` | Controlled behavioral faults and reproducible boundary checks in `breaker/` and Breaker verdicts |
| Customer | Codex App Server · `gpt-6.2-sol` | User journeys in `customer/` and Customer verdicts |

[Mandates](mandates/) · [Protocol](PROTOCOL.md) · [Frozen file checksums](docs/mandates.sha256)

## 3. Key design decision

The Foreman releases the next stage to the Verifier first. The Verifier commits expectations derived from the specification before the Builder gets the stage. The Builder then delivers an immutable candidate revision. The three reviewers execute in separate worktrees and return addressed decisions for that revision, with the Foreman reconciling their evidence and running the organizer harness. This gives the Verifier a separate provider family and a record of its expectations prior to implementation.

Breaker's functional faults run in disposable copies. Customer checks the running service. The Foreman advances only after the exact candidate meets the stage gate. The generic [protocol](PROTOCOL.md) defines the handoff, ownership and liveness rules.

## 4. Verified result

| Stage | Result and revision | Evidence |
| --- | --- | --- |
| 1 | Finalized at `70b4c634b5b0a6eacbd554200a1fa30fb465fe22` | [Official run](docs/evidence/stage-1-band-harness.json), [Verifier](verdicts/70b4c634b5b0a6eacbd554200a1fa30fb465fe22-verifier.md), [Breaker](verdicts/70b4c634b5b0a6eacbd554200a1fa30fb465fe22-breaker.md), [Customer](verdicts/70b4c634b5b0a6eacbd554200a1fa30fb465fe22-customer.md), [closure milestones](docs/evidence/stage-1-milestones.json) |
| 2 | Blocked at `19951d259bb0c879d5e63319d4e837f09150d1c3` | [Foreman report](reports/final.md), [blocked Verifier verdict](verdicts/19951d259bb0c879d5e63319d4e837f09150d1c3-verifier.md), [post-run reproduction](docs/evidence/post-run-stage-2-verifier.json) |
| 3 and 4 | Unopened | [Foreman report](reports/final.md) |

## 5. Cost and time

[Timing and scope](docs/evidence/numbers.json) come from the [full room export](room.json) using [factory_numbers.py](tools/factory_numbers.py). [usage.json](usage.json) follows the organizer's model-usage format. Cached and uncached usage are separate. Provider coverage, per-stage attribution, list-price equivalents and cash spend are reported only where the data supports them.

Elapsed dispatch to Stage 1 closure was 23.74 minutes. The same room generated four attributable Codex sessions with 387,356 uncached input tokens, 19,869,679 cache-read tokens and 89,041 output tokens. The organizer's rate table yields $3.65 of list-price-equivalent usage for those sessions. That partial estimate is not a bill. The run used existing access. Antigravity totals and full cash spend are unknown. [Usage source and rates](docs/evidence/usage-rates.json)

## 6. How it catches bad work

The Verifier initially rejected Stage 1 after its reference model failed to advance the day following a successful plan. The Foreman traced the discrepancy independently and sent it back. The Verifier amended the test model and accepted the same Builder revision. [Initial rejection](docs/replay.html#3ed7cb77-5574-48ac-9bf3-adf8f13043c6) · [Acceptance after correction](docs/replay.html#ccbfe698-cfc1-46f1-9ca5-25be6dcc0bb3)

Breaker's original mutation log labels the Builder's in-process tests “shipped.” Those tests caught three of four source mutations. Breaker caught all four, including a case that wrongly accepted an unknown request field. The scorecard records comparisons with the organizer's shipped suite as unevaluated for these mutations. Seven additional response substitutions exercise the check itself and are tracked separately in the raw probe log. [Source mutations](breaker/stage1-mutations.txt) · [Response substitutions](breaker/stage1-runner.txt) · [Derived scoreboard](docs/evidence/scoreboard.json) · [Clause links and unjoined evidence](docs/evidence/matrix.json)

## 7. How it recovers

The protocol directs seats to acknowledge a handoff and respond to a named blocker within the room. A separate liveness rehearsal tested a simulated dependency cycle. In the submitted room, the Foreman resolved the Stage 1 disputed verdict by routing the test-model discrepancy back to the Verifier. The evidence in section 6 records the correction and the same-revision rerun.

## 8. Reuse

R1, R2 and R3 tested this handoff pattern in practice. R1 closed Stage 1. A later R2 room independently closed Stage 2 on a saved R2 build. A later R3 room closed its scoped assignment. These are pre-freeze practice results. Shared file hashes establish common mandate bodies. Identical loaded runtime instructions across those tasks remain unverified.

## 9. Stand it up

1. Install BAND Desktop and the runtimes in section 2. In a fresh room, create one seat per mandate and start each provider session without saved practice context.
2. Assign a fresh Git result repository. Start from the generic baseline in the evidence manifest and give each seat its own worktree. Load its mandate and the protocol.
3. Give the Verifier only read access to the mandates and specification, an isolated runner for a committed candidate, access to commit its own evidence, and the ability to send an addressed result. Give the other seats the runtime capabilities documented in their mandates. Use isolated containers for product checks.
4. Confirm actual live provider profiles and prove a disposable handshake before assigning the real stage. Dispatch the specification once to the Foreman. Preserve room output even if a run stops.

## 10. Limits and disclosure

The first Exposure attempt stopped before the Builder received work. Its Verifier process had launched with an earlier profile and BAND denied its first scoped tool call. The first room export and video were retained locally. The operator verified the corrected live process on a disposable room before making one dispatch in a fresh room and a fresh result repository. No organizer approval was requested. The release package identifies the fresh run and its original commit history. [Published run rules](https://github.com/band-ai/starfield-buildathon-2026/blob/4c874963df9ac43f06327dd9367e254a2c697dd1/docs/participant-guide.md#build-and-check-each-stage)

One dispatch and 1,450 unique native events are preserved in this export. The organizer reproduction reports only the shipped checks it ran. The subsequent Docker PATH correction was outside the scored room. On the unchanged Stage 2 product, that replay reached the dashboard and stopped at the immediate post-filter count. It does not change the Foreman's Stage 2 decision. [Evidence limits](docs/limits.md)

The organizer's shipped tests are partial. Git author addresses document attribution. The manifest and transcript establish which revision was handed off, reviewed and reproduced. Operator-written documentation and verification tooling live outside the scored product snapshots.

## 11. Reproduce

Use the pinned [verification command](README.md#verify-the-result). The [manifest](docs/evidence/manifest.json) binds the native room export, mandate hashes, original baseline and exact accepted product commits.
