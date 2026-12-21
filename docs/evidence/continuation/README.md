# Exposure continuation

The verified contest package on `main` captures the original autonomous Stage 1 run. This draft records subsequent development from the preserved Stage 2 commit, including the corrected independent acceptance check and the separate BAND continuation.

## Stage 2 verification

The scored Stage 2 Verifier stopped at Docker startup. A post-run execution reached a browser assertion immediately after a filter change. The old selector counted five tagged elements within a single exposure row and read the DOM before the asynchronous update. The corrected test counts direct rows and waits for the empty result, then switches back and checks that the row returns. The differential fixture now uses the same role tokens as its request helpers. Chromium is required by the check.

All six groups passed against `19951d259bb0c879d5e63319d4e837f09150d1c3` in the isolated container. The Stage 1 and 2 product trees are byte-identical to the draft's original baseline. [Runner receipt](../continuation-stage-2-verifier.json) · [Original Foreman report](../../../reports/final.md)

## Development media

The continuation demo starts with the original Stage 1 submission video, then shows the unchanged Stage 2 dashboard on synthetic data and the real continuation dispatch. The two runs retain separate provenance. [Continuation demo](../../media/continuation-demo.mp4)

[Continuation presentation](../../media/continuation-presentation.pdf)

## Reproduce the draft

Clone the draft branch and use the pinned kickoff and Python setup in the [release README](../../../README.md#verify-the-result). From the kickoff checkout, run:

```sh
python -m harness run --track exposure --repo /absolute/path/to/draft --all --mode isolated
```

The organizer harness reports the results of its shipped checks for each product folder. The original contest-room manifest in the release README applies to `main`.

## Stage 3 candidate

The Builder committed Stage 3 at `ac04ea9a062112e541bddcf078df03a1d7126567` after the Verifier froze its spec-derived suite at `81b54c8a69c423339a49f9f5cf04575286b98d97`. The candidate adds version requirements, dependency ancestry, joint upgrades, and historical reads. The original Stage 1 and Stage 2 source trees are identical to the earlier revisions.

The development-room Verifier recorded a blocked verdict after passing source text into the runner’s suite-commit argument. The first organizer run hit a Docker Hub timeout. A separate isolated operator replay ran the unchanged frozen suite against the exact candidate. It passed all 12 groups including real Stage 1 and 2 migration, Chromium dashboard, 50-request concurrency, and three model-backed differential runs. This receipt is distinct from the seated Verifier's verdict. [Frozen suite](../../../verify/freeze-3.txt) · [Replay output](stage-3-verifier-replay.txt) · [Input hashes](stage-3-inputs.sha256) · [Original blocked verdict](../../../verdicts/ac04ea9a062112e541bddcf078df03a1d7126567-verifier.md)

The continuation room had operator messages for a scoped broker repair, a switch from Antigravity to a separate Codex Verifier after a network failure, and recovery of check execution. These were development actions. The original scored evidence is the separate Stage 1 release on `main`.

### In-room Stage 3 reviews

The contested runtime checks were rerun. The official harness claimed Stage 3 with 26 cumulative shipped checks. Verifier ran the original frozen suite using hash-checked, read-only migration exports and accepted all 12 groups. Customer accepted exact migration replay and dashboard journeys at 390, 768, and 1280 pixels. Breaker accepted after the complete group detected all seven seeded behavioral faults. Every verdict names the same Builder commit.

[Official report](stage-3-official.json) · [Foreman check record](../../../reports/isolated-stage-3/ac04ea9a062112e541bddcf078df03a1d7126567.md) · [Verifier verdict](../../../verdicts/ac04ea9a062112e541bddcf078df03a1d7126567-verifier.md) · [Breaker verdict](../../../verdicts/ac04ea9a062112e541bddcf078df03a1d7126567-breaker.md) · [Customer verdict](../../../verdicts/ac04ea9a062112e541bddcf078df03a1d7126567-customer.md)
