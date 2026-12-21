# Exposure continuation

The [scored-stage-1 release](https://github.com/Kiruthiga0315/parallax-dark-factory/tree/scored-stage-1) captures the original autonomous Stage 1 run. [PR #1](https://github.com/Kiruthiga0315/parallax-dark-factory/pull/1) merged the subsequent development from the preserved Stage 2 commit, including the corrected independent acceptance check and the separate BAND continuation. [Foreman's final continuation report](../../../reports/final.md)

## Stage 2 verification

The scored Stage 2 Verifier stopped at Docker startup. A post-run execution reached a browser assertion immediately after a filter change. The old selector counted five tagged elements within a single exposure row and read the DOM before the asynchronous update. The corrected test counts direct rows and waits for the empty result, then switches back and checks that the row returns. The differential fixture now uses the same role tokens as its request helpers. Chromium is required by the check.

All six groups passed against `19951d259bb0c879d5e63319d4e837f09150d1c3` in the isolated container. The Stage 1 and 2 product trees are byte-identical to the draft's original baseline. [Runner receipt](../continuation-stage-2-verifier.json) · [Original Foreman report](https://github.com/Kiruthiga0315/parallax-dark-factory/blob/b181bce500064be2613ef1f1abb9f15656f65f31/reports/final.md)

## Development media

The continuation demo starts with the original Stage 1 submission video. It then shows the Stage 2 dashboard on synthetic data, the actual continuation dispatch and Stage 3 handoff in BAND, and Stage 4's live dashboard and historical API responses in an isolated container. The API response view formats the actual JSON and labels the request. [Continuation demo](../../media/continuation-demo.mp4)

[Continuation presentation](../../media/continuation-presentation.pdf)

## Reproduce the development snapshots

Clone the public result repository and check out merged PR #1 at `ba43dc75add96aab25d0d72e906f3e4dcf73ea13`. Set up the pinned kickoff and Python environment from the [release README](../../../README.md#verify-the-result). From the kickoff checkout, the organizer harness runs its cumulative shipped checks against the Stage 4 service.

```sh
/absolute/path/to/parallax-verify-env/bin/python -m harness run --track exposure \
  --repo /absolute/path/to/draft --stage 4 --mode isolated
```

To test each stage snapshot as a separate implementation, replace `--stage 4` with `--all`. A fresh GitHub clone at `9289528f87feec7500f2434575b9b1fd3a8511af` claimed each of Stages 1–4 on its respective snapshot and reproduced the packaged media byte-for-byte. The published product trees match that tested revision. The [final fresh-clone audit](../../fresh-clone-audit.md) also reran all four snapshots using the current organizer harness. The scored-room manifest applies to the `scored-stage-1` release.

## Stage 3 closure

The Builder committed Stage 3 at `ac04ea9a062112e541bddcf078df03a1d7126567` after the Verifier froze its spec-derived suite at `81b54c8a69c423339a49f9f5cf04575286b98d97`. The candidate adds version requirements, dependency ancestry, joint upgrades, and historical reads. The original Stage 1 and Stage 2 source trees are identical to the earlier revisions.

The development-room Verifier recorded a blocked verdict after passing source text into the runner’s suite-commit argument. The first organizer run hit a Docker Hub timeout. A separate isolated operator replay ran the unchanged frozen suite against the exact candidate. It passed all 12 groups including real Stage 1 and 2 migration, Chromium dashboard, 50-request concurrency, and three model-backed differential runs. This receipt is distinct from the seated Verifier's verdict. [Frozen suite](../../../verify/freeze-3.txt) · [Replay output](stage-3-verifier-replay.txt) · [Input hashes](stage-3-inputs.sha256) · [Original blocked verdict](../../../verdicts/ac04ea9a062112e541bddcf078df03a1d7126567-verifier.md)

The continuation room had operator messages for a scoped broker repair, a switch from Antigravity to a separate Codex Verifier after a network failure, and recovery of check execution. These were development actions. The original scored evidence is the separate Stage 1 release on `main`.

### In-room Stage 3 reviews

The contested runtime checks were rerun. The official harness claimed Stage 3 with 26 cumulative shipped checks. Verifier ran the original frozen suite using hash-checked, read-only migration exports and accepted all 12 groups. Customer accepted exact migration replay and dashboard journeys at 390, 768, and 1280 pixels. Breaker accepted after the complete group detected all seven seeded behavioral faults. Every verdict names the same Builder commit.

[Official report](stage-3-official.json) · [Foreman check record](../../../reports/isolated-stage-3/ac04ea9a062112e541bddcf078df03a1d7126567.md) · [Verifier verdict](../../../verdicts/ac04ea9a062112e541bddcf078df03a1d7126567-verifier.md) · [Breaker verdict](../../../verdicts/ac04ea9a062112e541bddcf078df03a1d7126567-breaker.md) · [Customer verdict](../../../verdicts/ac04ea9a062112e541bddcf078df03a1d7126567-customer.md)

## Stage 4 temporal exposure tracking

The Builder added advisory amendments and withdrawals, backdated exploitation, late scan handling, and accepted risk in `001c09c59e218c989798b7501fd4289acf34a2e3`. Effective dates and knowledge cutoffs let the service answer what was true on a date and what could be known about it at the time. The first three product trees match the previous accepted revisions.

The official harness claimed Stage 4 in BAND. A separate clean-checkout replay passed all 32 cumulative shipped checks, with 8, 12, 6, and 6 checks for Stages 1 through 4 respectively. The independent Verifier accepted the same product revision in BAND, with 20 groups passing against the suite frozen at `7022f9cb4d32d5a5896ef0be5b96667564da1c74`. Its run included Chromium, real Stage 1–3 migrations, and six bounded differential seeds. The operator supplied the synthetic exports from the three earlier stage products through read-only, hash-checked mounts. The supplement carries the fixture digests. Shipped checks and independent review have separate scope.

[Official replay](stage-4-official.json) · [Foreman check record](../../../reports/isolated-stage-4/001c09c59e218c989798b7501fd4289acf34a2e3.md) · [Frozen suite](../../../verify/freeze-4.txt) · [Verifier verdict](../../../verdicts/001c09c59e218c989798b7501fd4289acf34a2e3-verifier.md) · [Migration input hashes](stage-4-migration-inputs.sha256)

Customer accepted the API journeys, legacy response replay, and dashboard at 390, 768, and 1280 CSS pixels. Breaker accepted after ten seeded functional faults were detected across the independent suites. The shipped organizer samples caught five of the ten, the Builder caught nine, and the frozen Verifier caught all ten. The combined count uses unique fault IDs. Foreman closed Stage 4 after confirming the official pass and all three verdicts on the same commit.

[Customer verdict](../../../verdicts/001c09c59e218c989798b7501fd4289acf34a2e3-customer.md) · [Breaker verdict](../../../verdicts/001c09c59e218c989798b7501fd4289acf34a2e3-breaker.md) · [Stage 4 fault trials](../../../breaker/stage4-final-matrix.txt)
