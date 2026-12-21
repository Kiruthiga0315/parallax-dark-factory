# Exposure development continuation final report

**Stages 3 and 4 finalized.** The terminal product is `001c09c59e218c989798b7501fd4289acf34a2e3` (Stage 4 tree `196cfe033f33ba1f2b735f927218fd2c4ae9b53a`). I verified that the terminal commit preserves the three earlier product trees. The published Stage 1 contest baseline and archived Stage 2 BLOCKED verdict retain their original status. Stage 2's repaired post-run acceptance is development evidence.

| Stage | Exact product | Official cumulative result | Foreman closure evidence |
|---|---|---|---|
| 3 | `ac04ea9a062112e541bddcf078df03a1d7126567` | Stages 1–3 passed, claim 3, job `063aba9c49b542d2b4d9c4b007ac3218` | `876fdfc73f76c73888a3d1f1ac4df5ae06946f75` |
| 4 | `001c09c59e218c989798b7501fd4289acf34a2e3` | Stages 1–4 passed, claim 4, job `921c1fb916a149d39e7a0d641af7349a` | `f707f8c9bb718683acf6f4fa0349c7d30fe8ed74` and the final report commit |

| Stage | Frozen suite evidence | Verifier ACCEPT | Breaker ACCEPT | Customer ACCEPT evidence tip |
|---|---|---|---|---|
| 3 | `81b54c8a69c423339a49f9f5cf04575286b98d97` | `540a7570e43da8298e1953b068b2145703ed2b87` | `d0616e29cc486faccfb8a4eadce1aca7fede255d` | `910e4f3ecc189feccb5771dd858a03e33e67f1c2` |
| 4 | `7022f9cb4d32d5a5896ef0be5b96667564da1c74` | `9bff79d8349e510a303f83cdcfa8cc2e52f2405f` | `7a20f2cdda2eff38061b9577b38d8e8a330f0db5` | `aa39cbf283744c3fe265363b91ce71abb02406ff` |

The evidence commits are independently addressable in the shared repository. The product remains on the Builder's exact terminal commit. The Foreman reports index the reviewers' immutable evidence without incorporating evidence into the product tree.

## Rulings and changes

- Stage 3 initially blocked when the Verifier passed source text where the runner expected the full frozen evidence SHA. Correcting the input yielded ten passes and two fixture blocks. A fixture-capable scoped rerun of the unchanged suite then passed all 12 cases. Evidence `4c00cce2cc45cc9723884211ff060f8f16a4aeef` and `18d2c1fb7835e901945fd77d82b1da319508fcda` preserves the two blocked results. Two official Docker builds timed out before startup. The third official attempt passed on the same commit. The operator replay was supplemental throughout.
- Stage 4 opened after Stage 3 closure. The Verifier froze its suite before the Builder started. The isolated run passed all 20 groups, including Chromium, three legacy migrations and six differential seeds. The Customer corrected a fixture serialization error in its probe and reran it on the same product. There were no product rejects or defect-driven revision changes in the continuation.
- The Breaker detected seven of seven seeded faults in Stage 3 and ten of ten in Stage 4 across available checks. No seeded fault survived. These counts apply to the selected functional mutations and available suites.

## Evidence limits and elapsed time

The official results apply to the shipped cumulative checks. Full-quarter maximum-volume performance and hidden organizer checks remain unverified. The Stage 4 Verifier receipt lists the three legacy fixture inputs without exposing their digests or exporter commits. Independent Breaker and Customer jobs recorded genuine Stage 3 exports and replay on the accepted candidate. Chromium review covered three widths, keyboard interaction, and sampled contrast. A screen-reader audit and complete contrast inventory remain outside the evidence. Private task and progress writes were unavailable under the runtime approval policy.

From Band timestamps, dispatch to the Stage 3 final reviewer handoff took 78 hours 29 minutes 9 seconds. The gap from that handoff to the final Stage 4 reviewer handoff was 27 minutes 18 seconds. Overall elapsed room time was 78 hours 56 minutes 27 seconds, including runtime recovery and idle time. The passing official jobs took 94.272 seconds for Stage 3 and 54.310 seconds for Stage 4. [Stage 3 gate](isolated-stage-3/ac04ea9a062112e541bddcf078df03a1d7126567.md) · [Stage 4 gate](isolated-stage-4/001c09c59e218c989798b7501fd4289acf34a2e3.md)

---

## Archived scored-run delivery status

**BLOCKED at Stage 2. Stage 1 is the last finalized stage.**

| Stage | Immutable product revision | Gate and review outcome |
|---|---|---|
| 1 | `70b4c634b5b0a6eacbd554200a1fa30fb465fe22` | Official isolated claim 1. Customer, Breaker and Verifier accepted. |
| 2 | `19951d259bb0c879d5e63319d4e837f09150d1c3` | Official isolated claim 2. Customer and Breaker accepted. Verifier blocked. |
| 3 and 4 | Pending | Specifications unopened under the sequential gate. |

Stage 1 closure is recorded at Foreman evidence commit `28ce1583620b2c4d003008762fc56b2f582a2097`. Customer evidence is `59f4d69eb557f5ee5f6f15cfd15e83c62f0777c8`, Breaker evidence is `f621de59a943db998bfc6dccb2c75ab23f25ea86`, and Verifier evidence is `e2b0ca0c69a890750e958add42489997df3320cf`. The initial rejection was a reference model that failed to advance its day after a successful plan. The Verifier corrected the model and passed the revised suite on the same product.

Stage 2 preserves the finalized Stage 1 tree. Foreman isolated receipt evidence is `188fcd773db2dbf8e487b362a062488a0382bb23`. Customer evidence is `511ca34be50711d126c67b046c9efa3186973c54` and Breaker evidence is `f44b66e031c19107cddf88384b3506ed8525022a`. Stage 2 migration and exact legacy replay passed. Customer exercised the dashboard at three viewport widths, and Breaker detected four out of four seeded source faults.

The Verifier's first browser attempt crashed before navigation. Two subsequent attempts failed before container startup because the preconfigured runner could not find `docker-credential-desktop` while resolving `python:3.12-slim`. The bounded rerun used full browser assertions and the Chromium flags that worked for the other seats. Independent dashboard, differential and concurrency checks remain incomplete. The last BLOCKED verdict is `7522a6b1b23c6106f6be7d48183026629eff1362`. Continuation requires a working preconfigured Verifier runner and a completed review of the same product SHA with suite `c5a70cd08ebf952d588d8dd34474b5ac4145191e`.

Available evidence covers abrupt process recovery. It leaves abrupt container restart and maximum-volume latency unmeasured. The Stage 2 customer probe did not measure contrast or exercise the 50-row cutoff. Private task, progress and shared Work writes were blocked by the runtime approval policy.

Elapsed room time from dispatch to the final blocked verdict was 51 minutes 52 seconds, measured from Band message timestamps.
