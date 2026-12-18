# Exposure delivery status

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
