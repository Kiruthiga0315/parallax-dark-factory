VERDICT: ACCEPT

Product revision: 70b4c634b5b0a6eacbd554200a1fa30fb465fe22. This verdict covers the breaker review.

| Clauses | Expected | Observed on unmodified revision |
|---|---|---|
| §3, §6, §10, §12 | Numeric order allows the newer version. Twelve concurrent requests with one key return the same plan. | All twelve received 201 with one upgrade to 999999999.10.0. |
| §4, §5 | Unknown fields are rejected and another team's deployment is hidden. | 422 validation_failed and 404 not_found. |
| §1, §8–§10 | Plan leaves installed version intact. Empty scan closes exposure. After a new scan, exposure starts on its new day. | Installed version was 999999999.9.0, exposures cleared, reopening day was 9. |
| §11 | Exposure is still current on its due day. | Day 7, risk 450, overdue count 0. |
| §2, §12–§13 | Original plan response survives export/import. Committed state survives forced process exit. | Import responded 204 and the earlier plan replayed with 201. Shipped in-process reopen suite passed. |

Run `python3 -B breaker/mutate_stage1.py` from the repository root. Each source mutation uses a fresh temporary archive of the product revision. The script runs the shipped `tests/in_process.py` and the breaker probe via the in-process HTTP-handler transport. Exact output is in `breaker/stage1-mutations.txt`.

| Source fault | Shipped | Breaker |
|---|---|---|
| §10 Return an empty plan despite an eligible closing upgrade | Caught | Caught via plan response |
| §11 Count an exposure as overdue on its due day | Caught | Caught via summary |
| §4 Accept unexpected fields | Passed | Caught via 200 instead of 422 |
| §9 Suppress removal of exposure metadata on closure | Caught | Caught via reopened day 0 instead of 9 |

Source mutations: 4 seeded, 3 caught by shipped checks (75%), 4 caught by the breaker, 0 equivalent, 0 uncaught. Verifier and customer suites were unavailable in this checkout and were not included in the counts. A direct run of shipped `python3 stage-1/tests/local.py` in a temporary archive failed at the loopback port bind with `PermissionError: [Errno 1] Operation not permitted`. Crash persistence was exercised at process level with the shipped in-process harness. Container restart, interrupted HTTP requests, and maximum-volume resource performance were not measured by this review.

Suite extension: §9 retained closure metadata escaped the original breaker assertions because the exposure listing excluded it while the deployment ran no package. The added scan and reopened-day assertion detects the stale metadata. Probe SHA-256 changed from `3ef5b8632f1aa5ceae2e153469720e53b7c54a6472095a8d53e2505cc1f25a34` to `994a1e3061624dba498e0304689519982a6af5f4c64bf8aaf30335a1dc8c2e76`. The source mutation suite was rerun on the updated probe.

Runner replay: submit the verbatim source of `breaker/stage1.py` via `start_candidate_check(stage=1, revision=70b4c634b5b0a6eacbd554200a1fa30fb465fe22, source=…)`. It uses runner-provided `BASE_URL`. Job `683669b4ef564d09840e548af7050a0e` exited 0 on the updated probe hash. Exact output is in `breaker/stage1-runner.txt`. Its seven independent response controls all reached their expected assertion failures.
