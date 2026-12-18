VERDICT: ACCEPT

Product revision `70b4c634b5b0a6eacbd554200a1fa30fb465fe22`. Stage 1 customer HTTP review.

- §§1, 8–10, 14. The plan filled the only eligible deployment/package upgrade, selected a newer numeric version, and left inventory unchanged until the scanner reported the upgrade. The team exposure list then became empty.
- §§3–7. Health and reset worked. Unknown credentials, insufficient permissions, and cross-team access returned the expected status and error code. Release, invalid version, advisory publication and exploitation, advisory lookup, and feed token rotation matched expectations.
- §§9, 11. The exposure opened on publication, had fix-by day 9, and paginated in deployment order. After exploitation and a criticality change, the summary on day 10 showed one overdue exploited exposure and risk 22,500.
- §§12–13. The successful release replayed after token rotation and after export, reset and import. A changed body on the same key and a stale day with a new key returned their respective conflict codes.

Replay script `customer/stage-1-http.py`. The script uses the runner-provided `BASE_URL`. Submitted with `start_candidate_check(stage=1, revision="70b4c634b5b0a6eacbd554200a1fa30fb465fe22", source=<contents of customer/stage-1-http.py>)` and retrieved with `check_result(job="f4ec495c79484c379f668e39cac59ff5")`. Runner source SHA-256 `634c5b6b759ed7fb2e1460e79205dddfefbc6ab46eca3b4199cdbdb11ec9ba4d`. Expected exit 0 and the final PASS line. Observed exit 0 with the following complete output.

```text
GET /health -> 200
POST /_test/reset -> 204
GET /deployments/d1 -> 200
GET /deployments/d1 -> 401
GET /deployments/d1 -> 403
GET /deployments/d2 -> 404
GET /exposures -> 200
POST /releases -> 201
POST /releases -> 201
POST /releases -> 422
POST /deployments/d1/scans -> 200
POST /deployments/d2/scans -> 200
POST /advisories -> 201
GET /exposures?limit=1 -> 200
GET /exposures?after=d1%2FA -> 200
GET /exposures -> 200
POST /advisories/A/exploited -> 200
GET /advisories/A -> 200
POST /plans -> 201
GET /deployments/d1 -> 200
POST /deployments/d1/scans -> 200
GET /exposures -> 200
POST /deployments/d2/changes -> 200
GET /summary -> 200
POST /tokens -> 200
POST /releases -> 401
POST /releases -> 201
POST /releases -> 409
POST /releases -> 409
GET /_test/export -> 200
POST /_test/reset -> 204
POST /_test/import -> 204
GET /summary -> 200
POST /releases -> 201
PASS Stage 1 customer HTTP journeys
```

The probe covers representative customer journeys. Abrupt restart, resource limits, and concurrency require separate gate evidence. Stage 1 requires HTTP only.
