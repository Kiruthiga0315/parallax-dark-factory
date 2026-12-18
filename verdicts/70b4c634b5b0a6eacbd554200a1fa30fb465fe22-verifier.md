VERDICT: ACCEPT

Product Revision: 70b4c634b5b0a6eacbd554200a1fa30fb465fe22
Suite Revision: 32241ad35dd44523b875012f700cfaaa3514ab8d (prior: 55f0640b295241700dad50ef6e5c28eb037fbccc)
Suite Source SHA-256: 7e9ac5682d05c5f1e035472c388853ea79cba09ca695f055bc827e56049948c2

## Suite Amendment Record
- **Clause:** §3, §9, §11 (highest accepted `day` rises on `200`/`201` responses, including `POST /plans`)
- **Discrepancy:** In suite `55f0640b295241700dad50ef6e5c28eb037fbccc`, `Model` recorded accepted plans via `m.plans[day] = b["plan"]` without updating `self.day = max(self.day, day)` in both `t_flow_export_import` and `t_differential`.
- **Fix:** Added `Model.add_plan(d, plan)` updating `self.day = max(self.day, d)`, applied it in both `t_flow_export_import` and `t_differential`, and updated `eq()` to print `actual=... expected=...`.
- **Old -> New Suite SHA:** `55f0640b295241700dad50ef6e5c28eb037fbccc` -> `32241ad35dd44523b875012f700cfaaa3514ab8d`

## Clause Coverage (Stage 1)
- §1 (Scope & Rules 1-5), §2 (Delivery, 60s health, 50-in-flight concurrency), §3 (Days, stale_time, versions, ranges, names/IDs), §4 (Runtime contract, error envelope, check order, `/_test/reset`), §5 (Callers, Bearer auth, cross-team 404, `POST /tokens` rotation & `token_taken`), §6 (`POST /releases`), §7 (`POST /advisories`, `/exploited`, `GET /advisories/{id}`), §8 (`POST /deployments/{id}/scans`, `GET /deployments/{id}`, `POST /deployments/{id}/changes`), §9 (`GET /exposures`, `fix_by`, `overdue`, pagination), §10 (`POST /plans`, Rules 3 & 4 invariants, `already_planned`), §11 (`GET /summary`, exact risk weights), §12 (`Idempotency-Key` replay, reuse 409, retention across token rotation), §13 (`GET /_test/export`, `POST /_test/import`), §14 (Differential check: Model vs Service, `seed=20261218`, `steps=50`, 4 teams, 10 deployments, 4 packages, 6 versions).

## Command Run
`run_revision_check(stage=1, revision="70b4c634b5b0a6eacbd554200a1fa30fb465fe22", suite="32241ad35dd44523b875012f700cfaaa3514ab8d")`
Exit code: 0

## Observed Output
```
PASS t_health_reset
PASS t_auth_order
PASS t_validation_stale
PASS t_tokens_idem
PASS t_flow_export_import
PASS t_differential
PASS t_concurrency
ALL PASS
```

## Replay Script
- `verify/stage-1/acceptance.py` (commit `32241ad35dd44523b875012f700cfaaa3514ab8d`)
