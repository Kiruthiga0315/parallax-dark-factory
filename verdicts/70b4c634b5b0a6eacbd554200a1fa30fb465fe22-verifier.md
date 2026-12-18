VERDICT: REJECT

Product Revision: 70b4c634b5b0a6eacbd554200a1fa30fb465fe22
Suite Revision: 55f0640b295241700dad50ef6e5c28eb037fbccc
Suite Source SHA-256: 0f2d950fca6d1b9a760bfd7b02c578bfbf17fc5af529c057ddb0788f1e879c50

## Clause Coverage (Stage 1)
- §1 (Scope & Rules 1-5), §3 (Days & versions), §4 (Runtime contract & check order), §5 (Callers & tokens), §6 (Releases), §7 (Advisories), §8 (Deployments & scans), §9 (Exposures), §10 (Plans), §11 (Risk & summary), §12 (Idempotency), §13 (Export/import), §14 (Differential model vs service), §2 (Concurrency).

## Command Run
`run_revision_check(stage=1, revision="70b4c634b5b0a6eacbd554200a1fa30fb465fe22", suite="55f0640b295241700dad50ef6e5c28eb037fbccc")`
Exit code: 1

## Observed Output
```
PASS t_health_reset
PASS t_auth_order
PASS t_validation_stale
PASS t_tokens_idem
Traceback (most recent call last):
  File "<stdin>", line 259, in <module>
  File "<stdin>", line 256, in main
  File "<stdin>", line 180, in t_flow_export_import
  File "<stdin>", line 109, in eq
AssertionError: : (200, {'day': 5, 'open_exposures': 1, 'overdue': 0, 'exploited_open': 1, 'risk': 4500}) != (200, {'day': 10, 'exploited_open': 1, 'open_exposures': 1, 'overdue': 1, 'risk': 22500})
```

## Defect Summary
- **Violated clauses:** §3 (highest accepted `day` rises with `200`/`201` responses on state-changing requests), §9 (`overdue` uses highest accepted `day > fix_by`), §11 (`GET /summary` returns fleet as of highest accepted `day`).
- **Expected:** After `POST /plans` with `{"day": 10, "slots": 5}` returns `201`, the highest accepted `day` advances from `5` to `10`. Since `A1` has `fix_by = 9` (`opened_day = 2`, `severity = 90`, `+7`), `10 > 9` makes the exposure overdue (`overdue = 1`) and `risk = 5 * 90 * 10 * 5 = 22500`.
- **Observed:** `GET /summary` returned `{"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 4500}`, showing `POST /plans` (`201`) did not advance the service's highest accepted `day`.
- **Note:** `t_differential` and `t_concurrency` were not reached because `t_flow_export_import` aborted on this defect.

## Replay Script
- `verify/stage-1/acceptance.py` (commit `55f0640b295241700dad50ef6e5c28eb037fbccc`), function `t_flow_export_import`.
