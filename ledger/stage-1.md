# Exposure Stage 1 clause ledger

Locations refer to `challenges/exposure/spec/stage-1.md` in the kickoff reference. The optional §14 policy is a baseline. Product revision, committed acceptance suite, seat verdicts and isolated gate receipt are pending.

| ID | Location | Intent | Risk | Check |
|---|---|---|---|---|
| S1-001 | Introduction | Use the supplied requirements and exclude existing product source, schemas and API docs | normal | provenance review |
| S1-002 | §1 scope | Deliver the tracking and planning HTTP API. Fleet execution, scanning, exploit detection and notifications are outside service scope | normal | interface review |
| S1-003 | §1 rule 1 | Only the latest scan determines installed software | high | API sequence |
| S1-004 | §1 rule 2 | Exposure holds exactly when the deployed package version is in an advisory range | high | boundary cases |
| S1-005 | §1 rule 3 | Each upgrade respects the deployment window | high | API sequence |
| S1-006 | §1 rule 3 | Upgrades target installed packages and strictly newer released versions | high | API sequence |
| S1-007 | §1 rule 3 | At most slots upgrades and one per deployment and package | high | API sequence |
| S1-008 | §1 rule 4 | A plan below capacity leaves no admissible exposure-closing upgrade | high | coverage oracle |
| S1-009 | §1 rule 5 | Fix-by is fixed at exposure opening | high | API sequence |
| S1-010 | §1 closing paragraph | Days are integer with exact arithmetic. Referenced teams and deployments already exist | normal | validation |
| S1-011 | §1 rules preamble | Preserve invariants under concurrency and retries | high | concurrent API |
| S1-012 | §2 delivery | Supply service, Dockerfile and RUN.md with unattended build/start | high | isolated build |
| S1-013 | §2 invocation | Serve HTTP on mapped supplied PORT | high | isolated runtime |
| S1-014 | §2 resource table | Meet 2 vCPU and 3 GiB limits and first health response within 60 seconds | high | isolated runtime |
| S1-015 | §2 resource table | Support 50 in-flight requests | high | load |
| S1-016 | §2 resource table | Support 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 packages per deployment and 180 days | high | load |
| S1-017 | §2 resource table | One second per request, with 10 seconds for reset and import | high | load |
| S1-018 | §2 resource table | Build network available and outbound runtime network absent | high | isolated runtime |
| S1-019 | §2 persistence | Preserve disk state and acknowledged responses after abrupt restart | high | restart |
| S1-020 | §3 Days | Mutations use the supplied nonnegative integer day and never the clock | high | validation |
| S1-021 | §3 Days | Older day gives 409 stale_time without changes | high | API sequence |
| S1-022 | §3 Days | Only 200 or 201 advances current day | high | API sequence |
| S1-023 | §3 Days | Deployment windows take day modulo seven | normal | boundary cases |
| S1-024 | §3 Versions | Three numeric components, at most nine digits each, no leading zeros, numeric comparison and 422 for invalid versions | high | boundary cases |
| S1-025 | §3 Ranges | Nullable bounds, inclusive introduced, exclusive fixed, strict bound order | high | boundary cases |
| S1-026 | §3 Names | Enforce package and ID patterns and characterwise sorting | normal | boundary cases |
| S1-027 | §4 health | GET health gives 200 when ready | normal | isolated runtime |
| S1-028 | §4 errors | Match envelope and specified status/code. Unknown path IDs give 404 | high | API negative cases |
| S1-029 | §4 errors | Reject malformed, missing, wrong-type, out-of-range and unknown fields including nested objects | high | API negative cases |
| S1-030 | §4 precedence | Check token, permission, path IDs, body, repeated key, stale day then required state | high | compound negative cases |
| S1-031 | §4 reset | Replace all state on valid reset with 204. Invalid reset leaves state intact | high | API sequence |
| S1-032 | §4 reset | Enforce reset shape, unique nonempty IDs/tokens, criticality 1–5, distinct nonempty windows 0–6 and valid team links | high | validation |
| S1-033 | §4 reset | Reset day to zero and clear releases, advisories, scans and plans | high | API sequence |
| S1-034 | §5 auth | Require bearer except health and test endpoints. Unknown or missing gives 401, known unauthorized gives 403 | high | role matrix |
| S1-035 | §5 callers table | Enforce feed, scanner, team and ops endpoint permissions | high | role matrix |
| S1-036 | §5 team isolation | Return 404 for another team's deployment | high | role matrix |
| S1-037 | §5 token request | Ops rotation targets exactly one team or supported feed/scanner role. Invalid input gives 422 and unknown team gives 404 | high | API negative cases |
| S1-038 | §5 token history | Reject any current or historical token with 409 token_taken | high | API sequence |
| S1-039 | §5 token result | Old token becomes unknown, new token retains role, 200 response omits secret | high | API sequence |
| S1-040 | §6 releases | Feed publishes package/version/day with 201 response, first release establishes package | normal | API contract |
| S1-041 | §6 duplicates | Duplicate release gives 409 already_released | normal | API negative cases |
| S1-042 | §7 publish | Enforce 1–10 ranges, severity 0–100 and likelihood 0–1,000, allow unreleased package | high | boundary cases |
| S1-043 | §7 publish results | Duplicate gives 409 already_exists. New advisory returns 201 with published day and null exploited day | normal | API contract |
| S1-044 | §7 exploitation | Flag records day with 200. Repeat gives 409 already_exploited | normal | API sequence |
| S1-045 | §7 read | Ops can read advisory in specified wrapper | normal | API contract |
| S1-046 | §8 scan | Replace installed list and allow empty. Return 200 with deployment | high | API sequence |
| S1-047 | §8 scan errors | Duplicate package gives 422. Unknown release gives 409 | high | API negative cases |
| S1-048 | §8 read | Match deployment shape, package sort and null last_scan_day before first scan | normal | API contract |
| S1-049 | §8 change | Require day and at least one valid criticality or windows field. Return changed deployment with 200 | normal | API contract |
| S1-050 | §8 change effects | Apply new values to records, weights and subsequent plans without moving open deadlines | high | API sequence |
| S1-051 | §8 scanner workflow | Scans represent first observation of changes from planned or independent upgrades | normal | customer journey |
| S1-052 | §9 lifecycle | Open on publication or scan, close when condition ends, create fresh exposure on re-entry | high | API sequence |
| S1-053 | §9 representation | Show running version and specified fields. Calculate deadline with severity bands of 7/30/90/180 days | high | boundary cases |
| S1-054 | §9 flags | Exploited follows advisory flag and overdue compares highest day strictly greater than deadline | high | boundary cases |
| S1-055 | §9 listing | Open-only, team-scoped or fleet-wide, sorted by deployment then advisory, with has_more | high | pagination API |
| S1-056 | §9 filters | Scope by deployment with 404 isolation, validate limit 1–500 default 100 and exclusive after cursor syntax | high | pagination API |
| S1-057 | §10 plan request | Ops creates one plan per day with slots 0–1000 and 201 shape. Duplicate day gives 409 already_planned | high | API contract |
| S1-058 | §10 plan effects | Evaluate closure against advisory ranges. Plan alone leaves installed version unchanged pending scan | high | customer journey |
| S1-059 | §11 weights | Multiply day-specific criticality and severity by exploitation and overdue factors | high | weight oracle |
| S1-060 | §11 summary | Ops summary uses highest day and exact open, overdue, exploited and aggregate risk values | high | weight oracle |
| S1-061 | §11 loss | Sum weights over quarter days after plan execution | normal | journey oracle |
| S1-062 | §12 key header | All seven listed mutation routes require 1–200 character key. Missing or invalid gives 422 | high | route matrix |
| S1-063 | §12 caller scope | Keys follow caller across token rotation | high | API sequence |
| S1-064 | §12 replay | Replay same request status and body without mutation, including first refusals | high | concurrent API |
| S1-065 | §12 conflicts | Same key with distinct body or path gives 409 idempotency_key_reuse | high | API sequence |
| S1-066 | §12 ordering/durability | Recognize replay before stale day even after restart | high | restart |
| S1-067 | §13 export contents | Round trip identity, tokens and all history, including exposure and completed response state | high | state transfer |
| S1-068 | §13 import | Restore equivalent behavior with 204. Reject invalid foreign document with 422 without changes | high | state transfer |
