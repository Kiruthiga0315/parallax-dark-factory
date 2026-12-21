# Exposure Stage 4 clause ledger

The [Stage 1 ledger](stage-1.md), [Stage 2 ledger](stage-2.md), and [Stage 3 ledger](stage-3.md) supply inherited clauses. Apply Stage 4 changes where they supersede earlier clauses. Line numbers refer to `stage-4.md` (SHA-256 `fe46c716be02b5615b9f56b8ec45240d63ed9f5eac799b5b5c4983dbae986923`).

| ID | Spec location | Intent | Risk | Check |
|---|---|---|---|---|
| S4-001 | 3–5, “continue to apply” | Retain stages 1–3 except where Stage 4 changes them | high | cumulative regression |
| S4-002 | 16–18, amendment example | Expose the feed-only advisory amendment route and return 200 with an advisory record | high | HTTP contract and role matrix |
| S4-003 | 20–22, withdrawal example | Expose the feed-only advisory withdrawal route and return 200 with an advisory record | high | HTTP contract and role matrix |
| S4-004 | 25, “day and at least one” | Require a day and at least one of ranges and severity in an amendment | normal | request validation |
| S4-005 | 25, “each as in §7” | Apply the inherited validation rules to amendment ranges and severity | high | validation and ecosystem bounds |
| S4-006 | 25–26, “new values” | Apply supplied amendment fields from that moment and retain omitted values | high | timeline and partial amendment |
| S4-007 | 26, “day only” | Accept a day-only withdrawal payload | normal | request validation |
| S4-008 | 26–27, “exposes nothing” | End coverage from the withdrawal moment | high | timeline and reopening prevention |
| S4-009 | 27, “Both take an `Idempotency-Key`” | Apply §12 idempotency to both new advisory writes | high | replay and concurrency |
| S4-010 | 27–28, “409 withdrawn” | Reject a new amendment, withdrawal, or exploitation flag on a withdrawn advisory with 409 `withdrawn` | high | lifecycle and error contract |
| S4-011 | 30, “current `ranges` and `severity`” | Return the advisory's current values | normal | response contract |
| S4-012 | 30–31, “always carries” | Return last `amended_day` and `withdrawn_day`, with `null` before the corresponding action | normal | response contract |
| S4-013 | 36–38, exploitation example | Keep feed-only flagging and the 200 advisory response while accepting optional `since` | high | HTTP contract and role matrix |
| S4-014 | 41–42, “integer from 0” | Accept integer `since` in the inclusive range from zero to the flag day, otherwise 422 `validation_failed` | high | boundary validation |
| S4-015 | 42–43, “before_publication” | Reject a valid `since` earlier than publication with 409 `before_publication` | high | publication boundary |
| S4-016 | 43–44, “becomes `since`” | Use `since` as `exploited_day`, defaulting to the flag day | high | current and retroactive flags |
| S4-017 | 48–50, “ordered by `day`” | Order moments by declared day and break equal-day ties by acceptance order | high | timeline oracle |
| S4-018 | 52, “last scan up to that moment” | Derive running inventory from the most recent scan at the selected moment | high | historical inventory oracle |
| S4-019 | 53–54, “last amendment” | Derive ranges and severity from the latest amendment at the moment or the original publication | high | amendment timeline oracle |
| S4-020 | 54–55, “covers nothing” | Exclude coverage before publication and from withdrawal onward | high | same-day coverage lifecycle |
| S4-021 | 56–57, “starts to hold until” | Track each uninterrupted exposure episode as rule 2 becomes true and then false | high | close and reopen oracle |
| S4-022 | 57, “first moment” | Set `opened_day` from the first moment of the current exposure episode | high | late insertion and same-day timeline |
| S4-023 | 59–60, “severity on the day read” | Compute `fix_by` as opening day plus the §9 duration for severity at the current or requested day | high | severity and due-day boundaries |
| S4-024 | 62, “holds now” | Report only presently open exposures in current reads | high | current lifecycle contract |
| S4-025 | 62–63, “as it is known now” | Include late scans in ordinary historical reads of affected earlier days | high | late-scan history oracle |
| S4-026 | 67–68, “up to 14 lower” | Permit scans through the inclusive 14-day late boundary and return 409 `stale_time` for older ones | high | day-window boundary |
| S4-027 | 68, “Every other request” | Preserve the prior day rule for non-scan requests | high | mutation chronology |
| S4-028 | 68–69, “only until the later scan” | Bound a late scan's effect by its next scan in the deployment's effective timeline | high | multi-scan timeline oracle |
| S4-029 | 70, “highest `day`” | Report the maximum scan date as `last_scan_day` | high | out-of-order scan contract |
| S4-030 | 74–76, “accept `known` together” | Exposures and summary support `known` only with `as_of`, inclusive from `as_of` to the highest accepted day. Invalid combinations return 422 `validation_failed` | high | query contract and boundaries |
| S4-031 | 76, “checked after `as_of`” | Validate `known` after `as_of` | normal | error precedence and observability |
| S4-032 | 76–78, “before it first accepted” | Evaluate `as_of` using only the acceptance-order prefix before the first accepted request later than `known` | high | knowledge-cutoff oracle |
| S4-033 | 83–85, acceptance example | Accept risk through `POST /acceptances` for ops and teams on their own deployments, returning 201 with deployment, advisory, from and until | high | API contract and role matrix |
| S4-034 | 88, “at least `day`” | Require a valid `until` day at or after the acceptance request day | high | inclusive bounds |
| S4-035 | 88–89, “404 not_found” | Return 404 `not_found` for an unknown deployment or a deployment inaccessible to its requester | high | role matrix |
| S4-036 | 89–90, “409 not_exposed” | Return 409 `not_exposed` when the deployment has no open exposure to that advisory, including an unknown advisory | high | lifecycle and error contract |
| S4-037 | 90, “idempotent as in §12” | Apply §12 idempotency to acceptance writes | high | replay and concurrency |
| S4-038 | 92–93, “from at most … until at least” | Determine acceptance by deployment and advisory and inclusive effective interval | high | interval and episode oracle |
| S4-039 | 93–95, “highest `until`” | Always include `accepted_until`, choosing the largest covering end day or `null` | high | overlap and response contract |
| S4-040 | 95, “not `overdue`” | Report an accepted exposure as not overdue on the selected day | high | due-date suppression |
| S4-041 | 95, “weight (§11) is 0” | Give accepted exposures zero weight in risk calculations | high | summary risk oracle |
| S4-042 | 96, “Rule 4 does not count” | Exclude exposures accepted on the plan day from the mandatory below-capacity closure test | high | planning oracle |
| S4-043 | 100–101, “runs what it ran before” | Leave inventory and exposure state on the prior reported versions when a planned upgrade is not carried out | high | plan and later scan journey |
| S4-044 | 105, “also accepts” | Import a Stage 3 service export and preserve inherited import support | high | genuine cross-stage fixtures |
| S4-045 | 105–106, “never amended or withdrawn” | Import legacy advisories without amendment or withdrawal state | normal | legacy API contract |
| S4-046 | 106, “no acceptances” | Import the legacy state with no acceptances | normal | legacy API contract |
| S4-047 | 106–107, “quarter continues” | Resume from the export's state | high | migration and timeline journey |
| S4-048 | 107–108, “repeated exactly” | Replay completed legacy responses exactly after import | high | replay equivalence |
| S4-049 | 108–109, “scan dated before” | Reject with 409 `stale_time` any post-import scan earlier than the highest exported day | high | migration and scan boundary |
| S4-050 | 109–110, “`known` must also be” | Reject with 422 `validation_failed` any post-import `known` earlier than the highest exported day | high | migration and knowledge boundary |
| S4-051 | 114–115, “left off the list” | The suggested Stage 3 policy skips all open exposures accepted on the plan day | normal | optional policy trace |
