# Exposure Stage 3 clause ledger

The [Stage 1 ledger](stage-1.md) and [Stage 2 ledger](stage-2.md) supply inherited clauses. Apply the Stage 3 changes below where they supersede earlier clauses. Line numbers refer to the dispatched `stage-3.md` (SHA-256 `228908b55ac0d330fd1d553bf01548bc2d7ddd82104d1092a37f863c3cf9119b`).

| ID | Spec location | Intent | Risk | Check |
|---|---|---|---|---|
| S3-001 | 3–5, “continue to apply” | Retain stage 1 and stage 2 requirements subject to the stated changes | high | cumulative regression |
| S3-002 | 13–19, “list of up to 10” | Accept optional release requirements as a list of up to ten package/range entries | high | request boundaries and shape |
| S3-003 | 13–14, “same ecosystem” | Resolve a required package within the release ecosystem | high | same-name cross-ecosystem journey |
| S3-004 | 21, “without `requires`” | An omitted `requires` field yields no dependencies | normal | API contract |
| S3-005 | 21–22, “Ranges are as in §3” | Apply Stage 1 range semantics in Stage 2 ecosystem version order | high | comparison oracle |
| S3-006 | 22, “other than the release's own” | Reject self-dependency | high | validation |
| S3-007 | 22–23, “at most once” | Each required package appears at most once per release | high | validation |
| S3-008 | 23, “need not have a release yet” | Allow a requirement whose target package has no release | normal | feed sequence |
| S3-009 | 23–24, “always shows” | Include `requires` on every release record, using an empty list when appropriate | normal | response contract |
| S3-010 | 26–27, “version the deployment runs” | Take requirement edges from the release of the installed version | high | version-sensitive graph |
| S3-011 | 27–28, “runs the required package” | A requirement holds only if the target package is installed and its version falls inside the range | high | dependency constraint oracle |
| S3-012 | 32–33, “no other package” | Classify an installed package as top-level when no other installed package requires it | high | graph oracle |
| S3-013 | 33–35, “can be reached” | Report all installed top-level ancestors in `via` by traversing requirement edges between installed packages, including edges whose ranges fail | high | graph oracle |
| S3-014 | 35, “including the package itself” | Include the exposed package itself if it is top-level | normal | response contract |
| S3-015 | 35–36, “package order, without repeats” | Use package names in package order, exactly once per reachable top-level package | normal | ordering and diamond graph |
| S3-016 | 36, “list is empty” | Return an empty `via` when no top-level package reaches the exposed package | high | cycle and disconnected graph |
| S3-017 | 47–48, “every requirement of” | After all planned upgrades for a deployment, every outgoing requirement of an upgraded package must hold | high | plan oracle |
| S3-018 | 48, “every requirement on” | In the resulting deployment, all incoming requirements on upgraded packages must hold | high | plan oracle |
| S3-019 | 49–51, “only when no set” | A below-capacity plan is legal only when no allowed set of upgrades for one deployment can be added to close an open exposure | high | joint-upgrade and inherited slot oracle |
| S3-020 | 53, “at the same time” | Apply all same-day upgrades on a deployment simultaneously | high | joint-upgrade journey |
| S3-021 | 66–67, “integer from 0” | Both historical listing endpoints accept inclusive integer days from zero through the highest accepted day | high | query boundary cases |
| S3-022 | 67–68, “checked after” | Invalid historical days return `422 validation_failed` after validation of `limit` and `after` | high | error precedence |
| S3-023 | 70–71, “at the end of that day” | Historical responses include all requests through the selected day and exclude later requests | high | same-day temporal replay |
| S3-024 | 73–74, “version and `via`” | List only exposures open on the selected day, with their historical versions and ancestry | high | historical graph journey |
| S3-025 | 74, “`exploited_day` is at most” | Determine exploitation at the selected day using the inclusive exploit-day boundary | high | historical risk boundaries |
| S3-026 | 75, “greater than `fix_by`” | Determine overdue status with the strict due-day boundary | high | historical risk boundaries |
| S3-027 | 76, “`day` is `as_of`” | Return the requested date as the summary day | normal | response contract |
| S3-028 | 76–77, “counts and `risk`” | Compute counts and risk from that day's exposures and the applicable §11 weights | high | historical summary oracle |
| S3-029 | 79, “Every other query parameter” | Continue to apply all exposure filters and pagination to the historical result | high | combined filtering and pagination |
| S3-030 | 81–82, “accepts `as_of` too” | Accept the same historical day bounds for deployment detail and retrieve the end-of-day record | high | query boundary and temporal replay |
| S3-031 | 82, “criticality and windows” | Return the deployment's historical criticality and windows | high | metadata-change journey |
| S3-032 | 83–84, “latest scan up to that day” | Return the latest qualifying scan inventory and its date, with `last_scan_day: null` before the first scan | high | scan history and no-scan boundary |
| S3-033 | 88, “also accepts” | Import Stage 2 service exports through `POST /_test/import`, retaining inherited import support | high | cross-version journey |
| S3-034 | 88–89, “require nothing” | Give imported Stage 2 releases empty requirements | normal | migration contract |
| S3-035 | 89, “keeps its ecosystem” | Preserve imported package ecosystems | high | cross-ecosystem migration |
| S3-036 | 89–90, “quarter continues” | Resume the quarter at the exported state | high | cross-version journey |
| S3-037 | 90, “repeated exactly” | Replay completed pre-export responses exactly | high | replay equivalence |
| S3-038 | 91–92, “at least the highest `day`” | Permit historical reads from the highest imported day forward, returning `422 validation_failed` for earlier days | high | migrated date boundaries |
| S3-039 | 96–98, “only when rule 3 allows” | The suggested §14 policy chooses the oldest individually admissible exposure-closing target and skips exposures with no such target | normal | policy trace |
| S3-040 | 98–99, “walk the list again” | The suggested policy restarts the walk after any pass that adds an upgrade | normal | policy trace |
| S3-041 | 99–101, “first exposure” and “fewest upgrades” | After a pass adds nothing, the suggested policy selects the first exposure closable by an admissible same-deployment set and adds a smallest such set | normal | policy trace |
| S3-042 | 101–102, “walk again” and “Stop” | After adding a set, repeat the walk. Finish when no admissible closing set exists | normal | policy trace |

The example at lines 55–62 exercises S3-017 through S3-020 with two clients, a bounded target, and budgets of two and three slots. The suggested starting policy is tracked separately from the rules governing every valid plan.
