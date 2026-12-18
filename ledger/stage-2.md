# Exposure Stage 2 clause ledger

Stage 1 clauses continue except where superseded. The final section supplies a starting policy.

| ID | Spec location | Intent | Risk | Check |
|---|---|---|---|---|
| S2-001 | Preamble | Preserve Stage 1 requirements except stated changes | high | regression |
| S2-002 | Ecosystems | Use ecosystem and package name as identity throughout. Same name can coexist across ecosystems on one deployment | high | API sequence |
| S2-003 | Ecosystems | Release, advisory and scan entry accept optional ecosystem defaulting to plain. Reject unsupported values with 422 | high | validation |
| S2-004 | Ecosystems | Include ecosystem beside package in every record and sort deployment packages by ecosystem then name | high | API contract |
| S2-005 | Ecosystems | Exposure listing accepts ecosystem filter and rejects unsupported values with 422 | normal | pagination |
| S2-006 | Versions | Validate expected text against ecosystem grammar and 64-character limit. Use advisory ecosystem for range bounds | high | boundary cases |
| S2-007 | Versions | Use order equivalence for version identity, comparisons and release references | high | API sequence |
| S2-008 | Versions | Preserve release, published ranges, scanned versions and planned version spelling from their originating requests | high | API sequence |
| S2-009 | Versions, plain | Use three numeric components and numeric order, with nine-digit maximum and no leading zeros | normal | boundary cases |
| S2-010 | Versions, wren | Parse three numeric components plus optional prerelease and build metadata with dot-separated allowed identifiers | high | boundary cases |
| S2-011 | Versions, wren | Prerelease digits must form valid numbers. Compare base components then prerelease with final newer, number above alphanumeric and prefix shorter older. Ignore build metadata | high | comparison oracle |
| S2-012 | Versions, heron | Parse optional epoch defaulting to zero, one to five components and at most one specified suffix with number | high | boundary cases |
| S2-013 | Versions, heron | Compare epochs, zero-padded release components, suffix order dev/a/b/rc/final/post and suffix numbers | high | comparison oracle |
| S2-014 | Versions, crane | Parse optional epoch defaulting to zero, digit-led upstream and optional revision defaulting to zero. Enforce allowed characters and nine-digit run maximum with leading zeros allowed | high | boundary cases |
| S2-015 | Versions, crane | Compare epoch, then upstream and revision by alternating runs. Empty digit run equals zero. Rank tilde, end, letters, dot and plus in order | high | comparison oracle |
| S2-016 | Plans | Group nonplain upgrades by ecosystem, package and equivalent target version into one slot. Plain upgrades each take their own slot | high | plan oracle |
| S2-017 | Plans | Enforce slots, uniqueness per deployment/package and exposure-closing saturation below slots | high | plan oracle |
| S2-018 | Yanked releases | Feed endpoint yanks equivalent released version, accepts optional ecosystem, requires replay key and returns 200 with release spelling and day | high | API sequence |
| S2-019 | Yanked releases | Unknown and already-yanked release return specified 409 codes | normal | negative cases |
| S2-020 | Yanked releases | Exclude yanked targets from subsequent plans and permit scans of them | high | API sequence |
| S2-021 | Freezes | Team may freeze its own deployment and ops any deployment. Unknown or other-team deployment gives 404 | high | role matrix |
| S2-022 | Freezes | Require replay key and from ≥ day and until ≥ from, return specified 201 shape | high | boundary cases |
| S2-023 | Freezes | Exclude deployment from plan throughout any inclusive freeze regardless of windows | high | plan oracle |
| S2-024 | Upgrades | Import Stage 1 exports as plain and resume quarter state. Replay pre-export responses verbatim | high | cross-version journey |
| S2-025 | Dashboard | Serve tokenless browser page from the service, with no other-host loads | high | browser network |
| S2-026 | Dashboard | Expose specified token input and open button. Refresh preserves token and ecosystem filter | high | browser journey |
| S2-027 | Dashboard | Show error message for invalid/non-ops token with fleet hidden. Hide error otherwise and fleet before first successful open | high | browser journey |
| S2-028 | Dashboard | Expose five exact summary test IDs as decimal integers | normal | browser journey |
| S2-029 | Dashboard | Provide ecosystem select with empty value plus four ecosystem values and update list on selection | normal | browser journey |
| S2-030 | Dashboard | Expose exposures container with first 50 matching API rows in API order and specified row IDs | high | browser journey |
| S2-031 | Dashboard | Expose package, version, due and state child IDs with prescribed formatting and exploited/overdue/open precedence | high | browser journey |
