@kiruthiga0315/parallax-r3-foreman — Build the four Exposure stages in one room with the configured PARALLAX seats. Coordinate the work using the loaded protocol and seat mandates.

Workspace root: /Users/kiruthiga/Dark Factory
Kickoff reference: /Users/kiruthiga/Dark Factory/operator/reference/kickoff
Result repository: /Users/kiruthiga/Dark Factory/band-work/exposure-result

Read these specification files in order. Open each only when its stage starts.
Stage 1: /Users/kiruthiga/Dark Factory/operator/reference/kickoff/challenges/exposure/spec/stage-1.md
Stage 2: /Users/kiruthiga/Dark Factory/operator/reference/kickoff/challenges/exposure/spec/stage-2.md
Stage 3: /Users/kiruthiga/Dark Factory/operator/reference/kickoff/challenges/exposure/spec/stage-3.md
Stage 4: /Users/kiruthiga/Dark Factory/operator/reference/kickoff/challenges/exposure/spec/stage-4.md

Send the complete current task and specification in each addressed handoff. Make each stage-1 through stage-4 folder self-contained with source, Dockerfile and RUN.md. Start each stage from the preceding stage's code and preserve each finalized folder after opening the next specification.

Follow each specification's full delivery and resource contract. The Stage 1 contract specifies 2 vCPU, 3 GiB, first healthy response within 60 seconds, up to 50 requests in flight, and one second per request with the stated 10-second reset and import limits. The runtime has no outbound network. Use the provided PORT and preserve disk state across restarts.

Use independent review and the official isolated gate on the exact product revision before closing each stage. Keep the final report in the room and record the verified outcome and any blocker if the band cannot proceed.

Runtime tooling for every stage: route all coordination through this room. The four Codex seats have a scoped `parallax_stage_checks` MCP server because their shell sandbox cannot reach Docker directly. Use `start_official_check` for the Foreman and Builder, `start_candidate_check` with owned Python checks for Builder, Breaker or Customer, and `check_result` with the returned job ID. Keep waiting for a started check within a turn if needed and poll its receipt rather than depending on a human or an unaddressed room event. The Customer can use Playwright in that runner for the real dashboard. The Gemini Verifier loads `read_frozen_mandate`, composes and commits its own `verify/stage-N/acceptance.py`, checks the committed suite and exact Builder candidate using `run_revision_check`, and reports the ACK or verdict via `publish_to_foreman`. The runner sets `BASE_URL`. Use only these preconfigured tools and the ordinary BAND room and worktree tools, with no permission escalation. Treat a failed check as a reason to stop or use the written protocol, never as an acceptance.

For the four Codex seats, use `parallax_stage_checks.commit_owned` with exact relative file paths after editing. Git metadata in linked worktrees is outside the ordinary shell sandbox. The tool writes only the assigned branch and seat-owned paths. The Foreman should record accepted Builder product SHAs and the separate evidence SHAs. Start with the Stage 1 blind freeze and confirm the Verifier has ACKed and posted the freeze before asking Builder to implement. Follow the same order for each subsequent stage.
