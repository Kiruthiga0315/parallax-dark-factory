# Phase 6 verification

| Checkpoint | Result | Evidence |
| --- | --- | --- |
| V50, passive observation | Pass | One dispatch, no later human text, 1,450 native events, final Foreman report and first failed attempt preserved. [Room export](../room.json), [sender audit](evidence/senders.json) |
| V51, run integrity and official reproduction | Pass for Stage 1 | All three approvals name the accepted Builder commit. The stage tree remains byte-identical. A fresh isolated clone reproduced 8/8 shipped checks. Stage 2 stopped at independent verification. [Reproduction](evidence/stage-1-fresh-clone.json), [Foreman result](../reports/final.md) |
| V60, judge verify kit | Pass within measured scope | Metadata, author/path ownership, hashes and stage trees passed. Disposable negative tests rejected changed export bytes, a changed protocol, an operator product edit and a changed accepted tree. [Verify kit](../tools/verify.sh), [numbers](evidence/numbers.json), [clause matrix](evidence/matrix.json) |
| V61, replay and product | Pass for replay and Stage 1 API | Offline replay navigation and event links were exercised in Chromium; the accepted API recorded a synthetic open exposure and successful post-patch rescan. Loaded-instruction reuse remains unverified. [Replay](replay.html), [Demo](media/demo.mp4) |
| V62, documentation and media | Pass | The 68-second H.264 file was decoded and inspected. It combines the original live dispatch, a labeled walkthrough of the original BAND messages, and the live Stage 1 API. The PDF is five pages. [Video](media/demo.mp4), [Deck](media/presentation.pdf) |
| V63, eligibility review | Stage 1 package meets the observable gates | Five generic mandates, reciprocal agent exchanges, isolated startup, a full room export, demo and presentation are present. Hidden checks, provider coverage and the organizers' eligibility ruling are unknown. [Official requirements](https://github.com/band-ai/starfield-buildathon-2026/blob/4c874963df9ac43f06327dd9367e254a2c697dd1/docs/participant-guide.md#eligibility), [limits](limits.md) |

The first attempt ended before implementation. The preserved evidence records both attempts. The published package traces the fresh autonomous room and its original commits. Checks after the final report did not change the scored result.
