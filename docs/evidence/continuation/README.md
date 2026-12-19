# Exposure continuation

The verified contest package on `main` captures the original autonomous Stage 1 run. This draft records subsequent development from the preserved Stage 2 commit, including the corrected independent acceptance check and the separate BAND continuation.

## Stage 2 verification

The scored Stage 2 Verifier stopped at Docker startup. A post-run execution reached a browser assertion immediately after a filter change. The old selector counted five tagged elements within a single exposure row and read the DOM before the asynchronous update. The corrected test counts direct rows and waits for the empty result, then switches back and checks that the row returns. The differential fixture now uses the same role tokens as its request helpers. Chromium is required by the check.

All six groups passed against `19951d259bb0c879d5e63319d4e837f09150d1c3` in the isolated container. The Stage 1 and 2 product trees are byte-identical to the draft's original baseline. [Runner receipt](../continuation-stage-2-verifier.json) · [Original Foreman report](../../../reports/final.md)

## Development media

The continuation demo starts with the original Stage 1 submission video, then shows the unchanged Stage 2 dashboard on synthetic data and the real continuation dispatch. The two runs retain separate provenance. [Continuation demo](../../media/continuation-demo.mp4)

[Continuation presentation](../../media/continuation-presentation.pdf)

## Reproduce the draft

Clone the draft branch and use the pinned kickoff and Python setup in the [release README](../../../README.md#verify-the-result). From the kickoff checkout, run:

```sh
python -m harness run --track exposure --repo /absolute/path/to/draft --all --mode isolated
```

The organizer harness reports the results of its shipped checks for each product folder. The original contest-room manifest in the release README applies to `main`.
