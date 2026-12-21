# PARALLAX · Exposure

**One dispatch produced a verified Exposure Stage 1.** The exact product commit passed the organizer’s 8 shipped checks and all three reviewers in BAND.

Exposure tracks deployed software, matches it to advisories, and schedules eligible fixes. PARALLAX is the five-seat BAND Desktop factory that built and reviewed the service.

The [development continuation](docs/evidence/continuation/README.md) covers the Stage 2 Verifier repair and the later BAND work for Stages 3 and 4. Its evidence and media supplement the archived Stage 1 submission on [`main`](https://github.com/Kiruthiga0315/parallax-dark-factory/tree/main).

## Verify the result

Install Git and Python 3.11 or newer. Full verification also requires a running Docker engine. Run these commands from the result repository.

```sh
git clone https://github.com/band-ai/starfield-buildathon-2026.git ../parallax-kickoff
git -C ../parallax-kickoff checkout --detach 4c874963df9ac43f06327dd9367e254a2c697dd1
python3 -m venv ../parallax-verify-env
../parallax-verify-env/bin/python -m pip install -r ../parallax-kickoff/harness/requirements.txt
./tools/verify.sh --repo . --manifest docs/evidence/manifest.json \
  --harness ../parallax-kickoff --harness-python ../parallax-verify-env/bin/python \
  --track exposure --quick
```

For a clean container run of every accepted stage, replace `--quick` with `--out /path/to/new/report-directory`. The first build can download dependencies. The harness isolates the running service from external networking. See each stage’s `RUN.md` to start it directly.

## Inspect the evidence

Download and open the [offline Factory Replay](docs/replay.html) in a browser. The replay links its timeline to native message IDs. Use the [complete BAND export](room.json) to inspect the underlying events, including tool calls and results.

| Claim | Source |
| --- | --- |
| A single dispatch initiated the autonomous run | [Dispatch](dispatch/run.md) and [sender totals](docs/evidence/senders.json) |
| Accepted stage trees match the recorded product revisions | [Manifest](docs/evidence/manifest.json) and the verification command above |
| Independent reviewers checked the same revision | [Review record](FACTORY.md#4-verified-result) |
| Timing and token figures come from recorded inputs | [Numbers](docs/evidence/numbers.json) and [usage](usage.json) |
| Runtime setup and run history are disclosed | [Factory](FACTORY.md) and [limits](FACTORY.md#10-limits-and-disclosure) |

The Builder authored the accepted `stage-*/` snapshots. Foreman owns planning and the clause ledger. Verifier, Breaker and Customer own their respective checks and verdicts. The operator assembled the package, preserved the transcript, and ran the post-run verification. The verification tool audits the commit ownership paths.

## Submission media

[Demo video](docs/media/demo.mp4) · [Presentation PDF](docs/media/presentation.pdf) · [Evidence limits](docs/limits.md)
