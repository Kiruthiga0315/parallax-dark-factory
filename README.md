# PARALLAX · Exposure

**One dispatch produced a verified Exposure Stage 1.** The exact product commit passed the organizer’s 8 shipped checks and all three reviewers in BAND.

Exposure tracks deployed software, matches it to advisories, and schedules eligible fixes. PARALLAX is the five-seat BAND Desktop factory that built and reviewed the service.

The [scored Stage 1 release](https://github.com/Kiruthiga0315/parallax-dark-factory/tree/scored-stage-1) is frozen at `b181bce500064be2613ef1f1abb9f15656f65f31`. [PR #1](https://github.com/Kiruthiga0315/parallax-dark-factory/pull/1) added the separate [development continuation](docs/evidence/continuation/README.md) through Stage 4. See the [fresh-clone audit](docs/fresh-clone-audit.md) for both sets of results and the submission checklist.

## Verify the result

Use Git and Python 3.12 or newer. Full verification also needs a running Docker engine. Run these commands from a directory where you can create the three checkouts or environments.

```sh
git clone --branch scored-stage-1 https://github.com/Kiruthiga0315/parallax-dark-factory.git parallax-scored
git clone https://github.com/band-ai/starfield-buildathon-2026.git parallax-kickoff
git -C parallax-kickoff checkout --detach 4c874963df9ac43f06327dd9367e254a2c697dd1
python3.12 -m venv parallax-verify-env
parallax-verify-env/bin/python -m pip install -r parallax-kickoff/harness/requirements.txt
cd parallax-scored
./tools/verify.sh --repo . --manifest docs/evidence/manifest.json \
  --harness ../parallax-kickoff --harness-python ../parallax-verify-env/bin/python \
  --track exposure --quick
```

For the scored container run, replace `--quick` with `--out /path/to/new/report-directory`. The first build may download dependencies. The harness isolates the running service from external networking. Use the [continuation instructions](docs/evidence/continuation/README.md#reproduce-the-development-snapshots) to verify Stages 2–4.

## Inspect the evidence

Download and open the [offline Factory Replay](docs/replay.html) in a browser. The replay links its timeline to native message IDs. Use the [complete BAND export](room.json) to inspect the underlying events, including tool calls and results.

| Claim | Source |
| --- | --- |
| A single dispatch initiated the autonomous run | [Dispatch](dispatch/run.md) and [sender totals](docs/evidence/senders.json) |
| The scored Stage 1 tree matches its accepted product revision | [Manifest](docs/evidence/manifest.json) and the verification command above |
| Independent reviewers checked the same revision | [Review record](FACTORY.md#4-verified-result) |
| Timing and token figures come from recorded inputs | [Numbers](docs/evidence/numbers.json) and [usage](usage.json) |
| Runtime setup and run history are disclosed | [Factory](FACTORY.md) and [limits](FACTORY.md#10-limits-and-disclosure) |

The Builder authored the accepted `stage-*/` snapshots. Foreman owns planning and the clause ledger. Verifier, Breaker and Customer own their respective checks and verdicts. The operator assembled the package, preserved the transcript, and ran the post-run verification. The verification tool audits the commit ownership paths.

## Submission media

[Scored demo video](https://github.com/Kiruthiga0315/parallax-dark-factory/blob/scored-stage-1/docs/media/demo.mp4) · [Submission presentation PDF](docs/media/submission-presentation.pdf) · [Archived original deck](https://github.com/Kiruthiga0315/parallax-dark-factory/blob/scored-stage-1/docs/media/presentation.pdf) · [Evidence limits](docs/limits.md)

[Development video](docs/media/continuation-demo.mp4) · [Development presentation](docs/media/continuation-presentation.pdf)
