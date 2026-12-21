"""Replay Stage 4 source faults against unchanged suites in disposable archives."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile

import mutate_stage3 as harness

PRODUCT = "001c09c59e218c989798b7501fd4289acf34a2e3"
FREEZE = "7022f9cb4d32d5a5896ef0be5b96667564da1c74"

MUTANTS = (
    ("S4-021 retain an exposure through an uncovered scan", "timeline.py",
     "open_exposures.pop(identifier, None)", "pass"),
    ("S4-023 keep the original deadline on severity amendment", "store.py",
     "ON CONFLICT (deployment, advisory) DO UPDATE SET fix_by = excluded.fix_by\n"
     "                WHERE fix_by <> excluded.fix_by",
     "ON CONFLICT (deployment, advisory) DO NOTHING"),
    ("S4-026 reject exactly 14 days late", "store.py",
     "max(migration, latest - 14)", "max(migration, latest - 13)"),
    ("S4-029 report last arrival instead of highest scan day", "timeline.py",
     "last_scan = max(day for day, _, _ in scans)", "last_scan = start"),
    ("S4-032 ignore the knowledge prefix", "store.py",
     "return None if boundary is None else boundary[0] - 1", "return None"),
    ("S4-038 expire acceptance on its last day", "policy.py",
     "AND (length(first_day), first_day) <= (length(:day), :day)\n"
     "          AND (length(last_day), last_day) >= (length(:day), :day)",
     "AND (length(first_day), first_day) <= (length(:day), :day)\n"
     "          AND (length(last_day), last_day) > (length(:day), :day)"),
    ("S4-039 choose the shortest overlapping acceptance", "policy.py",
     "ORDER BY length(last_day) DESC, last_day DESC LIMIT 1",
     "ORDER BY length(last_day), last_day LIMIT 1"),
    ("S4-041 count accepted weight in risk", "store.py",
     "sum(unaccepted * criticality * severity", "sum(criticality * severity"),
    ("S4-042 suppress an unrelated advisory on the same deployment", "policy.py",
     "WHERE deployment IN ({placeholders}) AND NOT EXISTS ({accepted_until_sql()})",
     """WHERE deployment IN ({placeholders})
        AND NOT EXISTS ({accepted_until_sql().replace(' AND advisory = e.advisory', '')})"""),
    ("S4-049 ignore the imported late-scan floor", "store.py",
     "max(migration, latest - 14) if action", "latest - 14 if action"),
)


def shipped(request, root):
    import httpx
    import pytest
    sys.path.insert(0, str(root.parents[2]))
    original = httpx.Client.__init__

    def connect(client, *args, **kwargs):
        def dispatch(incoming):
            status, headers, body = request(incoming.method, incoming.url.raw_path.decode(),
                                            incoming.headers, incoming.read())
            return httpx.Response(status, headers=headers, content=body)
        kwargs["transport"] = httpx.MockTransport(dispatch)
        original(client, *args, **kwargs)

    httpx.Client.__init__ = connect
    return pytest.main(["-q", "--import-mode=importlib", "-p", "no:cacheprovider", "-p", "harness.plugin",
                        "--base-url", os.environ["BASE_URL"], "--implementation-stage", "4",
                        *(str(root / f"stage_{i}") for i in (1, 2, 3, 4))])


def load(path):
    spec = importlib.util.spec_from_file_location("frozen_stage4", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def child(mode, stage, verifier_file, fixtures, shipped_root):
    os.environ["BASE_URL"] = "http://mutation.invalid"
    request, open_request = harness.transport(stage, stage.parent / f"{mode.replace(':', '-')}.sqlite3")
    if mode == "migration":
        import stage4_migration
        stage4_migration.urlopen = open_request
        path = Path(__file__).with_name("stage4-stage3-fixture.json")
        stage4_migration.check(json.loads(path.read_text()))
        return 0
    if mode == "breaker":
        import stage4
        stage4.urlopen = open_request
        stage4.knowledge_and_episodes()
        stage4.acceptance_and_planning()
        # Send an incomplete acceptance body to the HTTP handler with an EOF.
        before = stage4.call("/_test/export")
        headers = {"Authorization": "Bearer ops", "Idempotency-Key": "interrupted"}
        status, _, raw = request("POST", "/acceptances", headers, b"{", declared_length=40)
        stage4.eq("S4-037 incomplete acceptance", (422, "validation_failed"),
                  (status, json.loads(raw)["error"]["code"]))
        stage4.eq("S4-037 no interrupted state change", before, stage4.call("/_test/export"))
        stage4.call("/acceptances", 201, body={
            "deployment_id": "d", "advisory_id": "B", "day": 0, "until": 0,
        }, key="interrupted")
        print("PASS interrupted acceptance leaves application state and retry key intact")
        return 0
    if mode in ("shipped", "verifier", "builder-browser"):
        harness.route_browser(request)
    if mode == "shipped":
        return shipped(request, shipped_root)
    if mode == "builder-browser" or mode.startswith("builder-capture"):
        sys.path.insert(0, str(stage / "tests"))
        if mode == "builder-browser":
            import browser
            browser.urlopen = open_request
            browser.main()
            return 0
        import probe
        probe.urlopen = open_request
        level = int(mode[-1])
        (probe.scenario if level == 1 else probe.stage_two if level == 2 else probe.stage_three)()
        (fixtures / f"builder{level}.json").write_text(json.dumps(probe.call("/_test/export")))
        return 0
    verifier = load(verifier_file)
    verifier.urlopen = open_request
    if mode.startswith("capture"):
        level = int(mode[-1])
        http = verifier.HTTP(os.environ["BASE_URL"])
        result = verifier.capture_stage3(http) if level == 3 else verifier.capture_legacy(http, level)
        (fixtures / f"stage{level}.json").write_text(json.dumps(result))
        return 0
    sys.argv[:] = [str(verifier_file), *(f"--stage{i}-fixture={fixtures / f'stage{i}.json'}"
                                        for i in (1, 2, 3))]
    return verifier.main()


def main(migration_only=False):
    harness.PRODUCT = PRODUCT
    for _, filename, old, _ in MUTANTS:
        original = harness.git("show", f"{PRODUCT}:stage-4/{filename}").decode()
        assert original.count(old) == 1, (filename, old)
    shipped_root = Path(os.getenv("EXPOSURE_SHIPPED_TEST", harness.DEFAULT_SHIPPED))
    environment = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    with tempfile.TemporaryDirectory(prefix="exposure-stage4-breaker-") as directory:
        root = Path(directory)
        verifier = root / "acceptance.py"
        verifier.write_bytes(harness.git("show", f"{FREEZE}:verify/stage-4/acceptance.py"))
        legacy_stages = () if migration_only else ("ONE", "TWO", "THREE")
        for level, number in enumerate(legacy_stages, start=1):
            stage = f"stage-{level}"
            harness.unpack(stage, root)
            for mode in ("capture", "builder-capture"):
                result = harness.run([__file__, f"{mode}:{level}", root / stage, verifier,
                                      root, shipped_root], environment)
                assert result.returncode == 0, result.stdout + result.stderr
            environment[f"STAGE_{number}_EXPORT"] = (root / f"builder{level}.json").read_text()
            print(f"Captured genuine Stage {level} exports from {PRODUCT}:{stage}")

        counts = dict(builder=0, shipped=0, verifier=0, breaker=0, band=0)
        uncaught = []
        for index, patch in enumerate((None, *MUTANTS)):
            case_root = root / str(index)
            case_root.mkdir()
            harness.unpack("stage-4", case_root)
            stage = case_root / "stage-4"
            name = patch[0] if patch else "Exact revision baseline"
            print(name)
            if patch:
                _, filename, old, new = patch
                target = stage / filename
                original = target.read_text()
                assert original.count(old) == 1, (filename, old)
                target.write_text(original.replace(old, new))
            if migration_only:
                results = {}
                labels = ("migration",)
            else:
                results = {"builder": harness.run([stage / "tests/in_process.py"], environment)}
                labels = ("builder-browser", "shipped", "verifier", "breaker")
            for label in labels:
                results[label] = harness.run([__file__, label, stage, verifier, root, shipped_root], environment)
            for label, result in results.items():
                harness.summarize(label, result)
            if not patch:
                if any(result.returncode for result in results.values()):
                    for label, result in results.items():
                        if result.returncode:
                            print(f"Baseline failure details {label}\n{result.stdout}\n{result.stderr}")
                    raise SystemExit(1)
                continue
            if migration_only:
                result = results["migration"]
                assert result.returncode == 0 or "AssertionError" in result.stderr
                counts["breaker"] += result.returncode == 1
                continue
            kills = {
                "builder": any("AssertionError" in results[label].stderr
                               for label in ("builder", "builder-browser")),
                "shipped": "FAILED " in results["shipped"].stdout,
                "verifier": any(line.startswith("FAIL ") for line in results["verifier"].stdout.splitlines()),
                "breaker": "AssertionError" in results["breaker"].stderr,
            }
            print("  caught-by " + (", ".join(label for label, failed in kills.items() if failed) or "UNCAUGHT"))
            for label, caught in kills.items():
                counts[label] += caught
            counts["band"] += kills["builder"] or kills["verifier"] or kills["breaker"]
            if not any(kills.values()):
                uncaught.append(name)
        if migration_only:
            print(f"migration trials={len(MUTANTS)} caught={counts['breaker']}")
            return
        print(f"seeded={len(MUTANTS)} " + " ".join(f"{label}={value}" for label, value in counts.items())
              + f" equivalent=0 uncaught={len(uncaught)}")
        if uncaught:
            print("UNCAUGHT " + ", ".join(uncaught))
            raise SystemExit(2)


if __name__ == "__main__":
    if len(sys.argv) == 1 or sys.argv[1:] == ["--migration-only"]:
        main(migration_only=len(sys.argv) > 1)
    else:
        mode, *paths = sys.argv[1:]
        sys.exit(child(mode, *map(Path, paths)))
