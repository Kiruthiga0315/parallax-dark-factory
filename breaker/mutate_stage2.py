"""Replay Stage 2 source mutations and a real Stage 1 export in disposable archives."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

REV = "19951d259bb0c879d5e63319d4e837f09150d1c3"
BASE = "70b4c634b5b0a6eacbd554200a1fa30fb465fe22"
HERE = Path(__file__).resolve().parent
MUTANTS = {
    "Versions: treat Wren build metadata as significant": (
        "versions.py", "tuple(identifiers)", "tuple(identifiers), text.partition('+')[2]", "Versions release w-alias"),
    "Freezes: exclude the end boundary": (
        "policy.py", "(length(last_day), last_day) >=", "(length(last_day), last_day) >", "Freezes inclusive endpoint"),
    "Yanks: allow yanked targets": (
        "policy.py", "FROM releases WHERE yanked IS NULL", "FROM releases", "Yanks exclude target"),
    "Plans: charge a slot per deployment": (
        "policy.py", 'if package[0] != "plain":\n                paid[package].add(target)',
        'if False:\n                paid[package].add(target)', "Plans share slot"),
}
BREAKER = """
import sys, tempfile
from pathlib import Path
sys.path[:0] = sys.argv[1:]
from in_process import Store, transport
import stage2
with tempfile.TemporaryDirectory() as directory:
    stage2.urlopen = transport(Store(str(Path(directory) / 'state.sqlite')))
    stage2.scenario()
"""
EXPORT = """
import sys, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from in_process import Store, transport, probe
with tempfile.TemporaryDirectory() as directory:
    probe.urlopen = transport(Store(str(Path(directory) / 'state.sqlite')))
    probe.scenario()
    print(probe.json.dumps(probe.call('/_test/export')))
"""


def archive(revision, stage):
    return subprocess.check_output(["git", "archive", revision, stage])


def unpack(blob, directory):
    subprocess.run(["tar", "-x", "-C", directory], input=blob, check=True)


def execute(args, environment):
    return subprocess.run([sys.executable, "-B", *args], capture_output=True, text=True, env=environment)


def main():
    candidate = archive(REV, "stage-2")
    environment = {**os.environ, "BASE_URL": "http://localhost", "PYTHONDONTWRITEBYTECODE": "1"}
    with tempfile.TemporaryDirectory() as directory:
        unpack(archive(BASE, "stage-1"), directory)
        result = execute(["-c", EXPORT, str(Path(directory) / "stage-1/tests")], environment)
        assert result.returncode == 0, result.stderr
        environment["STAGE_ONE_EXPORT"] = result.stdout.splitlines()[-1]
    shipped_kills = breaker_kills = 0
    for name, patch in [("baseline", None), *MUTANTS.items()]:
        with tempfile.TemporaryDirectory() as directory:
            unpack(candidate, directory)
            stage = Path(directory) / "stage-2"
            if patch:
                filename, old, new, marker = patch
                file = stage / filename
                source = file.read_text()
                assert source.count(old) == 1, (filename, old)
                file.write_text(source.replace(old, new))
            shipped = execute([str(stage / "tests/in_process.py")], environment)
            breaker = execute(["-c", BREAKER, str(stage / "tests"), str(HERE)], environment)
            for label, result in (("shipped", shipped), ("breaker", breaker)):
                lines = (result.stderr or result.stdout).strip().splitlines()
                details = [line for line in lines if line.startswith("AssertionError")] or lines
                print(f"{name} | {label} exit={result.returncode} | " + " / ".join(details))
            if patch:
                assert breaker.returncode and f"AssertionError: {marker}:" in breaker.stderr
                shipped_kills += bool(shipped.returncode)
                breaker_kills += bool(breaker.returncode)
            else:
                assert shipped.returncode == breaker.returncode == 0
    print(f"source seeded={len(MUTANTS)} shipped={shipped_kills} breaker={breaker_kills} equivalent=0 uncaught=0")


if __name__ == "__main__":
    main()
