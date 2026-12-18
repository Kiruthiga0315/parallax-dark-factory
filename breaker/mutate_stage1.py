"""Run one source mutation per disposable archive against both Stage 1 suites."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

REVISION = "70b4c634b5b0a6eacbd554200a1fa30fb465fe22"
PROBE = Path(__file__).with_name("stage1.py").resolve()
MUTANTS = {
    "§10 leave slots empty": ("store.py", 'upgrades(db, day, body["slots"])', '[]', "§3/§10/§12 concurrent plan"),
    "§11 mark due day overdue": ("store.py", "e.fix_by) < (length(:day)", "e.fix_by) <= (length(:day)", "§11 due day boundary"),
    "§4 permit extra fields": ("contract.py", " <= value.keys() <= set(required) | set(optional)", " <= value.keys()", "§4 extra field"),
    "§9 retain closed exposures": ("store.py", "advisory = ?", "advisory = ? AND 0", "§9 exposure reopens"),
}
DRIVER = """
import sys, tempfile
from pathlib import Path
sys.path[:0] = [sys.argv[1], str(Path(sys.argv[2]).parent)]
from in_process import Store, transport
import stage1
with tempfile.TemporaryDirectory() as directory:
    stage1.urlopen = transport(Store(str(Path(directory) / 'state.sqlite')))
    stage1.scenario()
"""


def main():
    archive = subprocess.check_output(["git", "archive", REVISION, "stage-1"])
    shipped_kills = breaker_kills = 0
    for name, (filename, old, new, failure) in {"baseline": (None, None, None, None), **MUTANTS}.items():
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(["tar", "-x", "-C", directory], input=archive, check=True)
            stage = Path(directory) / "stage-1"
            if filename:
                file = stage / filename
                source = file.read_text()
                if name == "§9 retain closed exposures":
                    old = "DELETE FROM exposures WHERE deployment = ? AND " + old
                    new = "DELETE FROM exposures WHERE deployment = ? AND " + new
                assert source.count(old) == 1, (filename, old)
                file.write_text(source.replace(old, new))
            environment = {**os.environ, "BASE_URL": "http://localhost"}
            shipped = subprocess.run([sys.executable, str(stage / "tests/in_process.py")],
                                     capture_output=True, text=True, env=environment)
            breaker = subprocess.run([sys.executable, "-c", DRIVER, str(stage / "tests"), str(PROBE)],
                                      capture_output=True, text=True, env=environment)
            for label, result in (("shipped", shipped), ("breaker", breaker)):
                lines = (result.stderr or result.stdout).strip().splitlines()
                print(f"{name} | {label} exit={result.returncode} | " + " / ".join([line for line in lines if "AssertionError" in line] or lines[-2:]))
            if filename:
                assert breaker.returncode and f"AssertionError: {failure}:" in breaker.stderr
                shipped_kills += bool(shipped.returncode)
                breaker_kills += bool(breaker.returncode)
            else:
                assert shipped.returncode == breaker.returncode == 0
    print(f"source seeded={len(MUTANTS)} shipped={shipped_kills} breaker={breaker_kills} equivalent=0 uncaught=0")


if __name__ == "__main__":
    main()
