"""Exercise the HTTP probe and verify durable state after a forced process exit."""
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import URLError

SERVER = Path(__file__).resolve().parents[1] / "server.py"


def start(environment):
    return subprocess.Popen([sys.executable, str(SERVER)], env=environment)


def ready(process, call):
    for _ in range(100):
        assert process.poll() is None, "Exposure failed to start"
        try:
            call("/health")
            return
        except URLError:
            time.sleep(0.03)
    raise RuntimeError("Exposure failed to become ready")


def stop(process):
    process.kill()
    process.wait(timeout=5)


def main():
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    os.environ["BASE_URL"] = f"http://127.0.0.1:{port}"
    from probe import call, scenario, stage_four, stage_three, stage_two

    with tempfile.TemporaryDirectory() as directory:
        environment = {**os.environ, "PORT": str(port), "EXPOSURE_DB": f"{directory}/exposure.sqlite3"}
        first = start(environment)
        try:
            ready(first, call)
            scenario()
            stage_two()
            expected = call("/_test/export")
        finally:
            stop(first)
        second = start(environment)
        try:
            ready(second, call)
            assert call("/_test/export") == expected
            replay = call("/plans", 201, "ops", {"day": 0, "slots": 1}, "plan-first")
            assert len(replay["plan"]["upgrades"]) == 2
            print("PASS: forced process exit and restart preserved state and completed retry responses")
            stage_three()
            stage_four()
        finally:
            stop(second)


if __name__ == "__main__":
    main()
