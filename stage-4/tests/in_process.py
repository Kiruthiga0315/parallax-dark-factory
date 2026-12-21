"""Run the HTTP handler and crash test without listening on a TCP socket."""
import io
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError

STAGE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(STAGE))
os.environ.setdefault("BASE_URL", "http://localhost")

import probe
from server import Handler
from store import Store


class RequestStream:
    def __init__(self, raw):
        self.raw = raw
        self.written = io.BytesIO()

    def settimeout(self, timeout):
        pass

    def makefile(self, mode, buffering):
        return io.BytesIO(self.raw) if mode == "rb" else self.written

    def sendall(self, data):
        self.written.write(data)


def transport(store):
    def open_request(request, timeout):
        path = request.selector
        data = request.data or b""
        headers = b"".join(f"{key}: {value}\r\n".encode() for key, value in request.header_items())
        raw = f"{request.get_method()} {path} HTTP/1.0\r\nContent-Length: {len(data)}\r\n".encode()
        stream = RequestStream(raw + headers + b"\r\n" + data)
        Handler(stream, ("in-process", 0), SimpleNamespace(store=store))
        headers, body = stream.written.getvalue().split(b"\r\n\r\n", 1)
        status = int(headers.split(b" ", 2)[1])
        response = io.BytesIO(body)
        response.status = status
        if status >= 400:
            raise HTTPError(request.full_url, status, "", {}, response)
        return response
    return open_request


def main():
    if len(sys.argv) > 1:
        probe.urlopen = transport(Store(sys.argv[1]))
        probe.scenario()
        probe.stage_two()
        sys.stdout.flush()
        os._exit(0)
    with tempfile.TemporaryDirectory() as directory:
        path = str(Path(directory) / "exposure.sqlite3")
        subprocess.run([sys.executable, __file__, path], check=True)
        reopened = Store(path)
        probe.urlopen = transport(reopened)
        assert probe.call("/summary", token="ops")["day"] == 2
        replay = probe.call("/plans", 201, "ops", {"day": 0, "slots": 1}, "plan-first")
        assert len(replay["plan"]["upgrades"]) == 2
        print("PASS: ungraceful process exit and reopen preserved committed state and retries")
        if "STAGE_ONE_EXPORT" in os.environ:
            probe.legacy(probe.json.loads(os.environ["STAGE_ONE_EXPORT"]))
        probe.stage_three()
        if "STAGE_TWO_EXPORT" in os.environ:
            probe.migrated_stage_two(probe.json.loads(os.environ["STAGE_TWO_EXPORT"]))
        probe.stage_four()
        if "STAGE_THREE_EXPORT" in os.environ:
            probe.migrated_stage_three(probe.json.loads(os.environ["STAGE_THREE_EXPORT"]))


if __name__ == "__main__":
    main()
