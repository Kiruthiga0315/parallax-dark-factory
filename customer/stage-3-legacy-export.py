import base64
import json
import os
from urllib.request import Request, urlopen

BASE = os.environ["BASE_URL"].rstrip("/")
RESET = dict(teams=[dict(team_id="t", token="team")],
             deployments=[dict(deployment_id="legacy", team_id="t", criticality=3,
                               windows=list(range(7)))],
             feed_token="feed", scanner_token="scan", ops_token="ops")
RELEASE = dict(ecosystem="heron", package="legacy-lib", version="2.0rc1", day=0)
SCAN = dict(day=4, packages=[{k: v for k, v in RELEASE.items() if k != "day"}])


def call(path, status, body=None, token="ops", key="legacy"):
    request = Request(BASE + path, json.dumps(body).encode() if body is not None else None,
                      {"Content-Type": "application/json", "Authorization": "Bearer " + token,
                       "Idempotency-Key": key})
    with urlopen(request, timeout=10) as response:
        assert response.status == status, (path, response.status)
        return response.read()


call("/_test/reset", 204, RESET)
release_response = call("/releases", 201, RELEASE, "feed", "legacy-release")
scan_response = call("/deployments/legacy/scans", 200, SCAN, "scan", "legacy-scan")
result = dict(export=json.loads(call("/_test/export", 200)),
              release=base64.b64encode(release_response).decode(),
              scan=base64.b64encode(scan_response).decode())
print("LEGACY " + json.dumps(result, separators=(",", ":")), flush=True)
