import base64
import json
import os
from urllib.error import HTTPError
from urllib.request import Request, urlopen

BASE = os.environ["BASE_URL"].rstrip("/")
RELEASE = dict(ecosystem="heron", package="legacy-lib", version="2.0rc1", day=0)
SCAN = dict(day=4, packages=[{k: v for k, v in RELEASE.items() if k != "day"}])


def call(path, status, body=None, token="ops", key="customer-migration"):
    request = Request(BASE + path, json.dumps(body).encode() if body is not None else None,
                      {"Content-Type": "application/json", "Authorization": "Bearer " + token,
                       "Idempotency-Key": key})
    try:
        response = urlopen(request, timeout=10)
    except HTTPError as failure:
        response = failure
    with response:
        raw = response.read()
        assert response.status == status, (path, status, response.status, raw)
        return raw


def invalid_history(path):
    response = json.loads(call(path + "?as_of=3", 422))
    assert response["error"]["code"] == "validation_failed", (path, response)


call("/_test/import", 204, LEGACY_FIXTURE["export"])
for path in ("/summary", "/deployments/legacy", "/exposures"):
    invalid_history(path)
summary = json.loads(call("/summary?as_of=4", 200))
assert summary == dict(day=4, open_exposures=0, overdue=0, exploited_open=0, risk=0), summary
deployment = json.loads(call("/deployments/legacy?as_of=4", 200))["deployment"]
assert deployment["last_scan_day"] == 4 and deployment["packages"] == SCAN["packages"], deployment
assert call("/releases", 201, RELEASE, "feed", "legacy-release") == base64.b64decode(
    LEGACY_FIXTURE["release"])
assert call("/deployments/legacy/scans", 200, SCAN, "scan", "legacy-scan") == base64.b64decode(
    LEGACY_FIXTURE["scan"])
published = dict(advisory_id="legacy-a", ecosystem="heron", package="legacy-lib", day=5,
                 severity=90, likelihood=10, ranges=[dict(introduced=None, fixed="2.0")])
call("/advisories", 201, published, "feed")
assert json.loads(call("/exposures?as_of=4", 200))["exposures"] == []
opened, = json.loads(call("/exposures?as_of=5", 200))["exposures"]
assert (opened["ecosystem"], opened["version"], opened["via"]) == ("heron", "2.0rc1", ["legacy-lib"]), opened
print("PASS S3-033–038 service export, byte-exact replays, empty migrated dependencies, "
      "ecosystem, continuation and historical lower bound", flush=True)
