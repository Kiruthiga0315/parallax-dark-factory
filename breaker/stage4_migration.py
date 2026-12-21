"""Scoped migration replay: run with CAPTURE=True on Stage 3, then FIXTURE on Stage 4."""
import base64
import json
import os
from urllib.error import HTTPError
from urllib.request import Request, urlopen

RELEASE = {"package": "lib", "version": "1.0.0", "day": 0}
SCAN = {"day": 2, "packages": [{"package": "lib", "version": "1.0.0"}]}


def call(path, expected=200, token="ops", body=None, key=None):
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json",
               "Idempotency-Key": key or path}
    data = None if body is None else json.dumps(body).encode()
    try:
        response = urlopen(Request(os.environ["BASE_URL"].rstrip("/") + path, data, headers), timeout=10)
    except HTTPError as error:
        response = error
    with response:
        raw = response.read()
        assert response.status == expected, (path, expected, response.status, raw)
        return raw


def capture():
    call("/_test/reset", 204, body={
        "teams": [{"team_id": "t", "token": "team"}],
        "deployments": [{"deployment_id": "d", "team_id": "t", "criticality": 3, "windows": [0]}],
        "ops_token": "ops", "scanner_token": "scan", "feed_token": "feed",
    })
    release = call("/releases", 201, "feed", RELEASE)
    call("/advisories", 201, "feed", {
        "day": 0, "advisory_id": "A", "package": "lib", "severity": 90, "likelihood": 0,
        "ranges": [{"introduced": None, "fixed": None}],
    })
    scan = call("/deployments/d/scans", 200, "scan", SCAN)
    call("/plans", 201, body={"day": 10, "slots": 0})
    document = json.loads(call("/_test/export"))
    replies = [base64.b64encode(payload).decode("ascii") for payload in (release, scan)]
    print("LEGACY " + json.dumps({"document": document, "responses": replies}, separators=(",", ":")))


def check(fixture):
    call("/_test/import", 204, body=fixture["document"])
    release = call("/releases", 201, "feed", RELEASE)
    scan = call("/deployments/d/scans", 200, "scan", SCAN)
    for expected, observed in zip(fixture["responses"], (release, scan), strict=True):
        assert base64.b64decode(expected) == observed, "Legacy replay bytes diverged"
    advisory = json.loads(call("/advisories/A"))["advisory"]
    assert advisory["amended_day"] is None and advisory["withdrawn_day"] is None, advisory
    visible = json.loads(call("/exposures?as_of=2&known=10"))["exposures"]
    assert len(visible) == 1 and visible[0]["accepted_until"] is None, visible
    bad_time = json.loads(call("/exposures?as_of=2&known=9", 422))
    assert bad_time["error"]["code"] == "validation_failed", bad_time
    forbidden = json.loads(call("/deployments/d/scans", 409, "scan",
                                {"day": 9, "packages": []}, "before-floor"))
    assert forbidden["error"]["code"] == "stale_time", forbidden
    call("/plans", 201, body={"day": 11, "slots": 0}, key="continued")
    call("/deployments/d/scans", 200, "scan", {"day": 10, "packages": []}, "at-floor")
    assert json.loads(call("/summary?as_of=10"))["open_exposures"] == 0
    assert json.loads(call("/summary?as_of=10&known=10"))["open_exposures"] == 1
    print("PASS genuine Stage 3 export, byte-identical replay, imported scan and knowledge floors")


if __name__ == "__main__":
    if globals().get("CAPTURE"):
        capture()
    else:
        check(FIXTURE)
