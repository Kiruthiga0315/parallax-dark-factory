"""Builder checks, runnable with BASE_URL or through local.py."""
import json
import os
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError
from urllib.request import Request, urlopen

BASE_URL = os.environ["BASE_URL"].rstrip("/")
RESET = {
    "teams": [{"team_id": "t", "token": "team"}, {"team_id": "u", "token": "other"}],
    "deployments": [
        {"deployment_id": "d", "team_id": "t", "criticality": 3, "windows": [0, 4]},
        {"deployment_id": "e", "team_id": "u", "criticality": 4, "windows": [0]},
    ],
    "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops",
}


def call(path, expected=200, token=None, body=None, key=None):
    headers = {}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if key is not None:
        headers["Idempotency-Key"] = key
    data = None if body is None else json.dumps(body).encode()
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = Request(BASE_URL + path, data=data, headers=headers)
    try:
        response = urlopen(req, timeout=10)
    except HTTPError as error:
        response = error
    with response:
        raw = response.read()
        result = json.loads(raw) if raw else None
        assert response.status == expected, (path, expected, response.status, result)
        return result


def code(result, expected):
    assert result["error"]["code"] == expected, result


def scenario():
    call("/health")
    call("/_test/reset", 204, body=RESET)
    code(call("/deployments/missing/scans", 401, body=[]), "unauthenticated")
    code(call("/deployments/missing/scans", 403, "team", []), "forbidden")
    code(call("/deployments/missing/scans", 404, "scanner", []), "not_found")
    code(call("/deployments/e", 404, "team"), "not_found")
    old = {"day": 0, "package": "lib", "version": "1.9.0"}
    assert call("/releases", 201, "feed", old, "old") == {"release": old}
    new = {"day": 0, "package": "lib", "version": "1.10.0"}
    with ThreadPoolExecutor(max_workers=50) as pool:
        replies = list(pool.map(lambda _: call("/releases", 201, "feed", new, "new"), range(50)))
    assert all(reply == {"release": new} for reply in replies)
    invalid_release = {"day": 0, "package": "lib", "version": "1.010.0"}
    code(call("/releases", 422, "feed", invalid_release, "valid-next"), "validation_failed")
    replacement = {"day": 0, "package": "lib", "version": "1.8.0"}
    assert call("/releases", 201, "feed", replacement, "valid-next") == {"release": replacement}
    scan = {"day": 2, "packages": [{"package": "lib", "version": "1.9.0"}]}
    call("/deployments/d/scans", 200, "scanner", scan, "scan")
    publication = {
        "advisory_id": "A", "package": "lib", "ranges": [{"introduced": None, "fixed": "1.10.0"}],
        "severity": 90, "likelihood": 200, "day": 3,
    }
    call("/advisories", 201, "feed", publication, "pub")
    call("/advisories", 201, "feed", {**publication, "advisory_id": "B"}, "pub2")
    view = call("/exposures?limit=1", token="team")
    assert view == {"exposures": [{
        "deployment_id": "d", "advisory_id": "A", "package": "lib", "version": "1.9.0",
        "opened_day": 3, "fix_by": 10, "exploited": False, "overdue": False,
    }], "has_more": True}, view
    tail = call("/exposures?after=d%2FA&limit=1", token="team")
    assert [e["advisory_id"] for e in tail["exposures"]] == ["B"] and not tail["has_more"], tail
    code(call("/exposures?deployment_id=e&limit=invalid", 404, "team"), "not_found")
    call("/deployments/d/scans", 200, "scanner", {
        "day": 4, "packages": [{"package": "lib", "version": "1.8.0"}],
    }, "affected")
    response = call("/plans", 201, "ops", {"day": 4, "slots": 2}, "plan")
    assert response["plan"]["upgrades"] == [{"deployment_id": "d", "package": "lib", "version": "1.10.0"}]
    assert call("/deployments/d", token="ops")["deployment"]["packages"][0]["version"] == "1.8.0"
    call("/advisories/A/exploited", 200, "feed", {"day": 7}, "exploit")
    call("/deployments/d/changes", 200, "ops", {"day": 10, "criticality": 5}, "change")
    assert call("/summary", token="ops") == {
        "day": 10, "open_exposures": 2, "overdue": 0, "exploited_open": 1, "risk": 4950,
    }
    refusal_body = {"day": 11, "packages": [{"package": "lib", "version": "2.0.0"}]}
    rejected = call("/deployments/d/scans", 409, "scanner", refusal_body, "refused")
    code(rejected, "unknown_release")
    call("/releases", 201, "feed", {"day": 11, "package": "lib", "version": "2.0.0"}, "newest")
    assert call("/summary", token="ops") == {
        "day": 11, "open_exposures": 2, "overdue": 2, "exploited_open": 1, "risk": 24750,
    }
    assert call("/deployments/d/scans", 409, "scanner", refusal_body, "refused") == rejected
    call("/tokens", 200, "ops", {"day": 11, "role": "feed", "token": "feed-v2"}, "rotate")
    code(call("/releases", 401, "feed", old, "old"), "unauthenticated")
    assert call("/releases", 201, "feed-v2", old, "old") == {"release": old}
    code(call("/releases", 409, "feed-v2", new, "old"), "idempotency_key_reuse")
    code(call("/plans", 409, "ops", {"day": 4, "slots": 2}, "different"), "stale_time")
    snapshot = call("/_test/export")
    code(call("/_test/import", 422, body={**snapshot, "sha256": "0" * 64}), "validation_failed")
    assert call("/_test/export") == snapshot
    call("/_test/reset", 204, body=RESET)
    call("/_test/import", 204, body=snapshot)
    assert call("/_test/export") == snapshot
    assert call("/plans", 201, "ops", {"day": 4, "slots": 2}, "plan") == response
    call("/deployments/d/scans", 200, "scanner", {"day": 12, "packages": []}, "close")
    assert call("/summary", token="ops")["open_exposures"] == 0
    call("/deployments/d/scans", 200, "scanner", {**scan, "day": 12}, "reopen")
    assert call("/exposures?limit=1", token="ops")["exposures"][0]["fix_by"] == 19
    enormous = 10**32
    call("/plans", 201, "ops", {"day": enormous, "slots": 0}, "exact-day")
    assert call("/summary", token="ops")["day"] == enormous
    assert call("/summary", token="ops")["overdue"] == 2
    print("PASS: authorization, concurrent retries, numeric versions, scans, exposures, plans, risk, rotation, state transfer, exact days")


if __name__ == "__main__":
    scenario()
