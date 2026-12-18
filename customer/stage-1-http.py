import json, os
from urllib.request import Request, urlopen
from urllib.error import HTTPError

base = os.environ["BASE_URL"].rstrip("/")
sequence = 0

def call(method, path, status, token=None, body=None, key=None, code=None):
    global sequence
    sequence += 1
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if method == "POST" and not path.startswith("/_test/"):
        headers["Idempotency-Key"] = key or f"customer-{sequence}"
    request = Request(base + path, json.dumps(body).encode() if body is not None else None, headers, method=method)
    try:
        response = urlopen(request, timeout=10)
    except HTTPError as failure:
        response = failure
    with response:
        raw = response.read()
        print(f"{method} {path} -> {response.status}", flush=True)
        assert response.status == status, (method, path, status, response.status, raw)
    data = json.loads(raw) if raw and path != "/health" else None
    if code:
        assert data["error"]["code"] == code and isinstance(data["error"]["message"], str), data
    return data

reset = dict(teams=[dict(team_id="blue", token="blue"), dict(team_id="green", token="green")],
             deployments=[dict(deployment_id="d1", team_id="blue", criticality=3, windows=[3]),
                          dict(deployment_id="d2", team_id="green", criticality=2, windows=[4])],
             feed_token="feed", scanner_token="scanner", ops_token="ops")
call("GET", "/health", 200)
call("POST", "/_test/reset", 204, body=reset)
assert call("GET", "/deployments/d1", 200, "blue")["deployment"]["last_scan_day"] is None
call("GET", "/deployments/d1", 401, code="unauthenticated")
call("GET", "/deployments/d1", 403, "feed", code="forbidden")
call("GET", "/deployments/d2", 404, "blue", code="not_found")
assert call("GET", "/exposures", 200, "blue") == {"exposures": [], "has_more": False}

def release(version, day=0):
    return dict(package="libz", version=version, day=day)

first = call("POST", "/releases", 201, "feed", release("1.9.0"), "first")
assert first == {"release": release("1.9.0")}
call("POST", "/releases", 201, "feed", release("1.10.0"))
call("POST", "/releases", 422, "feed", release("01.9.0", 50), code="validation_failed")
scan = dict(day=1, packages=[dict(package="libz", version="1.9.0")])
for deployment in ("d1", "d2"):
    call("POST", f"/deployments/{deployment}/scans", 200, "scanner", scan)
advisory = dict(advisory_id="A", package="libz", ranges=[dict(introduced=None, fixed="1.10.0")],
                severity=90, likelihood=100, day=2)
call("POST", "/advisories", 201, "feed", advisory)
page = call("GET", "/exposures?limit=1", 200, "ops")
assert page == {"has_more": True, "exposures": [dict(deployment_id="d1", advisory_id="A",
    package="libz", version="1.9.0", opened_day=2, fix_by=9, exploited=False, overdue=False)]}, page
assert [e["deployment_id"] for e in call("GET", "/exposures?after=d1%2FA", 200, "ops")["exposures"]] == ["d2"]
assert call("GET", "/exposures", 200, "blue") == {**page, "has_more": False}
assert call("POST", "/advisories/A/exploited", 200, "feed", {"day": 3})["advisory"]["exploited_day"] == 3
assert call("GET", "/advisories/A", 200, "ops")["advisory"]["exploited_day"] == 3
plan = dict(day=3, slots=4)
assert call("POST", "/plans", 201, "ops", plan)["plan"] == {**plan, "upgrades": [
    dict(deployment_id="d1", package="libz", version="1.10.0")]}
assert call("GET", "/deployments/d1", 200, "blue")["deployment"]["packages"] == scan["packages"]
call("POST", "/deployments/d1/scans", 200, "scanner", dict(day=3, packages=[dict(package="libz", version="1.10.0")]))
assert call("GET", "/exposures", 200, "blue") == {"exposures": [], "has_more": False}
call("POST", "/deployments/d2/changes", 200, "ops", dict(day=10, criticality=5, windows=[3]))
assert call("GET", "/summary", 200, "ops") == dict(day=10, open_exposures=1, overdue=1, exploited_open=1, risk=22500)
call("POST", "/tokens", 200, "ops", dict(day=10, role="feed", token="feed-next"))
call("POST", "/releases", 401, "feed", release("1.9.0"), "first", "unauthenticated")
assert call("POST", "/releases", 201, "feed-next", release("1.9.0"), "first") == first
call("POST", "/releases", 409, "feed-next", release("1.10.0"), "first", "idempotency_key_reuse")
call("POST", "/releases", 409, "feed-next", release("1.11.0"), code="stale_time")
snapshot = call("GET", "/_test/export", 200)
call("POST", "/_test/reset", 204, body=reset)
call("POST", "/_test/import", 204, body=snapshot)
assert call("GET", "/summary", 200, "ops")["risk"] == 22500
assert call("POST", "/releases", 201, "feed-next", release("1.9.0"), "first") == first
print("PASS Stage 1 customer HTTP journeys")
