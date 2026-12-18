"""Independent Stage 1 contract checks and one-response fault controls."""
import json
import os
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def call(path, token=None, body=None, key=None):
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    if key:
        headers["Idempotency-Key"] = key
    data = None if body is None else json.dumps(body).encode()
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = Request(os.environ["BASE_URL"].rstrip("/") + path, data=data, headers=headers)
    try:
        response = urlopen(request, timeout=10 if path.startswith("/_test/") else 1)
    except HTTPError as error:
        response = error
    with response:
        raw = response.read()
        return response.status, json.loads(raw) if raw else None


def expect(label, observed, expected, fault):
    if fault and fault[0] == label:
        observed = fault[1]
    assert observed == expected, f"{label}: expected {expected!r}, observed {observed!r}"


def scenario(fault=None):
    def check(label, observed, expected):
        expect(label, observed, expected, fault)

    reset = {
        "teams": [{"team_id": "a", "token": "team-a"}, {"team_id": "b", "token": "team-b"}],
        "deployments": [{"deployment_id": "d", "team_id": "a", "criticality": 5, "windows": [0]}],
        "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops",
    }
    check("§4 reset", call("/_test/reset", body=reset), (204, None))
    release = {"day": 0, "package": "pkg", "version": "999999999.9.0"}
    candidate = {**release, "version": "999999999.10.0"}
    for key, body in (("old", release), ("new", candidate)):
        check("§6 release", call("/releases", "feed", body, key), (201, {"release": body}))
    advisory = {
        "day": 0, "advisory_id": "A", "package": "pkg", "severity": 90,
        "likelihood": 1000, "ranges": [{"introduced": None, "fixed": candidate["version"]}],
    }
    check("§7 advisory", call("/advisories", "feed", advisory, "advisory")[0], 201)
    scan = {"day": 0, "packages": [{"package": "pkg", "version": release["version"]}]}
    check("§8 scan", call("/deployments/d/scans", "scanner", scan, "scan")[0], 200)
    status, error = call("/exposures?deployment_id=d", "team-b")
    check("§5 tenant isolation", (status, error.get("error", {}).get("code")), (404, "not_found"))
    plan_body = {"day": 7, "slots": 1000}
    expected_plan = (201, {"plan": {**plan_body, "upgrades": [
        {"deployment_id": "d", "package": "pkg", "version": candidate["version"]},
    ]}})
    with ThreadPoolExecutor(max_workers=12) as pool:
        replies = list(pool.map(lambda _: call("/plans", "ops", plan_body, "plan"), range(12)))
    for reply in replies:
        check("§3/§10/§12 concurrent plan", reply, expected_plan)
    status, deployment = call("/deployments/d", "team-a")
    check("§1/§10 plan preserves scan", (status, deployment["deployment"]["packages"]), (200, scan["packages"]))
    check("§11 due day boundary", call("/summary", "ops"), (200, {
        "day": 7, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 450,
    }))
    invalid = call("/deployments/d/changes", "ops", {"day": 100, "windows": [0], "extra": True}, "invalid")
    check("§4 extra field", (invalid[0], invalid[1].get("error", {}).get("code")), (422, "validation_failed"))
    check("§8 empty scan", call("/deployments/d/scans", "scanner", {"day": 8, "packages": []}, "empty")[0], 200)
    check("§9 exposure closes", call("/exposures", "ops"), (200, {"exposures": [], "has_more": False}))
    check("§8 rescan", call("/deployments/d/scans", "scanner", {**scan, "day": 9}, "reopen")[0], 200)
    status, reopened = call("/exposures", "ops")
    check("§9 exposure reopens", (status, [entry["opened_day"] for entry in reopened["exposures"]]), (200, [9]))
    status, document = call("/_test/export")
    check("§13 export", status, 200)
    check("§4 reset", call("/_test/reset", body=reset), (204, None))
    check("§13 import", call("/_test/import", body=document), (204, None))
    check("§13 restored replay", call("/plans", "ops", plan_body, "plan"), expected_plan)


def main():
    scenario()
    print("PASS unmodified contract scenario")
    faults = {
        "§5 tenant isolation": (200, None),
        "§3/§10/§12 concurrent plan": (201, {"plan": {"day": 7, "slots": 1000, "upgrades": []}}),
        "§1/§10 plan preserves scan": (200, [{"package": "pkg", "version": "999999999.10.0"}]),
        "§11 due day boundary": (200, {"day": 7, "open_exposures": 1, "overdue": 1, "exploited_open": 0, "risk": 2250}),
        "§4 extra field": (200, None),
        "§9 exposure closes": (200, {"exposures": [{"advisory_id": "A"}], "has_more": False}),
        "§13 restored replay": (409, {"error": {"code": "stale_time"}}),
    }
    for label, response in faults.items():
        try:
            scenario((label, response))
        except AssertionError as error:
            if not str(error).startswith(label + ":"):
                raise
            print("CAUGHT", error)
        else:
            raise AssertionError("UNCAUGHT " + label)
    print(f"PASS seeded={len(faults)} caught_by_breaker={len(faults)} equivalent=0 uncaught=0")


if __name__ == "__main__":
    main()
