"""Independent Stage 3 API probes. Run against a disposable BASE_URL."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def call(path, expected=200, token="ops", body=None, key=None):
    headers = {"Authorization": "Bearer " + token}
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
        result = json.loads(raw) if raw else None
        assert response.status == expected, (path, expected, response.status, result)
        if expected == 422:
            eq(path, "validation_failed", result["error"]["code"])
        return result


def eq(clause, expected, observed):
    assert observed == expected, f"{clause}: expected {expected!r}, observed {observed!r}"


def reset():
    call("/_test/reset", 204, body={
        "teams": [{"team_id": "t", "token": "team"}],
        "deployments": [{"deployment_id": "d", "team_id": "t", "criticality": 3,
                         "windows": list(range(7))}],
        "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
    })


def requirement(package, start=None, end=None):
    return {"package": package, "range": {"introduced": start, "fixed": end}}


def release(package, version, requires=(), expected=201, key=None):
    return call("/releases", expected, "feed", {
        "ecosystem": "wren", "package": package, "version": version, "day": 0,
        "requires": list(requires),
    }, key or f"{package}/{version}")


def scan(day, pairs, key):
    return call("/deployments/d/scans", token="scan", body={
        "day": day, "packages": [{"ecosystem": "wren", "package": name, "version": version}
                                 for name, version in pairs],
    }, key=key)


def advisory(day, package="lib", identifier="A"):
    return call("/advisories", 201, "feed", {
        "day": day, "advisory_id": identifier, "package": package, "ecosystem": "wren",
        "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 90, "likelihood": 0,
    }, identifier)


def plan(day, slots, expected=201):
    return call("/plans", expected, body={"day": day, "slots": slots}, key=f"plan-{day}-{slots}")


def dependency_plans():
    reset()
    release("lib", "1.0.0")
    release("lib", "2.0.0", [requirement("absent")])
    release("lib", "3.0.0", [requirement("helper", "2.0.0")])
    release("helper", "1.0.0")
    release("helper", "2.0.0")
    release("client", "1.0.0", [requirement("lib", end="2.0.0")])
    release("client", "2.0.0", [requirement("lib", "3.0.0")])
    scan(0, [("lib", "1.0.0"), ("helper", "1.0.0"), ("client", "1.0.0")], "initial")
    advisory(0)
    eq("S3-017/018 insufficient slots", [], plan(0, 2)["plan"]["upgrades"])
    upgrades = plan(1, 3)["plan"]["upgrades"]
    expected = {"client": "2.0.0", "helper": "2.0.0", "lib": "3.0.0"}
    eq("S3-019 joint closing set", expected, {r["package"]: r["version"] for r in upgrades})
    eq("S3-020 one upgrade per installed package", 3, len(upgrades))
    eq("S3-020 plan leaves scan record intact", 0,
       call("/deployments/d")["deployment"]["last_scan_day"])
    scan(1, sorted(expected.items()), "apply")
    eq("S3-020 applied joint set closes exposure", [], call("/exposures")["exposures"])
    print("PASS dependency plans with missing, outgoing and incoming constraints")


def historical_boundaries():
    reset()
    ten = [requirement(f"p{i}") for i in range(10)]
    eq("S3-002 maximum requirements", ten, release("many", "1.0.0", ten)["release"]["requires"])
    release("oversized", "1.0.0", [*ten, requirement("extra")], 422)
    call("/releases", 422, "feed", {"day": 0, "package": "bad", "version": "1.0.0",
                                  "requires": {"package": "wrong"}}, "bad")
    with ThreadPoolExecutor(max_workers=12) as pool:
        replies = list(pool.map(lambda _: release("lib", "1.0.0"), range(24)))
    eq("S3-001 concurrent completed retries", [replies[0]] * 24, replies)
    release("lib", "1.5.0")
    release("app", "1.0.0", [requirement("lib", "2.0.0")])
    release("app", "2.0.0")
    advisory(0)
    advisory(0, identifier="B")
    scan(1, [("app", "1.0.0"), ("lib", "1.0.0")], "first")
    call("/advisories/A/exploited", token="feed", body={"day": 2}, key="flag")
    scan(3, [], "empty")
    scan(3, [("app", "2.0.0"), ("lib", "1.5.0")], "last")
    call("/deployments/d/changes", token="ops", body={"day": 3, "criticality": 5, "windows": [3]},
         key="metadata")
    far = 10**70
    plan(far, 1001, 422)
    plan(far, 1000)
    for value in ("", "-1", "%2B1", "1.0", "1e0", "%EF%BC%91", str(far+1), "1&as_of=2"):
        for endpoint in ("/summary", "/exposures", "/deployments/d"):
            call(f"{endpoint}?as_of={value}", 422)
    for query in ("limit=0", "after=broken"):
        expected = call(f"/exposures?{query}", 422)
        eq("S3-022 validation precedence", expected, call(f"/exposures?{query}&as_of=bad", 422))
    eq("S3-030 no initial scan", None, call("/deployments/d?as_of=0")["deployment"]["last_scan_day"])
    eq("S3-021 upper day bound", call("/summary"), call(f"/summary?as_of={far}"))
    first = call("/exposures?as_of=1&ecosystem=wren&limit=1", token="team")
    eq("S3-029 first page has a successor", True, first["has_more"])
    original = first["exposures"][0]
    eq("S3-024 failed ranges still form ancestry", ("1.0.0", ["app"]),
       (original["version"], original["via"]))
    eq("S3-025 pre-flag exposure", False, original["exploited"])
    flagged = call("/exposures?as_of=2")["exposures"][0]
    eq("S3-025 flag day is inclusive", True, flagged["exploited"])
    tail = call("/exposures?as_of=3&ecosystem=wren&limit=1&after=d%2FA")["exposures"]
    eq("S3-023/024/029 last scan changes version and ancestry", [("B", "1.5.0", ["lib"], 3)],
       [(row["advisory_id"], row["version"], row["via"], row["opened_day"]) for row in tail])
    eq("S3-028 historical risk", 2970, call("/summary?as_of=2")["risk"])
    eq("S3-031 metadata does not leak backwards", (3, list(range(7))),
       tuple(call("/deployments/d?as_of=2")["deployment"][k] for k in ("criticality", "windows")))
    eq("S3-032 last scan of day", 3, call("/deployments/d?as_of=3")["deployment"]["last_scan_day"])
    for day, overdue in ((10, False), (11, True)):
        eq("S3-026 strict due day", overdue, call(f"/exposures?as_of={day}")["exposures"][0]["overdue"])
    print("PASS historical boundaries, ordered same-day writes, exact days, query precedence, concurrency")


if __name__ == "__main__":
    dependency_plans()
    historical_boundaries()
