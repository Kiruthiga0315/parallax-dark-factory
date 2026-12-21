import json
import os
from urllib.error import HTTPError
from urllib.request import Request, urlopen

BASE = os.environ["BASE_URL"].rstrip("/")
sequence = 0


def call(path, status=200, body=None, token="ops", key=None, error=None, raw=False):
    global sequence
    sequence += 1
    req = Request(
        BASE + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json",
                 "Idempotency-Key": key or f"stage3-customer-{sequence}"},
    )
    try:
        response = urlopen(req, timeout=10)
    except HTTPError as failure:
        response = failure
    with response:
        payload = response.read()
        assert response.status == status, (path, status, response.status, payload)
    result = json.loads(payload) if payload else None
    if error:
        assert result["error"]["code"] == error, (path, result)
    return payload if raw else result


def reset(*names):
    call("/_test/reset", 204, dict(
        teams=[dict(team_id="t", token="team"), dict(team_id="u", token="other")],
        deployments=[dict(deployment_id=name, team_id="u" if name == "d2" else "t",
                          criticality=3, windows=list(range(7))) for name in names],
        feed_token="feed", scanner_token="scan", ops_token="ops"))


def pkg(name, version="1.0.0", ecosystem="wren"):
    return dict(package=name, version=version, ecosystem=ecosystem)


def bounds(introduced=None, fixed=None):
    return dict(introduced=introduced, fixed=fixed)


def requires(name, introduced=None, fixed=None):
    return dict(package=name, range=bounds(introduced, fixed))


def release(name, version="1.0.0", dependencies=None, ecosystem="wren"):
    entry = dict(**pkg(name, version, ecosystem), day=0)
    body = entry if dependencies is None else dict(entry, requires=dependencies)
    assert call("/releases", 201, body, "feed") == {
        "release": dict(entry, requires=dependencies or [])}


def scan(name, day, packages):
    return call(f"/deployments/{name}/scans", 200, dict(day=day, packages=packages), "scan")


def advisory(aid, name, day, fixed, ecosystem="wren"):
    return call("/advisories", 201, dict(advisory_id=aid, ecosystem=ecosystem,
                package=name, ranges=[bounds(fixed=fixed)], severity=90,
                likelihood=500, day=day), "feed")


def exposures(query="", token="ops"):
    return call("/exposures" + query, token=token)["exposures"]


def summary(day, count, overdue, exploited, risk):
    expected = dict(day=day, open_exposures=count, overdue=overdue,
                    exploited_open=exploited, risk=risk)
    actual = call("/summary?as_of=" + str(day))
    assert actual == expected, (actual, expected)


reset("d1", "d2", "unused")
release("api", dependencies=[requires("bridge"), requires("libz")])
release("api", "2.0.0")
release("worker", dependencies=[requires("bridge")])
release("bridge", dependencies=[requires("libz", "1.1.0-rc.2", "2.0.0")])
release("left", dependencies=[requires("right")])
release("right", dependencies=[requires("left")])
release("many", dependencies=[requires(f"future-{n}") for n in range(10)])
release("libz", ecosystem="plain")
release("libz")
release("libz", "1.0.1")
release("libz", "2.0.0")
for dependencies in (
    [requires("invalid")], [requires("missing"), requires("missing")],
    [requires(f"future-{n}") for n in range(11)], {"package": "missing"},
    [requires("missing", "1.0.0", "1.0.0-rc.2")],
):
    call("/releases", 422, dict(**pkg("invalid"), day=0, requires=dependencies),
         "feed", error="validation_failed")
print("PASS S3-002–009 release contract and validation", flush=True)

initial = [pkg(name) for name in ("api", "bridge", "libz", "worker", "left", "right")]
initial += [pkg("libz", ecosystem="plain")]
scan("d1", 1, initial)
scan("d2", 1, [pkg("libz")])
advisory("A", "libz", 1, "2.0.0")
advisory("B", "libz", 1, "2.0.0", "plain")
advisory("C", "left", 1, "2.0.0")
rows = exposures()
assert [(r["deployment_id"], r["advisory_id"], r["via"]) for r in rows] == [
    ("d1", "A", ["api", "worker"]), ("d1", "B", ["libz"]),
    ("d1", "C", []), ("d2", "A", ["libz"])], rows
print("PASS S3-003, S3-010–016 ancestry, diamond, cycle and ecosystem isolation", flush=True)

call("/deployments/d1/changes", 200, dict(day=4, criticality=5, windows=[4]))
call("/advisories/A/exploited", 200, dict(day=5), "feed")
scan("d1", 8, [pkg("api", "2.0.0"), pkg("libz", "1.0.1")])
scan("d1", 8, [pkg("api", "2.0.0"), pkg("libz", "1.0.1"), pkg("bridge")])
scan("d2", 9, [pkg("libz", "2.0.0")])
scan("d1", 10, [pkg("libz", "2.0.0")])
assert not exposures() and not exposures("?as_of=10") and not exposures("?as_of=0")
assert [(r["version"], r["via"], r["overdue"], r["exploited"]) for r in
        exposures("?as_of=8&deployment_id=d1")] == [("1.0.1", ["bridge"], False, True)]
assert [(r["overdue"], r["exploited"]) for r in exposures("?as_of=9")] == [(True, True)]
assert [(r["overdue"], r["exploited"]) for r in
        exposures("?as_of=4&deployment_id=d1&ecosystem=wren&limit=1")] == [(False, False)]
assert exposures("?as_of=5&deployment_id=d1&limit=1")[0]["exploited"] is True
page = call("/exposures?as_of=1&ecosystem=wren&limit=1&after=d1%2FA")
assert [(r["deployment_id"], r["advisory_id"]) for r in page["exposures"]] == [("d1", "C")]
assert page["has_more"] is True
assert {r["deployment_id"] for r in exposures("?as_of=1", "other")} == {"d2"}
for path in ("/exposures", "/summary", "/deployments/d1"):
    for invalid in ("-1", "11", "0.5", ""):
        call(f"{path}?as_of={invalid}", 422, error="validation_failed")
for query in ("limit=0&after=invalid&as_of=11", "after=invalid&as_of=11"):
    call("/exposures?" + query, 422, error="validation_failed")
summary(0, 0, 0, 0, 0)
summary(1, 4, 0, 0, 1080)
summary(4, 4, 0, 0, 1620)
summary(5, 4, 0, 2, 8100)
summary(8, 2, 0, 2, 7200)
summary(9, 1, 1, 1, 22500)
summary(10, 0, 0, 0, 0)
for day, criticality, windows, scan_day, packages in (
    (0, 3, list(range(7)), None, []),
    (1, 3, list(range(7)), 1, initial),
    (4, 5, [4], 1, initial),
    (8, 5, [4], 8, [pkg("api", "2.0.0"), pkg("libz", "1.0.1"), pkg("bridge")]),
):
    data = call(f"/deployments/d1?as_of={day}")["deployment"]
    assert (data["criticality"], data["windows"], data["last_scan_day"], data["packages"]) == (
        criticality, windows, scan_day,
        sorted(packages, key=lambda p: (p["ecosystem"], p["package"]))), data
print("PASS S3-021–032 historical exposure, deployment, filters and risk boundaries", flush=True)

reset("d1")
for client in ("api", "worker"):
    release(client, dependencies=[requires("libz", fixed="1.1.0")])
release("api", "2.0.0", [requires("libz", "1.1.0")])
release("worker", "2.0.0", [requires("libz", "1.1.0", "2.0.0")])
for version in ("1.0.0", "1.1.0", "2.0.0"):
    release("libz", version)
scan("d1", 1, [pkg("api"), pkg("worker"), pkg("libz")])
advisory("joint", "libz", 1, "1.1.0")
small = call("/plans", 201, dict(day=2, slots=2))["plan"]["upgrades"]
assert small == [], small
large = call("/plans", 201, dict(day=3, slots=3))["plan"]["upgrades"]
target = [pkg("api", "2.0.0"), pkg("libz", "1.1.0"), pkg("worker", "2.0.0")]
assert sorted(large, key=lambda x: x["package"]) == [
    dict(p, deployment_id="d1") for p in target], large
assert exposures()[0]["via"] == ["api", "worker"]
scan("d1", 3, target)
assert not exposures() and len(exposures("?as_of=2")) == 1
print("PASS S3-011, S3-017–020 joint plan, slot cap, reported application", flush=True)
