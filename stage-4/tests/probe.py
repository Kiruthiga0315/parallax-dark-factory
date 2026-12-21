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
    assert call("/releases", 201, "feed", old, "old") == {"release": {**old, "ecosystem": "plain", "requires": []}}
    new = {"day": 0, "package": "lib", "version": "1.10.0"}
    with ThreadPoolExecutor(max_workers=50) as pool:
        replies = list(pool.map(lambda _: call("/releases", 201, "feed", new, "new"), range(50)))
    assert all(reply == {"release": {**new, "ecosystem": "plain", "requires": []}} for reply in replies)
    invalid_release = {"day": 0, "package": "lib", "version": "1.010.0"}
    code(call("/releases", 422, "feed", invalid_release, "valid-next"), "validation_failed")
    replacement = {"day": 0, "package": "lib", "version": "1.8.0"}
    assert call("/releases", 201, "feed", replacement, "valid-next") == {
        "release": {**replacement, "ecosystem": "plain", "requires": []},
    }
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
        "deployment_id": "d", "advisory_id": "A", "ecosystem": "plain", "package": "lib", "version": "1.9.0",
        "opened_day": 3, "fix_by": 10, "exploited": False, "overdue": False, "via": ["lib"], "accepted_until": None,
    }], "has_more": True}, view
    tail = call("/exposures?after=d%2FA&limit=1", token="team")
    assert [e["advisory_id"] for e in tail["exposures"]] == ["B"] and not tail["has_more"], tail
    code(call("/exposures?deployment_id=e&limit=invalid", 404, "team"), "not_found")
    call("/deployments/d/scans", 200, "scanner", {
        "day": 4, "packages": [{"package": "lib", "version": "1.8.0"}],
    }, "affected")
    response = call("/plans", 201, "ops", {"day": 4, "slots": 2}, "plan")
    assert response["plan"]["upgrades"] == [{"deployment_id": "d", "ecosystem": "plain", "package": "lib", "version": "1.10.0"}]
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
    assert call("/releases", 201, "feed-v2", old, "old") == {
        "release": {**old, "ecosystem": "plain", "requires": []},
    }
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


def stage_two():
    fixture = {
        **RESET,
        "deployments": [{**dep, "windows": list(range(7))} for dep in RESET["deployments"]] + [
            {"deployment_id": "f", "team_id": "t", "criticality": 1, "windows": list(range(7))},
        ],
    }
    call("/_test/reset", 204, body=fixture)

    def release(name, version, expected=201):
        return call("/releases", expected, "feed", {
            "ecosystem": name, "package": "lib", "version": version, "day": 0,
        }, f"{name}/{version}")

    for version in ("1", "2.0", "2.1", "3.0"):
        release("heron", version)
    code(release("heron", "0!2.0.0", 409), "already_released")
    for version in ("1.0.0-a", "1.0.0-2", "1.0.0", "2.0.0"):
        release("wren", version)
    code(release("wren", "1.0.0+build.007", 409), "already_released")
    code(release("wren", "1.0.0-01", 422), "validation_failed")
    for version in ("1.0~rc01", "1.0", "1.0-1", "1.0+dfsg.1"):
        release("crane", version)
    code(release("crane", "0:01.00-00", 409), "already_released")
    code(release("crane", "1.0000000000", 422), "validation_failed")
    release("plain", "1.0.0")
    release("plain", "2.0.0")

    def publish(advisory, ecosystem, fixed, severity):
        return call("/advisories", 201, "feed", {
            "day": 0, "advisory_id": advisory, "ecosystem": ecosystem, "package": "lib",
            "severity": severity, "likelihood": 0, "ranges": [{"introduced": None, "fixed": fixed}],
        }, "publish-" + advisory)

    publish("H", "heron", "2", 90)
    publish("W", "wren", "1.0.0-2", 40)
    publish("C", "crane", "1.0", 60)
    publish("P", "plain", "2.0.0", 35)
    for dep in ("d", "e", "f"):
        installed = [
            {"ecosystem": "heron", "package": "lib", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "lib", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "lib", "version": "1.0.0-a+scan"},
            {"ecosystem": "crane", "package": "lib", "version": "01.00~rc1-00"},
        ]
        result = call(f"/deployments/{dep}/scans", 200, "scanner", {"day": 0, "packages": installed}, dep)
        assert [p["ecosystem"] for p in result["deployment"]["packages"]] == ["crane", "heron", "plain", "wren"]
    filtered = call("/exposures?ecosystem=heron", token="team")
    assert [(row["deployment_id"], row["version"]) for row in filtered["exposures"]] == [
        ("d", "1.0.0"), ("f", "1.0.0"),
    ], filtered
    code(call("/exposures?ecosystem=invalid", 422, "ops"), "validation_failed")
    freeze = {"day": 0, "deployment_id": "e", "from": 0, "until": 1}
    code(call("/freezes", 404, "team", freeze, "freeze"), "not_found")
    assert call("/freezes", 201, "other", freeze, "freeze") == {"freeze": freeze}
    yanked = call("/yanks", 200, "feed", {
        "ecosystem": "heron", "package": "lib", "version": "2", "day": 0,
    }, "yank")
    assert yanked["yank"]["version"] == "2.0"
    first = call("/plans", 201, "ops", {"day": 0, "slots": 1}, "plan-first")
    assert first["plan"]["upgrades"] == [
        {"deployment_id": dep, "ecosystem": "heron", "package": "lib", "version": "2.1"}
        for dep in ("d", "f")
    ], first
    scan = {"day": 1, "packages": [{"ecosystem": "heron", "package": "lib", "version": "2.0.0"}]}
    call("/deployments/d/scans", 200, "scanner", scan, "scanned-yank")
    assert not call("/exposures?deployment_id=d", token="ops")["exposures"]
    second = call("/plans", 201, "ops", {"day": 1, "slots": 1}, "plan-frozen-end")
    assert [r["deployment_id"] for r in second["plan"]["upgrades"]] == ["f"], second
    third = call("/plans", 201, "ops", {"day": 2, "slots": 2}, "plan-unfrozen")
    assert third["plan"]["upgrades"] == [
        {"deployment_id": "e", "ecosystem": "heron", "package": "lib", "version": "2.1"},
        {"deployment_id": "e", "ecosystem": "crane", "package": "lib", "version": "1.0"},
        {"deployment_id": "f", "ecosystem": "heron", "package": "lib", "version": "2.1"},
        {"deployment_id": "f", "ecosystem": "crane", "package": "lib", "version": "1.0"},
    ], third
    snapshot = call("/_test/export")
    call("/_test/reset", 204, body=RESET)
    call("/_test/import", 204, body=snapshot)
    assert call("/_test/export") == snapshot
    assert call("/plans", 201, "ops", {"day": 0, "slots": 1}, "plan-first") == first
    print("PASS: four ecosystems, equivalent versions, spelling preservation, shared slots, inclusive freezes, yanks, Stage 2 state transfer")


def legacy(snapshot):
    call("/_test/import", 204, body=snapshot)
    release = {"day": 0, "package": "lib", "version": "1.9.0"}
    assert call("/releases", 201, "feed-v2", release, "old") == {"release": release}
    plan = call("/plans", 201, "ops", {"day": 4, "slots": 2}, "plan")
    assert plan["plan"]["upgrades"] == [{"deployment_id": "d", "package": "lib", "version": "1.10.0"}]
    scan = {"day": 11, "packages": [{"package": "lib", "version": "2.0.0"}]}
    code(call("/deployments/d/scans", 409, "scanner", scan, "refused"), "unknown_release")
    assert call("/summary", token="ops")["day"] == 10**32
    assert call("/deployments/d", token="ops")["deployment"]["packages"] == [
        {"ecosystem": "plain", "package": "lib", "version": "1.9.0"},
    ]
    assert call("/exposures?ecosystem=plain", token="ops")["exposures"][0]["fix_by"] == 19
    print("PASS: real Stage 1 export imported and successful and refused legacy replays preserved")


def stage_three():
    call("/_test/reset", 204, body=RESET)

    def requirement(package, start=None, end=None):
        return {"package": package, "range": {"introduced": start, "fixed": end}}

    def release(package, version, requires=None, expected=201):
        body = {"ecosystem": "wren", "package": package, "version": version, "day": 0}
        if requires is not None:
            body["requires"] = requires
        response = call("/releases", expected, "feed", body, f"{package}/{version}")
        if expected == 201:
            assert response == {"release": {**body, "requires": requires or []}}
        return response

    code(release("self", "1.0.0", [requirement("self")], 422), "validation_failed")
    code(release("repeat", "1.0.0", [requirement("lib")] * 2, 422), "validation_failed")
    code(release("many", "1.0.0", [requirement(f"p{index}") for index in range(11)], 422), "validation_failed")
    code(release("bad-range", "1.0.0", [requirement("lib", "1.0.0+A", "1.0.0+B")], 422), "validation_failed")
    release("api", "1.0.0", [requirement("lib", end="1.1.0")])
    release("worker", "1.0.0", [requirement("lib", end="1.1.0")])
    release("api", "2.0.0", [requirement("lib", start="1.1.0")])
    release("worker", "2.0.0", [requirement("lib", "1.1.0", "2.0.0")])
    release("cycle-a", "1.0.0", [requirement("cycle-b")])
    release("cycle-b", "1.0.0", [requirement("cycle-a")])
    for version in ("1.0.0", "1.1.0", "2.0.0"):
        release("lib", version)

    def scan(day, versions, key):
        return call("/deployments/d/scans", 200, "scanner", {
            "day": day,
            "packages": [{"ecosystem": "wren", "package": package, "version": version}
                         for package, version in versions.items()],
        }, key)

    original = {package: "1.0.0" for package in ("api", "worker", "lib", "cycle-a", "cycle-b")}
    scan(1, {**original, "lib": "1.0.0+scan"}, "first")
    for identifier, package in (("A", "lib"), ("B", "cycle-a")):
        call("/advisories", 201, "feed", {
            "day": 1, "ecosystem": "wren", "advisory_id": identifier, "package": package,
            "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 90, "likelihood": 0,
        }, identifier)
    first = call("/exposures", token="ops")["exposures"]
    assert [(row["via"], row["version"]) for row in first] == [(["api", "worker"], "1.0.0+scan"), ([], "1.0.0")]
    assert call("/plans", 201, "ops", {"day": 4, "slots": 2}, "limited")["plan"]["upgrades"] == []
    plan = call("/plans", 201, "ops", {"day": 7, "slots": 3}, "joint")["plan"]["upgrades"]
    assert {item["package"]: item["version"] for item in plan} == {
        "api": "2.0.0", "worker": "2.0.0", "lib": "1.1.0",
    }
    assert call("/deployments/d", token="ops")["deployment"]["last_scan_day"] == 1
    scan(8, {**original, "api": "2.0.0", "worker": "2.0.0", "lib": "1.1.0"}, "fixed")
    call("/advisories/A/exploited", 200, "feed", {"day": 8}, "exploit")
    call("/deployments/d/changes", 200, "ops", {"day": 9, "criticality": 5, "windows": [1]}, "change")
    scan(9, {}, "empty")
    scan(9, {"lib": "1.0.0", "api": "2.0.0"}, "reopen")
    # Explicitly historical reads use the final state of day 9 after the clock advances.
    call("/plans", 201, "ops", {"day": 17, "slots": 0}, "advance")
    earlier = call("/exposures?as_of=7&ecosystem=wren&limit=1", token="team")
    assert earlier == {"exposures": [first[0]], "has_more": True}
    assert call("/exposures?as_of=8&after=d%2FA", token="ops")["exposures"][0]["advisory_id"] == "B"
    later = call("/exposures?as_of=9", token="ops")["exposures"]
    assert len(later) == 1 and later[0]["opened_day"] == 9 and later[0]["via"] == ["api"] and later[0]["exploited"]
    assert call("/summary?as_of=7", token="ops") == {
        "day": 7, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 540,
    }
    assert not call("/exposures?as_of=16", token="ops")["exposures"][0]["overdue"]
    assert call("/exposures?as_of=17", token="ops")["exposures"][0]["overdue"]
    initial = call("/deployments/d?as_of=0", token="ops")["deployment"]
    assert initial["last_scan_day"] is None and initial["packages"] == [] and initial["windows"] == [0, 4]
    latest = call("/deployments/d?as_of=9", token="ops")["deployment"]
    assert latest["last_scan_day"] == 9 and latest["criticality"] == 5 and latest["windows"] == [1]
    assert [entry["package"] for entry in latest["packages"]] == ["api", "lib"]
    for path in ("/summary?as_of=18", "/summary?as_of=-1", "/deployments/d?as_of=1&as_of=2",
                 "/exposures?limit=0&as_of=no", "/exposures?after=bad&as_of=no"):
        code(call(path, 422, "ops"), "validation_failed")
    snapshot = call("/_test/export")
    call("/_test/reset", 204, body=RESET)
    call("/_test/import", 204, body=snapshot)
    assert call("/_test/export") == snapshot
    assert call("/exposures?as_of=9", token="ops")["exposures"] == later
    print("PASS: requirement validation, simultaneous upgrades, dependency ancestry, historical days, history export")


def migrated_stage_two(snapshot):
    call("/_test/import", 204, body=snapshot)
    code(call("/summary?as_of=1", 422, "ops"), "validation_failed")
    assert call("/summary?as_of=2", token="ops")["day"] == 2
    assert call("/exposures?as_of=2&ecosystem=heron", token="ops")["exposures"][0]["via"] == ["lib"]
    release = {"ecosystem": "heron", "package": "lib", "version": "2.0", "day": 0}
    assert call("/releases", 201, "feed", release, "heron/2.0") == {"release": release}
    call("/deployments/d/changes", 200, "ops", {"day": 3, "criticality": 5}, "after-migration")
    assert call("/deployments/d?as_of=2", token="ops")["deployment"]["criticality"] == 3
    assert call("/deployments/d?as_of=3", token="ops")["deployment"]["criticality"] == 5
    print("PASS: real Stage 2 export imported with ecosystem, replay, historical floor and continued quarter")


def stage_four():
    call("/_test/reset", 204, body=RESET)
    open_range = [{"introduced": None, "fixed": "2.0.0"}]
    for text in ("1.0.0", "2.0.0"):
        call("/releases", 201, "feed", {"day": 0, "package": "lib", "version": text}, text)

    def scan(day, version, key, expected=200):
        return call("/deployments/d/scans", expected, "scanner", {
            "day": day, "packages": [{"package": "lib", "version": version}],
        }, key)

    def exposure(day, known=None):
        query = f"as_of={day}" if known is None else f"as_of={day}&known={known}"
        result = call("/exposures?" + query, token="team")["exposures"]
        return result[0] if result else None

    scan(1, "1.0.0", "first")
    record = call("/advisories", 201, "feed", {
        "day": 2, "advisory_id": "A", "package": "lib", "ranges": open_range,
        "severity": 80, "likelihood": 0,
    }, "pub")["advisory"]
    assert record["amended_day"] is None and record["withdrawn_day"] is None
    code(call("/advisories/A/exploited", 409, "feed", {"day": 2, "since": 1}, "pre"), "before_publication")
    acceptance = {"deployment_id": "d", "advisory_id": "A", "day": 3, "until": 9}
    expected = {"acceptance": {"deployment_id": "d", "advisory_id": "A", "from": 3, "until": 9}}
    assert call("/acceptances", 201, "team", acceptance, "accept") == expected
    code(call("/acceptances", 404, "other", acceptance, "foreign"), "not_found")
    code(call("/acceptances", 409, "team", {**acceptance, "advisory_id": "x"}, "not-open"), "not_exposed")
    call("/acceptances", 201, "ops", {**acceptance, "until": 15}, "overlap")
    assert call("/summary", token="ops")["risk"] == 0
    assert call("/plans", 201, "ops", {"day": 4, "slots": 1}, "accepted-plan")["plan"]["upgrades"] == []
    scan(4, "1.0.0", "later")
    edited = call("/advisories/A/amendments", 200, "feed", {"day": 5, "severity": 95}, "amend")
    assert edited["advisory"]["ranges"] == open_range and edited["advisory"]["amended_day"] == 5
    scan(7, "1.0.0", "latest")
    flagged = call("/advisories/A/exploited", 200, "feed", {"day": 8, "since": 2}, "flag")
    assert flagged["advisory"]["exploited_day"] == 2
    assert exposure(2, 2)["exploited"] is False and exposure(2)["exploited"] is True
    assert exposure(4)["fix_by"] == 32 and exposure(5)["fix_by"] == 9
    assert exposure(5)["accepted_until"] == 15
    assert call("/summary?as_of=2&known=2", token="ops")["risk"] == 240
    assert call("/summary?as_of=2", token="ops")["risk"] == 2400

    response = scan(3, "2.0.0", "late-close")["deployment"]
    assert response["last_scan_day"] == 7 and response["packages"][0]["version"] == "1.0.0"
    assert exposure(3) is None and exposure(3, 7)["opened_day"] == 2
    assert exposure(4, 7)["opened_day"] == 2 and exposure(4, 8)["opened_day"] == 4
    assert exposure(5)["fix_by"] == 11 and exposure(5)["accepted_until"] == 15
    assert call("/deployments/d?as_of=3", token="ops")["deployment"]["packages"][0]["version"] == "2.0.0"
    scan(4, "2.0.0", "late-same-day")
    scan(4, "1.0.0", "late-same-day-restore")
    assert exposure(4)["opened_day"] == 4
    assert call("/acceptances", 201, "team", acceptance, "accept") == expected
    assert call("/advisories/A/amendments", 200, "feed", {"day": 5, "severity": 95}, "amend") == edited

    day = 18
    plan = call("/plans", 201, "ops", {"day": day, "slots": 1}, "expired-plan")
    assert plan["plan"]["upgrades"][0]["version"] == "2.0.0"
    assert exposure(day)["overdue"] and exposure(day)["accepted_until"] is None
    assert call("/summary?as_of=15&known=18", token="ops") == {
        "day": 15, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 0,
    }
    assert call("/summary?as_of=16", token="ops")["risk"] == 14250
    code(scan(3, "1.0.0", "too-late", 409), "stale_time")
    scan(4, "2.0.0", "exact-boundary")
    assert exposure(5) is None and exposure(5, 8)["opened_day"] == 4
    assert exposure(day)["opened_day"] == 7
    withdrawal = call("/advisories/A/withdrawal", 200, "feed", {"day": day}, "withdraw")["advisory"]
    assert withdrawal["withdrawn_day"] == day and not exposure(day)
    scan(day, "1.0.0", "after-withdrawal")
    assert not exposure(day)
    for action, body in (("amendments", {"day": day, "severity": 0}),
                         ("withdrawal", {"day": day}), ("exploited", {"day": day})):
        code(call(f"/advisories/A/{action}", 409, "feed", body, f"withdrawn-{action}"), "withdrawn")
    for path in ("/summary?known=4", "/summary?as_of=4&known=3", "/summary?as_of=4&known=19",
                 "/exposures?as_of=4&known=4&known=5"):
        code(call(path, 422, "ops"), "validation_failed")
    snapshot = call("/_test/export")
    call("/_test/reset", 204, body=RESET)
    call("/_test/import", 204, body=snapshot)
    assert call("/_test/export") == snapshot
    assert exposure(5, 8)["opened_day"] == 4 and exposure(5) is None and exposure(7)["opened_day"] == 7
    print("PASS: amendments, withdrawal, backdated exploitation, acceptance windows, late scans, knowledge cutoffs, and Stage 4 state transfer")


def migrated_stage_three(snapshot):
    call("/_test/import", 204, body=snapshot)
    assert call("/summary?as_of=1&known=17", token="ops")["open_exposures"] == 2
    code(call("/summary?as_of=1&known=16", 422, "ops"), "validation_failed")
    code(call("/deployments/d/scans", 409, "scanner", {"day": 16, "packages": []}, "before-cutoff"), "stale_time")
    advisory = call("/advisories/A", token="ops")["advisory"]
    assert advisory["amended_day"] is None and advisory["withdrawn_day"] is None
    original = call("/advisories/A/exploited", 200, "feed", {"day": 8}, "exploit")["advisory"]
    assert "amended_day" not in original and original["exploited_day"] == 8
    exposure = call("/exposures?as_of=17", token="ops")["exposures"][0]
    assert exposure["accepted_until"] is None and exposure["opened_day"] == 9
    call("/plans", 201, "ops", {"day": 18, "slots": 0}, "after-stage3")
    call("/deployments/d/scans", 200, "scanner", {"day": 17, "packages": []}, "migration-late")
    assert call("/summary?as_of=17", token="ops")["open_exposures"] == 0
    assert call("/summary?as_of=17&known=17", token="ops")["open_exposures"] == 1
    assert call("/summary?as_of=16", token="ops")["open_exposures"] == 1
    print("PASS: real Stage 3 export restored history and replay, with imported late-scan and knowledge floors")


if __name__ == "__main__":
    scenario()
    stage_two()
    stage_three()
    stage_four()
    if "STAGE_ONE_EXPORT" in os.environ:
        legacy(json.loads(os.environ["STAGE_ONE_EXPORT"]))
    if "STAGE_TWO_EXPORT" in os.environ:
        migrated_stage_two(json.loads(os.environ["STAGE_TWO_EXPORT"]))
    if "STAGE_THREE_EXPORT" in os.environ:
        migrated_stage_three(json.loads(os.environ["STAGE_THREE_EXPORT"]))
