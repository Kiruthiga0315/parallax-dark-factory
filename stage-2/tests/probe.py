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
    assert call("/releases", 201, "feed", old, "old") == {"release": {**old, "ecosystem": "plain"}}
    new = {"day": 0, "package": "lib", "version": "1.10.0"}
    with ThreadPoolExecutor(max_workers=50) as pool:
        replies = list(pool.map(lambda _: call("/releases", 201, "feed", new, "new"), range(50)))
    assert all(reply == {"release": {**new, "ecosystem": "plain"}} for reply in replies)
    invalid_release = {"day": 0, "package": "lib", "version": "1.010.0"}
    code(call("/releases", 422, "feed", invalid_release, "valid-next"), "validation_failed")
    replacement = {"day": 0, "package": "lib", "version": "1.8.0"}
    assert call("/releases", 201, "feed", replacement, "valid-next") == {"release": {**replacement, "ecosystem": "plain"}}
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
        "opened_day": 3, "fix_by": 10, "exploited": False, "overdue": False,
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
    assert call("/releases", 201, "feed-v2", old, "old") == {"release": {**old, "ecosystem": "plain"}}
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


if __name__ == "__main__":
    scenario()
    stage_two()
    if "STAGE_ONE_EXPORT" in os.environ:
        legacy(json.loads(os.environ["STAGE_ONE_EXPORT"]))
