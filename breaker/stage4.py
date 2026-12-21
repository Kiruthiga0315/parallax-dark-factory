"""Independent Stage 4 API checks for the scoped runner and source fault trials."""
import json
import os
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def eq(label, expected, actual):
    assert actual == expected, f"{label}: expected {expected!r}, observed {actual!r}"


def call(path, expected=200, token="ops", body=None, key=None):
    headers = {"Authorization": f"Bearer {token}"}
    if body is not None:
        headers["Content-Type"] = "application/json"
        headers["Idempotency-Key"] = key or path
    data = None if body is None else json.dumps(body).encode()
    try:
        result = urlopen(Request(os.environ["BASE_URL"].rstrip("/") + path, data, headers), timeout=10)
    except HTTPError as error:
        result = error
    with result:
        payload = result.read()
        response = json.loads(payload) if payload else None
        if isinstance(expected, tuple):
            eq(path, expected, (result.status, (response or {}).get("error", {}).get("code")))
        else:
            eq(path, expected, result.status)
        return response


def reset():
    call("/_test/reset", 204, body={
        "teams": [{"team_id": "t", "token": "team"}, {"team_id": "u", "token": "other"}],
        "deployments": [{"deployment_id": "d", "team_id": "t", "criticality": 3,
                         "windows": list(range(7))}],
        "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
    })
    for version in ("1.0.0", "2.0.0"):
        call("/releases", 201, "feed", {"package": "lib", "version": version, "day": 0}, version)


def publish(day, identifier="A", severity=90):
    return call("/advisories", 201, "feed", {
        "day": day, "advisory_id": identifier, "package": "lib", "severity": severity,
        "likelihood": 0, "ranges": [{"introduced": None, "fixed": "2.0.0"}],
    }, identifier)["advisory"]


def scan(day, version, key, expected=200):
    packages = [] if version is None else [{"package": "lib", "version": version}]
    return call("/deployments/d/scans", expected, "scan", {"day": day, "packages": packages}, key)


def plan(day, slots, expected=201):
    return call("/plans", expected, body={"day": day, "slots": slots}, key=f"plan-{day}-{slots}")


def exposures(day=None, known=None):
    query = "" if day is None else f"?as_of={day}"
    if known is not None:
        query += f"&known={known}"
    return call("/exposures" + query)["exposures"]


def episode(day=None, known=None):
    return [(row["version"], row["opened_day"], row["fix_by"], row["exploited"])
            for row in exposures(day, known)]


def knowledge_and_episodes():
    reset()
    publish(1)
    scan(2, "1.0.0", "initial")
    scan(9, "1.0.0", "ceiling")
    plan(18, 0)
    # This request is inside the date bound of known=9, but arrived after the
    # first accepted request above 9 and must be excluded from that prefix.
    scan(4, None, "exact-14")
    scan(3, None, "outside-14", (409, "stale_time"))
    eq("S4-028 late scan applies only before the next scan", [], episode(8))
    eq("S4-032 known prefix excludes the late insertion",
       [("1.0.0", 2, 9, False)], episode(8, 9))
    eq("S4-025 current knowledge includes late insertion", [], episode(8, 18))
    eq("S4-029 latest scan date stays at 9", 9, call("/deployments/d")["deployment"]["last_scan_day"])
    eq("S4-021 next scan starts a separate episode", [("1.0.0", 9, 16, False)], episode(9))
    scan(4, "1.0.0", "same-day-restoration")
    eq("S4-017 same-day acceptance order restores inventory", [("1.0.0", 4, 11, False)], episode(4))
    eq("S4-022 uninterrupted interval carries revised opening day",
       [("1.0.0", 4, 11, False)], episode(9))
    for action, since, error in (("bad", 19, (422, "validation_failed")),
                                 ("before", 0, (409, "before_publication"))):
        call("/advisories/A/exploited", error, "feed", {"day": 18, "since": since}, action)
    call("/advisories/A/exploited", 200, "feed", {"day": 18, "since": 5}, "flag")
    eq("S4-016 recognized flag backdates to its since value",
       [("1.0.0", 4, 11, True)], episode(5))
    eq("S4-032 old prefix excludes the retroactive flag",
       [("1.0.0", 2, 9, False)], episode(5, 17))
    amend = {"day": 18, "severity": 70}
    result = call("/advisories/A/amendments", 200, "feed", amend)
    eq("S4-023 deadline uses severity at read time", [("1.0.0", 4, 34, True)], episode())
    eq("S4-023 earlier deadline retains earlier severity", [("1.0.0", 4, 11, True)], episode(17))
    call("/advisories/A/withdrawal", 200, "feed", {"day": 18})
    eq("S4-009 completed amendment replay after withdrawal", result,
       call("/advisories/A/amendments", 200, "feed", amend))
    call("/advisories/A/amendments", (409, "withdrawn"), "feed", amend, "after-withdrawal")
    eq("S4-020 same-day withdrawal closes exposure", [], episode(18))
    for query in ("known=6", "as_of=7&known=6", "as_of=7&known=19", "as_of=7&known=7&known=8"):
        for endpoint in ("/exposures", "/summary"):
            call(f"{endpoint}?{query}", (422, "validation_failed"))
    invalid = call("/exposures?as_of=bad", (422, "validation_failed"))
    eq("S4-031 as_of validated before known", invalid,
       call("/exposures?as_of=bad&known=bad", (422, "validation_failed")))
    print("PASS late-window boundaries, ordered exposure episodes, two-dimensional history and advisory revisions")


def acceptance_and_planning():
    reset()
    publish(0)
    scan(0, "1.0.0", "initial")
    acceptance = {"deployment_id": "d", "advisory_id": "A", "day": 9, "until": 12}
    call("/acceptances", (404, "not_found"), "other", acceptance, "wrong-team")
    call("/acceptances", (409, "not_exposed"), body={**acceptance, "advisory_id": "missing"}, key="missing")
    with ThreadPoolExecutor(max_workers=8) as pool:
        replies = list(pool.map(lambda _: call("/acceptances", 201, "team", acceptance, "parallel"), range(16)))
    eq("S4-037 parallel acceptance replay", [replies[0]] * 16, replies)
    call("/acceptances", 201, body={**acceptance, "until": 10}, key="shorter")
    eq("S4-039 overlapping acceptance takes the greatest until",
       12, exposures()[0]["accepted_until"])
    eq("S4-040/041 accepted day does not contribute overdue or risk",
       (0, 0, 1), tuple(call("/summary")[k] for k in ("overdue", "risk", "open_exposures")))
    eq("S4-042 accepted exposure can be left off an underfilled plan",
       [], plan(12, 1000)["plan"]["upgrades"])
    eq("S4-038 final accepted day remains inclusive", 12, exposures(12)[0]["accepted_until"])
    upgrade = plan(13, 1)["plan"]["upgrades"]
    eq("S4-042 expired acceptance restores mandatory closing upgrade",
       [{"deployment_id": "d", "ecosystem": "plain", "package": "lib", "version": "2.0.0"}], upgrade)
    eq("S4-043 a plan does not apply its own upgrades", "1.0.0", exposures()[0]["version"])
    eq("S4-040/041 expired acceptance restores overdue and risk", (1, 1350),
       tuple(call("/summary")[k] for k in ("overdue", "risk")))
    call("/acceptances", (422, "validation_failed"), body={**acceptance, "day": 13}, key="bad-until")
    day = 10**64
    plan(day, 1001, (422, "validation_failed"))
    plan(day, 0)
    eq("S4-030 exact high date", day, call(f"/summary?as_of={day}&known={day}")["day"])
    call(f"/summary?as_of={day}&known={day + 1}", (422, "validation_failed"))
    reset()
    publish(0)
    publish(0, "B")
    scan(0, "1.0.0", "two-advisories")
    call("/acceptances", 201, body={**acceptance, "day": 0}, key="only-A")
    eq("S4-042 acceptance of A does not suppress a closing upgrade for B",
       upgrade, plan(0, 2)["plan"]["upgrades"])
    print("PASS inclusive accepted risk, parallel replay, failed upgrade behavior, slot and day bounds")


if __name__ == "__main__":
    knowledge_and_episodes()
    acceptance_and_planning()
