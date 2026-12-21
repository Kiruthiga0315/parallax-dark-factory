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

