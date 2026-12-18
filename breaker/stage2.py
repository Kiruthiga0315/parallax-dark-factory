"""Independent Stage 2 probe. Run with BASE_URL set by the candidate runner."""
import json
import os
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


def check(clause, expected, observed):
    assert expected == observed, f"{clause}: expected {expected!r}, observed {observed!r}"


def status(clause, expected, response):
    observed, body = response
    if isinstance(expected, tuple):
        check(clause, expected, (observed, body.get("error", {}).get("code") if body else None))
    else:
        check(clause, expected, observed)
    return body


def scenario():
    ids = ("d1", "d2", "d3")
    reset = {
        "teams": [{"team_id": "t", "token": "own"}, {"team_id": "u", "token": "other"}],
        "deployments": [{"deployment_id": d, "team_id": "t", "criticality": 3, "windows": [0]} for d in ids],
        "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops",
    }
    status("§4 reset", 204, call("/_test/reset", body=reset))

    def release(ecosystem, version, key, expected=201):
        body = {"ecosystem": ecosystem, "package": "lib", "version": version, "day": 0}
        response = status("Versions release " + key, expected, call("/releases", "feed", body, key))
        if expected == 201:
            check("Versions release spelling", {"release": body}, response)

    release("wren", "1.0.0-alpha", "w-old")
    release("wren", "1.0.0-2+first", "w-new")
    release("wren", "1.0.0-2+other", "w-alias", (409, "already_released"))
    release("wren", "1.0.0-02", "w-invalid", (422, "validation_failed"))
    release("heron", "1.1rc0", "h-old")
    release("heron", "1.1", "h-yanked")
    release("heron", "1.1.0", "h-alias", (409, "already_released"))
    release("heron", "1.1.post1", "h-new")
    release("crane", "2:01.2~rc1", "c-old")
    release("crane", "2:1.2", "c-new")
    release("crane", "2:001.2-0", "c-alias", (409, "already_released"))

    installed = [
        {"ecosystem": "wren", "package": "lib", "version": "1.0.0-alpha+scan"},
        {"ecosystem": "heron", "package": "lib", "version": "0!1.1.0rc0"},
        {"ecosystem": "crane", "package": "lib", "version": "2:001.2~rc01-0"},
    ]
    for d in ids:
        deployment = status("Ecosystems scan", 200, call("/deployments/" + d + "/scans", "scanner", {
            "day": 0, "packages": installed,
        }, "scan-" + d))
        check("Ecosystems ordering and scan spelling", installed[::-1], deployment["deployment"]["packages"])

    advisory = {"advisory_id": "A", "ecosystem": "heron", "package": "lib", "day": 0, "severity": 90,
                "likelihood": 0, "ranges": [{"introduced": None, "fixed": "1.1.0"}]}
    status("Ecosystems advisory", 201, call("/advisories", "feed", advisory, "advisory"))
    exposures = status("Ecosystems exposure filter", 200, call("/exposures?ecosystem=heron", "ops"))
    check("Ecosystems exposure identity", [(d, "heron", "0!1.1.0rc0") for d in ids],
          [(e["deployment_id"], e["ecosystem"], e["version"]) for e in exposures["exposures"]])
    check("Ecosystems exposure filter", {"has_more": False, "exposures": []},
          status("Ecosystems crane filter", 200, call("/exposures?ecosystem=crane", "ops")))

    yank = {"ecosystem": "heron", "package": "lib", "version": "0!1.1.0", "day": 0}
    check("Yanks preserve release spelling", {"yank": {**yank, "version": "1.1"}},
          status("Yanks alias", 200, call("/yanks", "feed", yank, "yank")))
    freeze = {"deployment_id": "d3", "from": 0, "until": 0, "day": 0}
    status("Freezes tenant visibility", (404, "not_found"), call("/freezes", "other", freeze, "freeze"))
    status("Freezes own deployment", 201, call("/freezes", "own", freeze, "freeze"))
    plan0 = status("Plans request", 201, call("/plans", "ops", {"day": 0, "slots": 1}, "plan0"))["plan"]
    check("Freezes inclusive endpoint", False, any(u["deployment_id"] == "d3" for u in plan0["upgrades"]))
    check("Yanks exclude target", {"1.1.post1"}, {u["version"] for u in plan0["upgrades"]})
    check("Plans share slot", ["d1", "d2"], sorted(u["deployment_id"] for u in plan0["upgrades"]))
    plan7 = status("Plans request", 201, call("/plans", "ops", {"day": 7, "slots": 1}, "plan7"))["plan"]
    check("Freezes expire and slot is shared", list(ids), sorted(u["deployment_id"] for u in plan7["upgrades"]))
    print("PASS Stage 2 version aliases, ecosystem identity, yanks, freezes, shared slots")


if __name__ == "__main__":
    scenario()
