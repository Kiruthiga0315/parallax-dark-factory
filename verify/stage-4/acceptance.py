#!/usr/bin/env python3
"""Specification-derived black-box verifier. Run with python3; see freeze-4.txt."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from itertools import product
import json
import os
import random
import re
import sys
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


FEED, SCAN, OPS = "tok-feed", "tok-scan", "tok-ops"
TEAMS = {"t1": "tok-t1", "t2": "tok-t2"}
ALL_DAYS = list(range(7))
RESET = {
    "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS,
    "teams": [{"team_id": team, "token": token} for team, token in TEAMS.items()],
    "deployments": [
        {"deployment_id": f"d{i}", "team_id": f"t{i}", "criticality": i + 2, "windows": ALL_DAYS}
        for i in (1, 2)
    ],
}
VERSIONS = {
    "plain": ("1.9.0", "1.10.0", "2.0.0"),
    "wren": ("1.0.0-alpha", "1.0.0-1", "1.0.0"),
    "heron": ("2.0a1", "2.0rc1", "2.0"),
    "crane": ("1.0~rc1", "1.0", "1.0+z"),
}
ALIASES = {
    "wren": ("1.0.0-alpha+build", "1.0.0-1+build", "1.0.0+build"),
    "heron": ("0!2.0.0a1", "0!2.0.0rc1", "0!2.0.0"),
    "crane": ("01.00~rc01-00", "01.00-00", "01.00+z-00"),
}


def eq(actual, expected, context=""):
    if actual != expected:
        raise AssertionError(f"{context}: observed {actual!r}, expected {expected!r}")


def error(result, status=422, code="validation_failed"):
    got_status, body = result
    eq(got_status, status, result)
    eq(body["error"]["code"], code, result)
    assert isinstance(body["error"]["message"], str) and body["error"]["message"], result


def bounds(lo=None, hi=None):
    return {"introduced": lo, "fixed": hi}


def requirement(package, lo=None, hi=None):
    return {"package": package, "range": bounds(lo, hi)}


def package(ecosystem, name, version):
    return {"ecosystem": ecosystem, "package": name, "version": version}


def ranged(eco, version, r):
    # The model uses small, explicitly ordered domains, independent of the service parser.
    order = VERSIONS[eco]
    alias_rank = dict(zip(ALIASES.get(eco, ()), range(len(order))))

    def rank(v):
        return alias_rank[v] if v in alias_rank else order.index(canonical_in_domain(eco, v))

    return (r["introduced"] is None or rank(r["introduced"]) <= rank(version)) and (
        r["fixed"] is None or rank(version) < rank(r["fixed"])
    )


def newer(eco, target, installed):
    return target != installed and ranged(eco, target, bounds(installed)) and not ranged(
        eco, installed, bounds(target)
    )


def version_identity(eco, version):
    """Normalize equivalent spellings when the planner chooses an alternate spelling."""
    if eco in ("plain", "wren"):
        core, sep, pre = version.split("+", 1)[0].partition("-")
        return tuple(map(int, core.split("."))), pre if sep else None
    if eco == "heron":
        match = re.fullmatch(r"(?:(\d+)!)?(\d+(?:\.\d+){0,4})(?:(a|b|rc|\.post|\.dev)(\d+))?", version)
        epoch, release, suffix, suffix_number = match.groups()
        fields = list(map(int, release.split(".")))
        return int(epoch or 0), tuple(fields + [0] * (5 - len(fields))), suffix, int(suffix_number or 0)
    epoch, sep, parts = version.partition(":")
    upstream, _, revision = (parts if sep else epoch).partition("-")

    def runs(part):
        result = [(text, int(digits or 0)) for text, digits in re.findall(r"(\D*)(\d*)", part)
                  if text or digits]
        while result and result[-1] == ("", 0):
            result.pop()
        return tuple(result)

    return int(epoch) if sep else 0, runs(upstream), runs(revision or "0")


def canonical_in_domain(eco, v):
    if v in VERSIONS[eco]:
        return v
    identity = version_identity(eco, v)
    return next((old for old in VERSIONS[eco] if version_identity(eco, old) == identity), v)


class HTTP:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.trace = []

    def call(self, method, path, token=None, body=None, key=None, query=None):
        if query:
            path += "?" + urlencode(query)
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if key is not None:
            headers["Idempotency-Key"] = key
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body, separators=(",", ":")).encode()
        self.trace.append([method, path, token, body, key])
        timeout = 10 if path in ("/_test/reset", "/_test/import") else 1
        request = Request(self.base + path, data=data, headers=headers, method=method)
        try:
            response = urlopen(request, timeout=timeout)
        except HTTPError as exc:
            response = exc
        with response:
            raw = response.read()
            if not raw:
                return response.status, None
            if "json" in response.headers.get("Content-Type", ""):
                return response.status, json.loads(raw)
            return response.status, raw.decode()

    def reset(self, config=RESET):
        self.trace.clear()
        eq(self.call("POST", "/_test/reset", body=config), (204, None))

    def get(self, path, token=OPS, **query):
        return self.call("GET", path, token=token, query=query)

    def post(self, path, token, body, key=None):
        if key is None:
            key = f"k{len(self.trace)}"
        return self.call("POST", path, token, body, key)


class Model:
    def __init__(self):
        self.day = 0
        self.deployments = {
            d["deployment_id"]: dict(deepcopy(d), packages=[], last_scan_day=None)
            for d in RESET["deployments"]
        }
        self.inventory = {did: {} for did in self.deployments}
        self.releases = {}
        self.advisories = {}
        self.opened = {}
        self.yanks = set()
        self.freezes = {}
        self.history = {}

    def installed_release(self, identity, version):
        eco, name = identity
        return self.releases[(eco, name, canonical_in_domain(eco, version))]

    def commit(self, day):
        self.day = day
        exposures = {}
        for did, installed in self.inventory.items():
            roots = self.ancestry(installed)
            for aid, adv in self.advisories.items():
                target = adv["ecosystem"], adv["package"]
                v = installed.get(target)
                if v is None or not self.affected(adv, v):
                    continue
                opened = self.opened.get((did, aid), day)
                exposures[did, aid] = {
                    "deployment_id": did, "advisory_id": aid, **package(*target, v),
                    "via": roots[target], "opened_day": opened, "fix_by": opened + self.due(adv["severity"]),
                }
        self.opened = {key: row["opened_day"] for key, row in exposures.items()}
        self.history[day] = deepcopy((self.deployments, self.advisories, exposures))

    @staticmethod
    def due(severity):
        return next(days for cutoff, days in [(90, 7), (70, 30), (40, 90), (0, 180)] if severity >= cutoff)

    @staticmethod
    def affected(adv, v):
        return any(ranged(adv["ecosystem"], v, r) for r in adv["ranges"])

    def edges(self, installed):
        for source, v in installed.items():
            for req in self.installed_release(source, v):
                yield source, (source[0], req["package"]), req["range"]

    def ancestry(self, installed):
        reachable = {node: set() for node in installed}
        graph = {node: set() for node in installed}
        incoming = {target for source, target, _ in self.edges(installed) if target in installed}
        for source, target, _ in self.edges(installed):
            if target in installed:
                graph[source].add(target)
        for root in sorted(installed.keys() - incoming):
            todo, visited = [root], set()
            while todo:
                node = todo.pop()
                if node in visited:
                    continue
                visited.add(node)
                reachable[node].add(root[1])
                todo.extend(graph[node])
        return {node: sorted(roots) for node, roots in reachable.items()}

    def state(self, day):
        return self.history[max(d for d in self.history if d <= day)]

    def rows(self, day):
        _, advisories, exposures = self.state(day)
        for (_, aid), row in sorted(exposures.items()):
            exploited_day = advisories[aid]["exploited_day"]
            yield dict(row, exploited=exploited_day is not None and exploited_day <= day,
                       overdue=day > row["fix_by"])

    def exposures(self, day, team=None, deployment=None, ecosystem=None, after=None, limit=100):
        deps, _, _ = self.state(day)
        rows = []
        for row in self.rows(day):
            did, aid = row["deployment_id"], row["advisory_id"]
            if team is not None and deps[did]["team_id"] != team:
                continue
            if deployment is not None and did != deployment:
                continue
            if ecosystem is not None and row["ecosystem"] != ecosystem:
                continue
            if after is not None and (did, aid) <= tuple(after.split("/")):
                continue
            rows.append(row)
        return {"exposures": rows[:limit], "has_more": len(rows) > limit}

    def summary(self, day):
        deps, advisories, _ = self.state(day)
        rows = list(self.rows(day))
        risk = sum(
            deps[row["deployment_id"]]["criticality"] * advisories[row["advisory_id"]]["severity"]
            * (10 if row["exploited"] else 1) * (5 if row["overdue"] else 1)
            for row in rows
        )
        return {"day": day, "open_exposures": len(rows), "overdue": sum(r["overdue"] for r in rows),
                "exploited_open": sum(r["exploited"] for r in rows), "risk": risk}

    def slots(self, upgrades):
        shared = {(eco, name, v) for (_, (eco, name)), v in upgrades.items() if eco != "plain"}
        return len(shared) + sum(eco == "plain" for _, (eco, _) in upgrades)

    def open_window(self, did, day):
        return day % 7 in self.deployments[did]["windows"] and not any(
            lo <= day <= hi for lo, hi in self.freezes.get(did, [])
        )

    def eligible(self, day, did, target):
        cur = self.inventory[did][target]
        eco, name = target
        if not self.open_window(did, day):
            return []
        return [v for v in VERSIONS[eco] if (eco, name, v) in self.releases
                and (eco, name, v) not in self.yanks and newer(eco, v, cur)]

    def dependency_error(self, did, changes):
        final = {**self.inventory[did], **changes}
        for source, target, r in self.edges(final):
            if source in changes or target in changes:
                if target not in final or not ranged(target[0], final[target], r):
                    return f"{did}: {source} requires {target} in {r} with final inventory {final}"
        return None

    def canonical(self, eco, v):
        return canonical_in_domain(eco, v)

    def check_plan(self, plan, day, slots):
        eq(set(plan), {"day", "slots", "upgrades"}, "plan fields")
        eq((plan["day"], plan["slots"]), (day, slots))
        upgrades = {}
        by_dep = {did: {} for did in self.deployments}
        for upgrade in plan["upgrades"]:
            eq(set(upgrade), {"deployment_id", "ecosystem", "package", "version"}, "upgrade fields")
            did = upgrade["deployment_id"]
            target = upgrade["ecosystem"], upgrade["package"]
            assert did in self.inventory and target in self.inventory[did], upgrade
            assert (did, target) not in upgrades, upgrade
            version = self.canonical(target[0], upgrade["version"])
            assert version in self.eligible(day, did, target), upgrade
            upgrades[did, target] = by_dep[did][target] = version
        used = self.slots(upgrades)
        assert used <= slots, (used, slots, upgrades)
        for did, changes in by_dep.items():
            eq(self.dependency_error(did, changes), None, "S3-017/018 final simultaneous requirements")
        if used == slots:
            return
        for did, changes in by_dep.items():
            pending = [target for target in self.inventory[did] if target not in changes]
            options = [[None, *self.eligible(day, did, target)] for target in pending]
            for versions in product(*options):
                added = {t: v for t, v in zip(pending, versions) if v is not None}
                if not added:
                    continue
                combined = {**upgrades, **{(did, t): v for t, v in added.items()}}
                if self.slots(combined) > slots or self.dependency_error(did, {**changes, **added}):
                    continue
                for (exposed, aid) in self.opened:
                    adv = self.advisories[aid]
                    target = adv["ecosystem"], adv["package"]
                    if exposed == did and target in added and not self.affected(adv, added[target]):
                        raise AssertionError(f"S3-019 missed admissible closing set {did}/{aid} {added}; "
                                             f"observed plan {upgrades}, expected maximal closure under {slots} slots")


class Journey:
    def __init__(self, http):
        self.http = http
        http.reset()
        self.model = Model()
        self.model.commit(0)

    def release(self, day, eco, name, v, requires=None):
        body = dict(package(eco, name, v), day=day)
        reqs = [] if requires is None else requires
        if requires is not None:
            body["requires"] = requires
        result = self.http.post("/releases", FEED, body)
        eq(result[0], 201, body)
        record = result[1]["release"]
        eq({k: v for k, v in record.items() if k != "requires"}, {k: v for k, v in body.items() if k != "requires"})
        eq(sorted(record["requires"], key=lambda r: r["package"]), sorted(reqs, key=lambda r: r["package"]))
        self.model.releases[eco, name, v] = reqs
        self.model.commit(day)
        return result

    def advisory(self, day, aid, eco, name, lo=None, hi=None, sev=95):
        body = dict(advisory_id=aid, ecosystem=eco, package=name, ranges=[bounds(lo, hi)],
                    severity=sev, likelihood=100, day=day)
        record = dict(body, published_day=day, exploited_day=None)
        del record["day"]
        eq(self.http.post("/advisories", FEED, body), (201, {"advisory": record}))
        self.model.advisories[aid] = record
        self.model.commit(day)

    def exploit(self, day, aid):
        record = dict(self.model.advisories[aid], exploited_day=day)
        eq(self.http.post(f"/advisories/{aid}/exploited", FEED, {"day": day}), (200, {"advisory": record}))
        self.model.advisories[aid] = record
        self.model.commit(day)

    def scan(self, day, did, inventory):
        pkgs = [package(*identity, v) for identity, v in reversed(sorted(inventory.items()))]
        expected = self.model.deployments[did]
        expected.update(packages=list(reversed(pkgs)), last_scan_day=day)
        eq(self.http.post(f"/deployments/{did}/scans", SCAN, {"day": day, "packages": pkgs}),
           (200, {"deployment": expected}), (did, day, pkgs))
        self.model.inventory[did] = dict(inventory)
        self.model.commit(day)

    def change(self, day, did, **change):
        self.model.deployments[did].update(change)
        eq(self.http.post(f"/deployments/{did}/changes", OPS, dict(change, day=day)),
           (200, {"deployment": self.model.deployments[did]}))
        self.model.commit(day)

    def yank(self, day, eco, name, version):
        body = dict(package(eco, name, version), day=day)
        canonical = self.model.canonical(eco, version)
        eq(self.http.post("/yanks", FEED, body), (200, {"yank": dict(body, version=canonical)}))
        self.model.yanks.add((eco, name, canonical))
        self.model.commit(day)

    def freeze(self, day, did, start, stop):
        body = {"deployment_id": did, "day": day, "from": start, "until": stop}
        eq(self.http.post("/freezes", OPS, body), (201, {"freeze": body}))
        self.model.freezes.setdefault(did, []).append((start, stop))
        self.model.commit(day)

    def plan(self, day, slots):
        status, body = self.http.post("/plans", OPS, {"day": day, "slots": slots})
        eq(status, 201, body)
        plan = body["plan"]
        self.model.check_plan(plan, day, slots)
        self.model.commit(day)
        return plan["upgrades"]

    def reads(self, day, historical=True):
        query = {"as_of": day} if historical else {}
        eq(self.http.get("/summary", **query), (200, self.model.summary(day)), ("summary", day))
        eq(self.http.get("/exposures", **query), (200, self.model.exposures(day)), ("exposures", day))
        for did, dep in self.model.state(day)[0].items():
            eq(self.http.get(f"/deployments/{did}", TEAMS[dep["team_id"]], **query),
               (200, {"deployment": dep}), (did, day))


def requirement_contract(http):
    j = Journey(http)
    v = VERSIONS["wren"][0]
    eleven = [requirement(f"dep-{i}") for i in range(11)]
    body = dict(package("wren", "app", v), day=5)
    bad = [
        None, "lib", {}, [None], eleven, [requirement("app")],
        [requirement("lib"), requirement("lib")],
        [requirement("UPPER")], [requirement("a" * 65)], [{}],
        [{"package": "lib"}], [{"package": "lib", "range": []}],
        [{"package": "lib", "range": {"fixed": None}}],
        [{"package": "lib", "range": {"introduced": None}}],
        [{"package": "lib", "range": dict(bounds(), unexpected=False)}],
        [dict(requirement("lib"), ecosystem="plain")],
        [requirement("lib", True)], [requirement("lib", "1.0.0-01")],
        [requirement("lib", "1.0.0", "1.0.0+build")],
        [requirement("lib", "1.0.0-1", "1.0.0-alpha")],
    ]
    for value in bad:
        error(http.post("/releases", FEED, dict(body, requires=value)))
    j.reads(0, historical=False)
    j.release(0, "wren", "app", v, eleven[:10])
    j.release(0, "wren", "empty", v, [])
    j.release(0, "wren", "default", v)
    for eco, (old, mid, new) in VERSIONS.items():
        j.release(1, eco, "check", old, [requirement("missing", old, mid)])
        error(http.post("/releases", FEED, dict(package(eco, "bad", old), day=1,
                                               requires=[requirement("missing", new, mid)])))


def graph_and_history(http):
    j = Journey(http)
    eco = "wren"
    old, mid, new = VERSIONS[eco]
    for name, req in (
        ("worker", [requirement("lib", new)]), ("api", [requirement("left"), requirement("right")]),
        ("left", [requirement("lib")]), ("right", [requirement("lib")]), ("lib", []),
        ("cyca", [requirement("cycb")]), ("cycb", [requirement("cyca")]), ("rooted", [requirement("cyca")]),
    ):
        j.release(1, eco, name, old, req)
    j.release(1, eco, "lib", mid)
    j.release(1, eco, "lib", new)
    j.release(1, eco, "api", new)
    plain = VERSIONS["plain"][0]
    j.release(1, "plain", "lib", plain)
    j.release(1, "plain", "api", plain)
    j.release(1, "plain", "worker", plain, [requirement("lib")])
    inventory = {(eco, p): old for p in ("worker", "api", "left", "right", "lib", "cyca", "cycb")}
    inventory.update({("plain", "lib"): plain, ("plain", "api"): plain})
    j.scan(2, "d1", inventory)
    j.advisory(2, "A", eco, "lib", hi=new)
    j.advisory(2, "B", "plain", "lib", sev=75)
    j.advisory(2, "C", eco, "cyca", sev=39)
    j.advisory(2, "D", eco, "api", sev=40)
    rows = j.model.exposures(2)["exposures"]
    eq([r["via"] for r in rows], [["api", "worker"], ["lib"], [], ["api"]], "graph oracle anchors")
    j.reads(2)
    j.change(3, "d1", windows=[2, 4], criticality=5)
    j.scan(3, "d2", {(eco, "lib"): old})
    j.exploit(4, "A")
    j.scan(5, "d1", {**inventory, (eco, "api"): new, (eco, "rooted"): old,
                     (eco, "lib"): ALIASES[eco][1]})
    j.change(9, "d1", criticality=2)
    j.change(10, "d2", windows=[6])
    j.scan(11, "d1", {**inventory, (eco, "lib"): new})
    j.scan(11, "d1", {**inventory, (eco, "lib"): mid})
    j.scan(12, "d1", {})
    j.advisory(12, "LATE", eco, "lib")
    error(http.post("/releases", FEED, dict(package(eco, "bad", "bogus"), day=99)))
    for day in range(13):
        j.reads(day)
    j.reads(12, historical=False)
    end = j.model.exposures(11)["exposures"]
    eq(end[0]["opened_day"], 11, "same-day close and reopening")
    eq(end[0]["fix_by"], 18)
    for token, team in ((TEAMS["t1"], "t1"), (OPS, None)):
        base = {"as_of": 4, "ecosystem": "wren", "limit": 1}
        for after in (None, "d1/A", "d1/B", "d1/C", "d2/A", "unused/Z"):
            params = dict(base, **({"after": after} if after else {}))
            expected = j.model.exposures(4, team=team, ecosystem="wren", limit=1, after=after)
            eq(http.get("/exposures", token, **params), (200, expected), params)
    eq(http.get("/exposures", as_of=4, deployment_id="d2", ecosystem="wren", limit=2, after="d1/Z"),
       (200, j.model.exposures(4, deployment="d2", ecosystem="wren", limit=2, after="d1/Z")))
    error(http.get("/exposures", TEAMS["t1"], as_of=4, deployment_id="d2"), 404, "not_found")
    error(http.get("/deployments/d2", TEAMS["t1"], as_of="bad"), 404, "not_found")
    error(http.get("/summary", None, as_of="bad"), 401, "unauthenticated")
    for path in ("/summary", "/exposures", "/deployments/d1"):
        for bad in ("", "-1", "13", "1.0", "true", "1e0", "203020302030203020302030"):
            error(http.get(path, as_of=bad))
    # The public error contract does not require parameter-specific error messages.
    for path in ("/summary", "/exposures"):
        for params in ({"limit": 0}, {"after": "broken"}):
            if path == "/exposures":
                error(http.get(path, as_of="bad", **params))
        eq(http.get(path, as_of=0)[0], 200)
        eq(http.get(path, as_of=12)[0], 200)


def joint_plans(http):
    j = Journey(http)
    eco = "wren"
    old, mid, new = VERSIONS[eco]
    j.release(0, eco, "api", old, [requirement("lib", hi=mid)])
    j.release(0, eco, "worker", old, [requirement("lib", hi=mid)])
    j.release(0, eco, "api", new, [requirement("lib", lo=mid)])
    j.release(0, eco, "worker", new, [requirement("lib", lo=ALIASES[eco][1], hi=new)])
    for v in (old, mid, new):
        j.release(0, eco, "lib", v)
    # This pre-existing invalid edge touches neither changed endpoint.
    j.release(0, eco, "unrelated", old, [requirement("absent")])
    # The plain package named lib cannot meet a wren requirement.
    j.release(0, "plain", "lib", VERSIONS["plain"][1])
    j.release(0, eco, "lonely", old)
    j.release(0, eco, "lonely", new, [requirement("lib", lo=mid)])
    j.advisory(0, "A", eco, "lib", hi=mid)
    j.advisory(0, "L", eco, "lonely", hi=new)
    inventory = {(eco, p): old for p in ("api", "worker", "lib", "unrelated")}
    j.scan(1, "d1", inventory)
    j.scan(1, "d2", {(eco, "lonely"): old, ("plain", "lib"): VERSIONS["plain"][1]})
    eq(j.plan(2, 2), [], "no admissible partial joint plan")
    eq(j.plan(3, 0), [], "zero slot plan")
    upgrades = j.plan(4, 3)
    expected = {"api": new, "worker": new, "lib": mid}
    eq({u["package"]: j.model.canonical(eco, u["version"]) for u in upgrades}, expected)
    j.reads(4, historical=False)
    j.scan(4, "d1", {**inventory, **{(eco, p): v for p, v in expected.items()}})
    j.reads(4)
    eq([r["advisory_id"] for r in j.model.rows(4)], ["L"])
    j.scan(5, "d1", inventory)
    j.scan(5, "d2", inventory)
    # Six upgrades can use just three shared slots. A below-capacity answer must close both.
    eq(len(j.plan(6, 4)), 6, "shared slots and joint maximality")
    j.freeze(7, "d1", 7, 8)
    j.yank(7, eco, "lib", ALIASES[eco][1])
    eq(j.plan(8, 6), [], "yanked version cannot close the joint constraints")
    j.scan(8, "d2", {**inventory, (eco, "lib"): ALIASES[eco][1]})
    j.reads(8)


def ecosystem_bounds(http):
    for eco, (old, mid, new) in VERSIONS.items():
        j = Journey(http)
        alias = ALIASES.get(eco, (old, mid, new))
        for v in (old, mid, new):
            j.release(0, eco, "lib", v)
        error(http.post("/releases", FEED, dict(package(eco, "lib", alias[0]), day=0)), 409, "already_released")
        j.release(0, eco, "api", old, [requirement("lib", old, mid)])
        j.release(0, eco, "api", new, [requirement("lib", alias[1], alias[2])])
        j.advisory(0, "A", eco, "lib", hi=mid)
        j.scan(1, "d1", {(eco, "api"): alias[0], (eco, "lib"): alias[0]})
        eq(j.plan(2, 1), [], eco)
        eq({u["package"]: j.model.canonical(eco, u["version"]) for u in j.plan(3, 2)},
           {"api": new, "lib": mid}, eco)


def inherited_runtime(http):
    j = Journey(http)
    eq(http.get("/health", None)[0], 200)
    bad_reset = dict(RESET, scanner_token=FEED)
    error(http.call("POST", "/_test/reset", body=bad_reset))
    eco = "plain"
    old, mid, new = VERSIONS[eco]
    error(http.call("POST", "/releases", FEED, body={"package": "lib", "version": old, "day": 1}))
    error(http.post("/releases", SCAN, {}), 403, "forbidden")
    error(http.post("/deployments/absent/scans", SCAN, {}), 404, "not_found")
    error(http.post("/deployments/d1/scans", SCAN, {"day": 100, "packages": [package(eco, "lib", old)]}),
          409, "unknown_release")
    release = {"package": "lib", "version": old, "day": 1}
    first = http.post("/releases", FEED, release, "first")
    eq(first, (201, {"release": dict(release, ecosystem=eco, requires=[])}))
    j.model.releases[eco, "lib", old] = []
    j.model.commit(1)
    j.release(1, eco, "lib", mid)
    j.release(1, eco, "lib", new)
    j.advisory(1, "A", eco, "lib", hi=new, sev=70)
    for did in ("d1", "d2"):
        j.scan(2, did, {(eco, "lib"): old})
    eq(http.get("/advisories/A"), (200, {"advisory": j.model.advisories["A"]}))
    j.freeze(2, "d1", 3, 4)
    error(http.post("/freezes", TEAMS["t1"], {"day": 2, "deployment_id": "d2", "from": 3, "until": 4}),
          404, "not_found")
    eq(len(j.plan(3, 3)), 1, "freeze start is inclusive")
    eq(len(j.plan(4, 3)), 1, "freeze end is inclusive")
    eq(len(j.plan(5, 3)), 2, "plain upgrades each take a slot")
    error(http.post("/plans", OPS, {"day": 5, "slots": 3}), 409, "already_planned")
    refusal = {"package": "lib", "version": old, "day": 5}
    refused = http.post("/releases", FEED, refusal, "refused")
    error(refused, 409, "already_released")
    change = {"role": "feed", "token": "fresh-feed", "day": 6}
    eq(http.post("/tokens", OPS, change), (200, {"token": {"role": "feed", "day": 6}}))
    j.model.commit(6)
    error(http.post("/releases", FEED, release, "first"), 401, "unauthenticated")
    error(http.post("/releases", "fresh-feed", dict(release, day=3)), 409, "stale_time")
    eq(http.post("/releases", "fresh-feed", release, "first"), first)
    eq(http.post("/releases", "fresh-feed", refusal, "refused"), refused)
    error(http.post("/releases", "fresh-feed", dict(release, day=3), "first"), 409, "idempotency_key_reuse")
    error(http.post("/tokens", OPS, dict(change, day=7, token=FEED)), 409, "token_taken")
    status, document = http.get("/_test/export", None)
    eq(status, 200)
    error(http.call("POST", "/_test/import", body={"alien": True}))
    j.reads(6, historical=False)
    http.reset()
    eq(http.call("POST", "/_test/import", body=document), (204, None))
    j.reads(6, historical=False)
    j.reads(2)
    eq(http.post("/releases", "fresh-feed", release, "first"), first)
    eq(http.post("/releases", "fresh-feed", refusal, "refused"), refused)
    eq(http.get("/deployments/d1", as_of=2), (200, {"deployment": j.model.state(2)[0]["d1"]}))


def concurrency(http):
    http.reset()
    body = dict(package("wren", "app", "1.0.0"), day=1, requires=[requirement("lib")])

    def send(i):
        if i < 25:
            return http.post("/releases", FEED, body, "shared")
        return http.post("/releases", FEED, dict(body, package=f"app-{i}"), f"unique-{i}")

    with ThreadPoolExecutor(max_workers=50) as pool:
        results = list(pool.map(send, range(50)))
    eq(results[:25], [(201, {"release": body})] * 25)
    eq([r[0] for r in results], [201] * 50)


def differential(http, seed, steps):
    rng = random.Random(seed)
    j = Journey(http)
    names = ("api", "lib", "worker")
    ecos = ("wren", "heron")
    dids = ("d1", "d2")
    used_plan_days = set()
    for eco in ecos:
        for name in names:
            for version in VERSIONS[eco]:
                reqs = []
                for peer in names:
                    if peer != name and rng.random() < 0.35:
                        cut = rng.choice(VERSIONS[eco][1:])
                        reqs.append(requirement(peer, lo=cut) if rng.random() < 0.5 else requirement(peer, hi=cut))
                j.release(0, eco, name, version, reqs)
    for i, eco in enumerate(ecos):
        j.advisory(0, f"base{i}", eco, "lib", hi=VERSIONS[eco][1])
    for did in dids:
        j.scan(0, did, {(eco, name): VERSIONS[eco][0] for eco in ecos for name in names})
    for step in range(steps):
        day = j.model.day + rng.choice((0, 0, 1, 2, 4))
        did, eco = rng.choice(dids), rng.choice(ecos)
        name = rng.choice(names)
        op = rng.choice(("scan", "scan", "change", "advisory", "exploit", "plan", "plan", "freeze", "yank"))
        if op == "scan":
            j.scan(day, did, {(e, n): rng.choice(ALIASES[e]) for e in ecos for n in names if rng.random() < 0.8})
        elif op == "change":
            j.change(day, did, criticality=rng.randint(1, 5), windows=sorted(rng.sample(ALL_DAYS, rng.randint(1, 7))))
        elif op == "advisory":
            lo, hi = sorted(rng.sample(range(3), 2))
            j.advisory(day, f"A{step}", eco, name, VERSIONS[eco][lo], VERSIONS[eco][hi], rng.choice((39, 40, 69, 70, 89, 90)))
        elif op == "exploit":
            aids = [a for a, adv in j.model.advisories.items() if adv["exploited_day"] is None]
            if aids:
                j.exploit(day, rng.choice(aids))
        elif op == "plan" and day not in used_plan_days:
            upgrades = j.plan(day, rng.randint(0, 5))
            used_plan_days.add(day)
            if rng.random() < 0.75:
                for target_did in dids:
                    changes = {(u["ecosystem"], u["package"]): u["version"] for u in upgrades
                               if u["deployment_id"] == target_did}
                    if changes:
                        j.scan(day, target_did, {**j.model.inventory[target_did], **changes})
        elif op == "freeze":
            j.freeze(day, did, day + 1, day + rng.randint(1, 4))
        elif op == "yank":
            version = rng.choice(VERSIONS[eco])
            if (eco, name, version) not in j.model.yanks:
                j.yank(day, eco, name, ALIASES[eco][VERSIONS[eco].index(version)])
        try:
            j.reads(j.model.day, historical=False)
            j.reads(rng.randint(0, j.model.day))
        except AssertionError as exc:
            raise AssertionError(f"seed={seed} step={step} op={op}: {exc}") from exc
    for day in range(j.model.day + 1):
        j.reads(day)


class CoverageUnavailable(RuntimeError):
    pass


def dashboard(http):
    status, body = http.get("/dashboard", None)
    eq(status, 200)
    assert isinstance(body, str)
    try:
        from playwright.sync_api import expect, sync_playwright
    except ImportError as exc:
        raise CoverageUnavailable("Dashboard requires Playwright with Chromium") from exc
    j = Journey(http)
    old = VERSIONS["wren"][0]
    j.release(0, "wren", "lib", old)
    j.advisory(0, "W", "wren", "lib")
    j.scan(1, "d1", {("wren", "lib"): old})
    j.exploit(2, "W")
    paths = []
    with sync_playwright() as browser:
        try:
            chromium = browser.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage",
                                                     "--no-zygote", "--single-process", "--disable-gpu"])
        except Exception as exc:
            raise CoverageUnavailable(f"Chromium launch failed: {exc}") from exc
        with chromium:
            page = chromium.new_page()
            page.on("request", lambda request: paths.append(request.url))
            page.goto(f"{http.base}/dashboard")
            t = page.get_by_test_id
            fleet = page.locator('[data-testid^="summary-"]:visible, [data-testid^="exposure-"]:visible')
            eq(fleet.count(), 0)
            t("dashboard-token").fill(TEAMS["t1"])
            t("dashboard-open").click()
            expect(t("dashboard-error")).to_be_visible()
            assert t("dashboard-error").inner_text().strip()
            eq(fleet.count(), 0)
            t("dashboard-token").fill(OPS)
            t("dashboard-open").click()
            expect(t("dashboard-error")).to_be_hidden()
            for field, val in j.model.summary(2).items():
                expect(t("summary-" + field.replace("_", "-"))).to_have_text(str(val))
            selector = t("exposures-ecosystem")
            vals = selector.locator("option").evaluate_all("(opts) => opts.map(o => o.value)")
            eq(sorted(vals), sorted(["", *VERSIONS]))
            rows = t("exposures").locator(":scope > *")
            expect(rows).to_have_count(1)
            for field, val in {"package": "wren lib", "version": old, "due": "8", "state": "exploited"}.items():
                expect(t(f"exposure-d1/W-{field}")).to_have_text(val)
            selector.select_option("heron")
            expect(rows).to_have_count(0)
            j.change(3, "d1", criticality=4)
            t("dashboard-refresh").click()
            expect(t("summary-day")).to_have_text("3")
            expect(selector).to_have_value("heron")
            expect(t("dashboard-token")).to_have_value(OPS)
            expect(rows).to_have_count(0)
            selector.select_option("wren")
            expect(rows).to_have_count(1)
    assert all(url.startswith(http.base + "/") or url.startswith(("data:", "blob:", "about:")) for url in paths), paths


def legacy_recipe(stage):
    ecosystems = ("plain",) if stage == 1 else ("plain", "wren", "heron", "crane")
    calls, inventory = [], []
    for i, eco in enumerate(ecosystems):
        for v in VERSIONS[eco][:2]:
            p = package(eco, "lib", v)
            if stage == 1:
                del p["ecosystem"]
            calls.append(["/releases", FEED, dict(p, day=1), f"legacy-release-{i}-{v}", 201])
        old = {k: v for k, v in calls[-2][2].items() if k != "day"}
        inventory.append(old)
        optional = {"ecosystem": eco} if stage == 2 else {}
        advisory = dict(optional, advisory_id=f"legacy-{i}", package="lib",
                        ranges=[bounds(None, VERSIONS[eco][1])], severity=90, likelihood=1, day=2)
        calls.append(["/advisories", FEED, advisory, f"legacy-advisory-{i}", 201])
    tail = package("wren", "tail", VERSIONS["wren"][0])
    if stage == 2:
        calls.append(["/releases", FEED, dict(tail, day=1), "legacy-tail", 201])
        inventory.append(tail)
    calls.append(["/deployments/d1/scans", SCAN, {"day": 3, "packages": inventory}, "legacy-scan", 200])
    if stage == 2:
        calls.append(["/yanks", FEED, dict(package("wren", "lib", VERSIONS["wren"][1]), day=4), "legacy-yank", 200])
        calls.append(["/freezes", OPS, {"deployment_id": "d1", "day": 4, "from": 7, "until": 7}, "legacy-freeze", 201])
    calls.append(["/advisories/legacy-0/exploited", FEED, {"day": 5}, "legacy-exploit", 200])
    calls.append(["/plans", OPS, {"day": 6, "slots": 0}, "legacy-plan", 201])
    calls.append(["/releases", FEED, dict(calls[0][2], day=6), "legacy-refused", 409])
    calls.append(["/tokens", OPS, {"role": "feed", "token": "legacy-new-feed", "day": 6}, "legacy-rotation", 200])
    return sorted(calls, key=lambda call: call[2]["day"])


def capture_legacy(http, stage):
    http.reset()
    completed = []
    for path, token, body, key, status in legacy_recipe(stage):
        result = http.post(path, token, body, key)
        eq(result[0], status, (path, body, result))
        completed.append(result)
    status, document = http.get("/_test/export", None)
    eq(status, 200)
    return {"stage": stage, "document": document, "completed": completed}


def legacy_import(http, stage, fixture):
    if fixture is None:
        raise CoverageUnavailable(f"Missing genuine Stage {stage} export from the frozen capture recipe")
    eq(fixture["stage"], stage)
    calls = legacy_recipe(stage)
    eq(len(fixture["completed"]), len(calls))
    http.reset()
    eq(http.call("POST", "/_test/import", body=fixture["document"]), (204, None))
    for (path, token, body, key, status), response in zip(calls, fixture["completed"]):
        eq(response[0], status)
        token = "legacy-new-feed" if token == FEED else token
        eq(http.post(path, token, body, key), tuple(response), (stage, "exact replay", path, key))
    ecosystem_order = ("plain",) if stage == 1 else ("plain", "wren", "heron", "crane")
    expected = {
        "day": 6, "open_exposures": len(ecosystem_order), "overdue": 0, "exploited_open": 1,
        "risk": 3 * 90 * (9 + len(ecosystem_order)),
    }
    eq(http.get("/summary"), (200, expected))
    eq(http.get("/summary", as_of=6), (200, expected))
    for i, ecosystem in enumerate(ecosystem_order):
        eq(http.get("/exposures", ecosystem=ecosystem, as_of=6), (200, {"has_more": False, "exposures": [
            dict(package(ecosystem, "lib", VERSIONS[ecosystem][0]), deployment_id="d1", advisory_id=f"legacy-{i}",
                 via=["lib"], opened_day=3, fix_by=10, exploited=i == 0, overdue=False)
        ]}))
    if stage == 2:
        for path in ("/exposures", "/summary", "/deployments/d1"):
            error(http.get(path, as_of=5))
            error(http.get(path, as_of=7))
    error(http.post("/releases", "legacy-new-feed", dict(calls[0][2], day=5)), 409, "stale_time")
    new_release = dict(package("plain", "app", VERSIONS["plain"][0]), day=7, requires=[requirement("lib")])
    eq(http.post("/releases", "legacy-new-feed", new_release), (201, {"release": new_release}))
    if stage == 2:
        eq(http.post("/plans", OPS, {"day": 7, "slots": 5}), (201, {"plan": {"day": 7, "slots": 5, "upgrades": []}}))
    eq(http.get("/summary", as_of=7), (200, dict(expected, day=7)))
    before = http.get("/deployments/d1", as_of=6)
    eq(before[0], 200)
    error(http.post("/deployments/d1/scans", SCAN, {"day": 7, "packages": [
        package("plain", "lib", VERSIONS["plain"][2])
    ]}), 409, "unknown_release")
    old_inventory = before[1]["deployment"]["packages"]
    eq(http.post("/deployments/d1/scans", SCAN, {"day": 7, "packages": [
        *old_inventory, package("plain", "app", VERSIONS["plain"][0])
    ]})[0], 200)
    eq(http.get("/deployments/d1", as_of=6), before)
    eq(http.get("/exposures", as_of=7, ecosystem="plain")[1]["exposures"][0]["via"], ["app"])
    status, response = http.post("/plans", OPS, {"day": 8, "slots": 10})
    eq(status, 201, response)
    expected_closures = set(ecosystem_order) - {"wren"}
    upgrades = response["plan"]["upgrades"]
    eq(len(upgrades), len(expected_closures))
    eq({(u["deployment_id"], u["ecosystem"], u["package"], canonical_in_domain(u["ecosystem"], u["version"]))
        for u in upgrades}, {("d1", eco, "lib", VERSIONS[eco][1]) for eco in expected_closures})


def self_test():
    for eco, (old, mid, new) in VERSIONS.items():
        a, b, c = ALIASES.get(eco, (old, mid, new))
        eq([canonical_in_domain(eco, v) for v in (a, b, c)], [old, mid, new])
        eq([ranged(eco, v, bounds(a, c)) for v in (old, b, new)], [True, True, False])
        eq([newer(eco, v, a) for v in (old, mid, new)], [False, True, True])
    m = Model()
    eco = "wren"
    old, mid, new = VERSIONS[eco]
    m.releases = {
        (eco, "client", old): [requirement("lib", hi=mid)],
        (eco, "client", new): [requirement("lib", lo=mid, hi=new)],
        (eco, "lib", old): [], (eco, "lib", mid): [], (eco, "lib", new): [],
    }
    m.inventory["d1"] = {(eco, "client"): old, (eco, "lib"): old}
    m.advisories["A"] = dict(package(eco, "lib", old), ranges=[bounds(None, mid)],
                             exploited_day=5, severity=95)
    m.commit(1)
    eq(m.exposures(1)["exposures"][0]["via"], ["client"])
    m.commit(10)
    eq(m.summary(4), {"day": 4, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 285})
    eq(m.summary(9), {"day": 9, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 14250})
    for slots, targets, failure in (
        (1, [], None), (2, [], "missed admissible"), (2, [("lib", mid)], "requirements"),
        (2, [("lib", new), ("client", new)], "requirements"), (2, [("lib", mid), ("client", new)], None),
    ):
        plan = {"day": 10, "slots": slots, "upgrades": [
            dict(package(eco, p, v), deployment_id="d1") for p, v in targets
        ]}
        try:
            m.check_plan(plan, 10, slots)
        except AssertionError as exc:
            assert failure is not None and failure in str(exc), exc
        else:
            eq(failure, None, "self-test should reject plan")
    for stage in (1, 2):
        calls = legacy_recipe(stage)
        eq([call[2]["day"] for call in calls], sorted(call[2]["day"] for call in calls))
        eq(len({call[3] for call in calls}), len(calls))
    print("PASS self_test: ranges, aliases, ancestry, historical weights, plan oracle and capture recipe")


class InheritedHTTP(HTTP):
    """Project Stage 4 records onto the fields asserted by the inherited journeys."""

    def call(self, method, path, token=None, body=None, key=None, query=None):
        status, result = super().call(method, path, token, body, key, query)
        if not isinstance(result, dict):
            return status, result
        if key is not None and key.startswith("legacy-"):
            return status, result
        if "advisory" in result:
            record = result["advisory"]
            if "amended_day" in record:
                eq(record["amended_day"], None)
                del record["amended_day"]
            if "withdrawn_day" in record:
                eq(record["withdrawn_day"], None)
                del record["withdrawn_day"]
        if "exposures" in result:
            for row in result["exposures"]:
                if "accepted_until" in row:
                    eq(row["accepted_until"], None)
                    del row["accepted_until"]
        return status, result


class Timeline:
    """Replay accepted mutations by effective day after cutting the log by knowledge."""

    def __init__(self):
        self.events = []
        self.highest = 0

    def append(self, day, kind, data):
        self.events.append((day, kind, deepcopy(data)))
        self.highest = max(self.highest, day)

    def prefix(self, known):
        events = []
        for ordinal, (day, kind, payload) in enumerate(self.events):
            if known is not None and day > known:
                break
            events.append((day, ordinal, kind, payload))
        return events

    def replay(self, as_of, known=None):
        source = self.prefix(known)
        m = TemporalModel()
        m.commit(0)
        cover = {}
        exploited_since = {data[0]: data[1] for _, _, kind, data in source if kind == "exploit"}
        for day, _, kind, data in sorted(source):
            if day > as_of:
                break
            if kind == "release":
                identity, v, reqs = data
                m.releases[(*identity, v)] = reqs
            elif kind == "advisory":
                aid, advisory = data
                m.advisories[aid] = deepcopy(advisory)
            elif kind == "amend":
                aid, fields = data
                m.advisories[aid].update(fields, amended_day=day)
            elif kind == "withdraw":
                m.advisories[data].update(withdrawn_day=day)
            elif kind == "scan":
                did, inventory = data
                m.inventory[did] = dict(inventory)
                m.deployments[did].update(
                    packages=[package(*target, v) for target, v in sorted(inventory.items())], last_scan_day=day)
            elif kind == "change":
                did, fields = data
                m.deployments[did].update(fields)
            elif kind == "accept":
                did, aid, until = data
                if as_of <= until:
                    cover[did, aid] = max(cover.get((did, aid), until), until)
            elif kind == "yank":
                m.yanks.add(tuple(data))
            elif kind == "freeze":
                did, start, stop = data
                m.freezes.setdefault(did, []).append((start, stop))
            m.commit(day)
        for aid, advisory in m.advisories.items():
            advisory["exploited_day"] = exploited_since.get(aid)
        m.commit(as_of)
        deployments, advisories, _ = m.state(as_of)
        rows = []
        for row in m.rows(as_of):
            until = cover.get((row["deployment_id"], row["advisory_id"]))
            rows.append(dict(row, accepted_until=until, overdue=row["overdue"] and until is None))
        return m, deployments, advisories, rows

    def snapshot(self, as_of, known=None):
        _, deps, advisories, rows = self.replay(as_of, known)
        risk = sum(
            deps[row["deployment_id"]]["criticality"] * advisories[row["advisory_id"]]["severity"]
            * (10 if row["exploited"] else 1) * (5 if row["overdue"] else 1)
            for row in rows if row["accepted_until"] is None
        )
        summary = {"day": as_of, "open_exposures": len(rows), "overdue": sum(r["overdue"] for r in rows),
                   "exploited_open": sum(r["exploited"] for r in rows), "risk": risk}
        return deps, advisories, rows, summary

    def check_plan(self, day, slots, plan):
        m, _, _, rows = self.replay(day)
        for row in rows:
            if row["accepted_until"] is not None:
                del m.opened[row["deployment_id"], row["advisory_id"]]
        m.check_plan(plan, day, slots)


class TemporalModel(Model):
    @staticmethod
    def affected(adv, v):
        return adv.get("withdrawn_day") is None and Model.affected(adv, v)


class TemporalJourney:
    def __init__(self, http):
        self.http = http
        http.reset()
        self.timeline = Timeline()

    def release(self, day, eco, name, v, reqs=None):
        reqs = [] if reqs is None else reqs
        body = dict(package(eco, name, v), day=day, requires=reqs)
        status, result = self.http.post("/releases", FEED, body)
        eq(status, 201, body)
        actual = result["release"]
        eq(dict(actual, requires=sorted(actual["requires"], key=lambda r: r["package"])),
           dict(body, requires=sorted(reqs, key=lambda r: r["package"])))
        self.timeline.append(day, "release", ((eco, name), v, reqs))

    def advisory(self, day, aid, eco, name, ranges, severity=95, key=None):
        fields = dict(advisory_id=aid, ecosystem=eco, package=name, ranges=ranges,
                      severity=severity, likelihood=100)
        result = self.http.post("/advisories", FEED, dict(fields, day=day), key)
        record = dict(fields, published_day=day, exploited_day=None, amended_day=None, withdrawn_day=None)
        eq(result, (201, {"advisory": record}))
        self.timeline.append(day, "advisory", (aid, record))
        return result

    def update(self, day, aid, action, key=None, **fields):
        paths = {"amend": "amendments", "withdraw": "withdrawal", "exploit": "exploited"}
        result = self.http.post(f"/advisories/{aid}/{paths[action]}", FEED, dict(fields, day=day), key)
        payload = {"amend": (aid, fields), "withdraw": aid, "exploit": (aid, fields.get("since", day))}[action]
        self.timeline.append(day, action, payload)
        record = self.timeline.snapshot(day)[1][aid]
        eq(result, (200, {"advisory": record}), (action, day, aid, fields))
        return result

    def scan(self, day, did, inventory, key=None):
        body = {"day": day, "packages": [package(*p, v) for p, v in reversed(sorted(inventory.items()))]}
        response = self.http.post(f"/deployments/{did}/scans", SCAN, body, key)
        self.timeline.append(day, "scan", (did, inventory))
        current = self.timeline.snapshot(self.timeline.highest)[0][did]
        eq(response, (200, {"deployment": current}), ("scan", day, did, inventory))
        return response

    def change(self, day, did, **fields):
        result = self.http.post(f"/deployments/{did}/changes", OPS, dict(fields, day=day))
        self.timeline.append(day, "change", (did, fields))
        eq(result, (200, {"deployment": self.timeline.snapshot(day)[0][did]}))

    def accept(self, day, did, aid, until, token=OPS, key=None):
        body = {"day": day, "deployment_id": did, "advisory_id": aid, "until": until}
        result = self.http.post("/acceptances", token, body, key)
        expected = dict(body, **{"from": day})
        del expected["day"]
        eq(result, (201, {"acceptance": expected}))
        self.timeline.append(day, "accept", (did, aid, until))
        return result

    def plan(self, day, slots):
        status, body = self.http.post("/plans", OPS, {"day": day, "slots": slots})
        eq(status, 201, body)
        self.timeline.check_plan(day, slots, body["plan"])
        self.timeline.append(day, "plan", None)
        return body["plan"]["upgrades"]

    def read(self, as_of=None, known=None, *, token=OPS, deployment=None, ecosystem=None, after=None, limit=None):
        effective = self.timeline.highest if as_of is None else as_of
        _, _, rows, summary = self.timeline.snapshot(effective, known)
        filter_params = {"deployment_id": deployment, "ecosystem": ecosystem, "after": after, "limit": limit}
        temporal = {k: v for k, v in {"as_of": as_of, "known": known}.items() if v is not None}
        if token == OPS:
            eq(self.http.get("/summary", token, **temporal), (200, summary), ("summary", effective, known))
        rows = [r for r in rows if (
            (token == OPS or TEAMS["t" + r["deployment_id"][1:]] == token)
            and (deployment is None or r["deployment_id"] == deployment)
            and (ecosystem is None or r["ecosystem"] == ecosystem)
            and (after is None or (r["deployment_id"], r["advisory_id"]) > tuple(after.split("/")))
        )]
        size = 100 if limit is None else limit
        params = dict(temporal, **{k: v for k, v in filter_params.items() if v is not None})
        eq(self.http.get("/exposures", token, **params),
           (200, {"exposures": rows[:size], "has_more": len(rows) > size}), ("exposures", params))
        if known is None:
            deployments = self.timeline.snapshot(effective)[0]
            for did, record in deployments.items():
                if token == OPS or TEAMS[record["team_id"]] == token:
                    eq(self.http.get(f"/deployments/{did}", token, **temporal), (200, {"deployment": record}),
                       ("deployment", did, effective))
        return rows, summary


def advisory_revisions(http):
    j = TemporalJourney(http)
    eco = "wren"
    old, middle, new = VERSIONS[eco]
    j.release(0, eco, "lib", old)
    j.release(0, eco, "lib", new)
    j.scan(1, "d1", {(eco, "lib"): old})
    first = j.advisory(2, "A", eco, "lib", [bounds(None, middle)], 90)
    amend, withdraw, flag = (f"/advisories/A/{name}" for name in ("amendments", "withdrawal", "exploited"))
    for path, fields in ((amend, {"severity": 80}), (withdraw, {}), (flag, {"since": 2})):
        body = dict(fields, day=3)
        for token in (OPS, SCAN, TEAMS["t1"]):
            error(http.post(path, token, body), 403, "forbidden")
        error(http.post(path, "unknown", body), 401, "unauthenticated")
        error(http.post(path.replace("/A/", "/none/"), FEED, body), 404, "not_found")
        error(http.call("POST", path, FEED, body=body))
    for body in ({}, {"day": 3}, {"day": -1, "severity": 75}, {"day": 3, "severity": True},
                 {"day": 3, "severity": 101}, {"day": 3, "severity": -1}, {"day": 3, "severity": 2.5},
                 {"day": 3, "ranges": []}, {"day": 3, "ranges": [bounds()] * 11},
                 {"day": 3, "ranges": [bounds(new, middle)]},
                 {"day": 3, "ranges": [bounds(middle, ALIASES[eco][1])]},
                 {"day": 3, "ranges": [{"fixed": None}]},
                 {"day": 3, "ranges": [bounds("1.0.0-01")]},
                 {"day": 3, "severity": 75, "likelihood": 2}):
        error(http.post(amend, FEED, body))
    error(http.post(withdraw, FEED, {"day": 3, "severity": 90}))
    error(http.post(withdraw, FEED, {}))
    for since in (None, True, -1, 4, 1.5, "2"):
        error(http.post(flag, FEED, {"day": 3, "since": since}))
    refused = http.post(flag, FEED, {"day": 3, "since": 1}, "early")
    error(refused, 409, "before_publication")
    eq(http.get("/advisories/A"), (200, first[1]))
    j.change(10, "d1", criticality=4)
    eq(j.read()[0][0]["overdue"], True)
    revived = j.update(11, "A", "amend", "severity-only", severity=75)
    row = j.read()[0][0]
    eq((row["opened_day"], row["fix_by"], row["overdue"]), (2, 32, False))
    eq(j.read(10)[0][0]["fix_by"], 9)
    j.update(12, "A", "amend", ranges=[bounds(new)])
    j.read()
    eq(j.timeline.snapshot(12)[2], [])
    j.update(12, "A", "amend", ranges=[bounds(None, middle)])
    eq(j.read(12)[0][0]["opened_day"], 12)
    j.update(13, "A", "exploit", since=2)
    eq(j.read(2)[0][0]["exploited"], True)
    eq(j.read(2, 12)[0][0]["exploited"], False)
    error(http.post(flag, FEED, {"day": 13}), 409, "already_exploited")
    gone = j.update(14, "A", "withdraw", "withdraw-once")
    eq(j.read()[0], [])
    eq(j.read(13)[0][0]["opened_day"], 12)
    for path, fields in ((amend, {"severity": 75}), (withdraw, {}), (flag, {})):
        error(http.post(path, FEED, dict(fields, day=15)), 409, "withdrawn")
    eq(http.post(amend, FEED, {"day": 11, "severity": 75}, "severity-only"), revived)
    eq(http.post(withdraw, FEED, {"day": 14}, "withdraw-once"), gone)
    error(http.post(withdraw, FEED, {"day": 15}, "withdraw-once"), 409, "idempotency_key_reuse")
    eq(http.post(flag, FEED, {"day": 3, "since": 1}, "early"), refused)
    eq(http.get("/advisories/A"), (200, gone[1]))
    j.advisory(14, "zero-default", eco, "lib", [bounds()])
    j.update(14, "zero-default", "exploit")
    j.advisory(14, "same-day", eco, "lib", [bounds()])
    j.update(14, "same-day", "withdraw")
    eq({row["advisory_id"] for row in j.read(14)[0]}, {"zero-default"})
    j = TemporalJourney(http)
    j.advisory(0, "zero", eco, "lib", [bounds()])
    j.update(0, "zero", "exploit", since=0)


def late_scans_and_knowledge(http):
    j = TemporalJourney(http)
    eco = "plain"
    old, mid, new = VERSIONS[eco]
    lib = (eco, "lib")
    app = (eco, "app")
    for version in (old, mid, new):
        j.release(0, eco, "lib", version)
    j.release(0, eco, "app", old, [requirement("lib")])
    j.advisory(3, "A", eco, "lib", [bounds(None, new)])
    j.advisory(3, "B", eco, "lib", [bounds(None, new)], 80)
    j.scan(5, "d1", {lib: old})
    j.scan(10, "d1", {lib: mid})
    j.scan(10, "d2", {lib: old})
    j.change(20, "d1", criticality=5)
    error(http.post("/deployments/d1/scans", SCAN, {"day": 5, "packages": []}), 409, "stale_time")
    error(http.post("/deployments/d1/changes", OPS, {"day": 19, "criticality": 1}), 409, "stale_time")
    evidence = j.scan(6, "d1", {lib: new}, "fourteen")
    eq(evidence[1]["deployment"]["last_scan_day"], 10)
    eq(j.read(8)[0], [])
    eq(j.read(8, 14)[0][0]["opened_day"], 5)
    eq(j.read(8, 20)[0], [])
    j.scan(10, "d1", {lib: mid, app: old})
    row = j.read(10)[0][0]
    eq((row["opened_day"], row["via"]), (10, ["app"]))
    row = j.read(10, 10)[0][0]
    eq((row["opened_day"], row["via"]), (5, ["lib"]))
    j.read(20, 20, token=TEAMS["t1"], deployment="d1", ecosystem=eco, after="d1/A", limit=1)
    j.read(20, 20, ecosystem=eco, after="d1/A", limit=1)
    j.change(22, "d1", criticality=4)
    eq(j.read(8, 20)[0], [])
    eq(j.read(0, 0)[0], [])
    j.read(22, 22)
    for path in ("/summary", "/exposures"):
        for params in ({"known": 10}, {"as_of": 9, "known": 8}, {"as_of": 9, "known": 23},
                       {"as_of": 9, "known": "-1"}, {"as_of": 9, "known": ""},
                       {"as_of": 9, "known": "1.0"}, {"as_of": 9, "known": "true"},
                       {"as_of": 9, "known": "999999999999999999999999999"},
                       {"as_of": "bad", "known": "bad"}):
            error(http.get(path, **params))
    replay = {"day": 6, "packages": [package(*lib, new)]}
    eq(http.post("/deployments/d1/scans", SCAN, replay, "fourteen"), evidence)
    status, document = http.get("/_test/export", None)
    eq(status, 200)
    http.reset()
    eq(http.call("POST", "/_test/import", body=document), (204, None))
    for day, known in ((8, 14), (8, 20), (10, 10), (20, 22), (22, 22)):
        j.read(day, known)


def accepted_risk(http):
    j = TemporalJourney(http)
    eco = "plain"
    old, _, new = VERSIONS[eco]
    lib = (eco, "lib")
    other = (eco, "other")
    spare = (eco, "spare")
    for name in ("lib", "other"):
        j.release(0, eco, name, old)
        j.release(0, eco, name, new)
    j.release(0, eco, "spare", old)
    j.advisory(0, "A", eco, "lib", [bounds(None, new)], 95)
    j.advisory(0, "B", eco, "other", [bounds(None, new)], 95)
    j.scan(1, "d1", {lib: old, other: old})
    j.scan(1, "d2", {lib: old})
    j.update(3, "A", "exploit")
    base = {"day": 10, "deployment_id": "d1", "advisory_id": "A", "until": 12}
    error(http.call("POST", "/acceptances", OPS, body=base))
    for token in (SCAN, FEED):
        error(http.post("/acceptances", token, base), 403, "forbidden")
    error(http.post("/acceptances", TEAMS["t2"], base), 404, "not_found")
    error(http.post("/acceptances", OPS, dict(base, deployment_id="other")), 404, "not_found")
    for until in (9, None, True, "12", 12.5):
        error(http.post("/acceptances", OPS, dict(base, until=until)))
    refused = http.post("/acceptances", OPS, dict(base, advisory_id="unknown"), "not-exposed")
    error(refused, 409, "not_exposed")
    error(http.post("/acceptances", OPS, dict(base, advisory_id="B", deployment_id="d2")), 409, "not_exposed")
    primary = j.accept(10, "d1", "A", 17, TEAMS["t1"], "team-accept")
    j.accept(10, "d1", "A", 14)
    j.accept(10, "d2", "A", 10, TEAMS["t2"])
    rows, summary = j.read(10)
    eq([(r["accepted_until"], r["overdue"]) for r in rows], [(17, False), (None, True), (10, False)])
    eq((summary["open_exposures"], summary["exploited_open"], summary["risk"]), (3, 2, 1425))
    upgrades = j.plan(10, 5)
    assert any(u["deployment_id"] == "d1" and u["package"] == "other" for u in upgrades), upgrades
    j.read(10)
    # The team skips the planned upgrades. A later scan reports the versions actually running.
    j.scan(11, "d1", {lib: old, other: old, spare: old})
    eq(j.read()[0][0]["version"], old)
    eq(j.read()[0][-1]["accepted_until"], None)
    # An acceptance belongs to the deployment/advisory pair and survives a reopened episode.
    j.scan(12, "d1", {lib: new, other: old})
    j.scan(13, "d1", {lib: old, other: old})
    row = j.read()[0][0]
    eq((row["opened_day"], row["accepted_until"]), (13, 17))
    j.change(21, "d1", criticality=5)
    eq(j.read(17)[0][0]["accepted_until"], 17)
    eq(j.read(18)[0][0]["accepted_until"], None)
    eq(j.read(21)[0][0]["overdue"], True)
    eq(http.post("/acceptances", TEAMS["t1"], dict(base, until=17), "team-accept"), primary)
    error(http.post("/acceptances", TEAMS["t1"], dict(base, until=18), "team-accept"), 409,
          "idempotency_key_reuse")
    eq(http.post("/acceptances", OPS, dict(base, advisory_id="unknown"), "not-exposed"), refused)
    status, exported = http.get("/_test/export", None)
    eq(status, 200)
    http.reset()
    eq(http.call("POST", "/_test/import", body=exported), (204, None))
    j.read(10, 21)
    j.read()
    eq(http.post("/acceptances", TEAMS["t1"], dict(base, until=17), "team-accept"), primary)
    eq(http.post("/acceptances", OPS, dict(base, advisory_id="unknown"), "not-exposed"), refused)


def concurrent_retries(http):
    j = TemporalJourney(http)
    eco = "plain"
    old = VERSIONS[eco][0]
    j.release(0, eco, "lib", old)
    j.advisory(0, "A", eco, "lib", [bounds()])
    j.scan(0, "d1", {(eco, "lib"): old})
    for path, token, body, status in (
        ("/advisories/A/amendments", FEED, {"day": 1, "severity": 89}, 200),
        ("/acceptances", TEAMS["t1"], {"day": 2, "deployment_id": "d1", "advisory_id": "A", "until": 3}, 201),
        ("/advisories/A/withdrawal", FEED, {"day": 3}, 200),
    ):
        with ThreadPoolExecutor(max_workers=12) as pool:
            responses = list(pool.map(lambda _: http.post(path, token, body, key="shared-" + path), range(12)))
        eq([r[0] for r in responses], [status] * 12)
        eq(responses, [responses[0]] * 12)
    eq(http.get("/exposures"), (200, {"exposures": [], "has_more": False}))


def stage3_recipe():
    w = "wren"
    old, mid, _ = VERSIONS[w]
    legacy_lib = package(w, "lib", old)
    app = package(w, "app", old)
    return [
        ("/releases", FEED, dict(app, day=1, requires=[requirement("lib")]), "m-app", 201),
        ("/releases", FEED, dict(legacy_lib, day=1), "m-lib", 201),
        ("/releases", FEED, dict(legacy_lib, day=1, version=mid), "m-target", 201),
        ("/advisories", FEED, {"day": 2, "advisory_id": "A", "ecosystem": w, "package": "lib",
                              "ranges": [bounds(None, mid)], "severity": 90, "likelihood": 100}, "m-advisory", 201),
        ("/deployments/d1/scans", SCAN, {"day": 3, "packages": [legacy_lib, app]}, "m-scan", 200),
        ("/advisories/A/exploited", FEED, {"day": 5}, "m-exploit", 200),
        ("/plans", OPS, {"day": 6, "slots": 1}, "m-plan", 201),
        ("/releases", FEED, dict(legacy_lib, day=6), "m-refused", 409),
        ("/tokens", OPS, {"role": "feed", "token": "legacy-new-feed", "day": 6}, "m-token", 200),
    ]


def capture_stage3(http):
    http.reset()
    completed = []
    for path, token, body, key, status in stage3_recipe():
        result = http.post(path, token, body, key)
        eq(result[0], status, result)
        completed.append(result)
    status, document = http.get("/_test/export", None)
    eq(status, 200)
    return {"stage": 3, "document": document, "completed": completed}


def stage3_import(http, fixture):
    if fixture is None:
        raise CoverageUnavailable("Missing genuine Stage 3 export from the frozen capture recipe")
    eq(fixture["stage"], 3)
    calls = stage3_recipe()
    eq(len(fixture["completed"]), len(calls))
    http.reset()
    eq(http.call("POST", "/_test/import", body=fixture["document"]), (204, None))
    for (path, token, body, key, status), response in zip(calls, fixture["completed"]):
        eq(response[0], status)
        eq(http.post(path, "legacy-new-feed" if token == FEED else token, body, key),
           tuple(response), (path, key, "exact pre-export replay"))
    advisory = next(r[1]["advisory"] for r in reversed(fixture["completed"]) if "advisory" in r[1])
    eq(http.get("/advisories/A"), (200, {"advisory": dict(advisory, amended_day=None, withdrawn_day=None)}))
    old, mid, _ = VERSIONS["wren"]
    exposure = dict(package("wren", "lib", old), deployment_id="d1", advisory_id="A", opened_day=3,
                    fix_by=10, exploited=True, overdue=False, via=["app"], accepted_until=None)
    eq(http.get("/exposures", as_of=6, known=6), (200, {"exposures": [exposure], "has_more": False}))
    eq(http.get("/exposures", as_of=3, known=6),
       (200, {"exposures": [dict(exposure, exploited=False)], "has_more": False}))
    for path in ("/exposures", "/summary"):
        error(http.get(path, as_of=5, known=5))
        error(http.get(path, as_of=6, known=7))
    error(http.post("/deployments/d1/scans", SCAN, {"day": 5, "packages": []}), 409, "stale_time")
    prior = fixture["completed"][4][1]["deployment"]
    eq(http.get("/deployments/d1"), (200, {"deployment": prior}))
    eq(http.get("/summary", as_of=6, known=6),
       (200, {"day": 6, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 2700}))
    # Advance the quarter, then accept a newly submitted scan at the import floor.
    eq(http.post("/deployments/d1/changes", OPS, {"day": 7, "criticality": 4})[0], 200)
    error(http.post("/deployments/d1/scans", SCAN, {"day": 5, "packages": []}), 409, "stale_time")
    upgraded = [package("wren", "app", old), package("wren", "lib", mid)]
    eq(http.post("/deployments/d1/scans", SCAN, {"day": 6, "packages": upgraded}),
       (200, {"deployment": dict(prior, criticality=4, packages=upgraded, last_scan_day=6)}))
    eq(http.get("/exposures", as_of=6, known=6), (200, {"exposures": [exposure], "has_more": False}))
    eq(http.get("/exposures", as_of=6, known=7), (200, {"exposures": [], "has_more": False}))
    eq(http.get("/exposures", as_of=6), (200, {"exposures": [], "has_more": False}))


def temporal_differential(http, seed, steps):
    rng = random.Random(seed)
    j = TemporalJourney(http)
    ecos = ("plain", "wren")
    names = ("api", "lib")
    for eco in ecos:
        for name in names:
            for version in VERSIONS[eco]:
                reqs = []
                if name == "api" and rng.random() < .75:
                    reqs = [requirement("lib", hi=rng.choice(VERSIONS[eco][1:]))]
                j.release(0, eco, name, version, reqs)
        j.advisory(0, eco, eco, "lib", [bounds(None, VERSIONS[eco][1])])
    for did in ("d1", "d2"):
        j.scan(1, did, {(eco, name): VERSIONS[eco][0] for eco in ecos for name in names})
    planned = set()
    for i in range(steps):
        current = j.timeline.highest
        day = current + rng.choice((0, 0, 1, 3, 5))
        did = rng.choice(("d1", "d2"))
        eco = rng.choice(ecos)
        records = j.timeline.snapshot(current)[1]
        alive = [aid for aid, adv in records.items() if adv["withdrawn_day"] is None]
        op = rng.choice(("scan", "late", "late", "advisory", "amend", "exploit", "withdraw",
                         "accept", "change", "plan", "plan"))
        if op in ("scan", "late"):
            if op == "late":
                day = rng.randint(max(0, current - 14), current)
            inventory = {(e, n): rng.choice(VERSIONS[e]) for e in ecos for n in names if rng.random() < .8}
            j.scan(day, did, inventory)
        elif op == "advisory":
            j.advisory(day, f"A{i}", eco, "lib", [bounds(None, rng.choice(VERSIONS[eco][1:]))],
                       rng.choice((39, 40, 69, 70, 89, 90)))
        elif op == "amend" and alive:
            aid = rng.choice(alive)
            v = VERSIONS[records[aid]["ecosystem"]]
            j.update(day, aid, "amend", ranges=[bounds(None, rng.choice(v[1:]))], severity=rng.choice((39, 90)))
        elif op == "withdraw" and alive:
            j.update(day, rng.choice(alive), "withdraw")
        elif op == "exploit":
            eligible = [aid for aid in alive if records[aid]["exploited_day"] is None]
            if eligible:
                aid = rng.choice(eligible)
                j.update(day, aid, "exploit", since=rng.randint(records[aid]["published_day"], day))
        elif op == "accept":
            rows = j.timeline.snapshot(day)[2]
            if rows:
                row = rng.choice(rows)
                j.accept(day, row["deployment_id"], row["advisory_id"], day + rng.randint(0, 15))
        elif op == "change":
            j.change(day, did, criticality=rng.randint(1, 5))
        elif op == "plan" and day not in planned:
            upgrades = j.plan(day, rng.randint(0, 4))
            planned.add(day)
            if upgrades and rng.random() < 0.5:
                model = j.timeline.replay(day)[0]
                for target in ("d1", "d2"):
                    changes = {(u["ecosystem"], u["package"]): u["version"] for u in upgrades
                               if u["deployment_id"] == target}
                    if changes and rng.random() < 0.8:
                        j.scan(day, target, {**model.inventory[target], **changes})
        now = j.timeline.highest
        effective = rng.randint(0, now)
        known = rng.randint(effective, now)
        try:
            j.read()
            j.read(effective)
            j.read(effective, known)
        except AssertionError as exc:
            raise AssertionError(f"seed={seed} step={i} op={op} as_of={effective} known={known}: {exc}") from exc


def temporal_self_test():
    t = Timeline()
    eco = "plain"
    old, mid, new = VERSIONS[eco]
    identity = (eco, "lib")
    for v in (old, mid, new):
        t.append(0, "release", (identity, v, []))
    t.append(2, "advisory", ("A", dict(package(*identity, old), ranges=[bounds(None, new)], severity=95)))
    t.append(4, "scan", ("d1", {identity: old}))
    t.append(9, "scan", ("d1", {identity: mid}))
    t.append(15, "change", ("d1", {"criticality": 5}))
    t.append(6, "scan", ("d1", {identity: new}))
    eq(t.snapshot(8)[2], [])
    eq(t.snapshot(8, 9)[2][0]["opened_day"], 4)
    eq(t.snapshot(9, 15)[2][0]["opened_day"], 9)
    t.append(15, "exploit", ("A", 8))
    eq(t.snapshot(9, 14)[2][0]["exploited"], False)
    eq(t.snapshot(9, 15)[2][0]["exploited"], True)
    t.append(16, "accept", ("d1", "A", 20))
    t.append(17, "accept", ("d1", "A", 18))
    eq(t.snapshot(17)[2][0]["accepted_until"], 20)
    eq(t.snapshot(17)[3]["risk"], 0)
    t.check_plan(17, 1, {"day": 17, "slots": 1, "upgrades": []})
    t.append(21, "amend", ("A", {"severity": 70}))
    eq(t.snapshot(21)[2][0]["fix_by"], 39)
    eq(t.snapshot(20)[2][0]["fix_by"], 16)
    t.append(22, "withdraw", "A")
    eq(t.snapshot(22)[2], [])
    eq(t.snapshot(21)[2][0]["accepted_until"], None)
    calls = stage3_recipe()
    eq([c[2]["day"] for c in calls], sorted(c[2]["day"] for c in calls))
    eq(len({c[3] for c in calls}), len(calls))
    print("PASS temporal_self_test: effective moments, knowledge cutoffs, flags, plans, severity and acceptance")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default=os.getenv("BASE_URL", "http://localhost:8080"))
    parser.add_argument("--case")
    parser.add_argument("--seed", type=int, action="append")
    parser.add_argument("--steps", type=int, default=36)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--capture-legacy", type=int, choices=(1, 2, 3))
    parser.add_argument("--stage1-fixture", default=os.getenv("STAGE1_FIXTURE"))
    parser.add_argument("--stage2-fixture", default=os.getenv("STAGE2_FIXTURE"))
    parser.add_argument("--stage3-fixture", default=os.getenv("STAGE3_FIXTURE"))
    args = parser.parse_args()
    if args.self_test:
        self_test()
        temporal_self_test()
        return 0
    http = HTTP(args.base_url)
    if args.capture_legacy:
        capture = capture_stage3(http) if args.capture_legacy == 3 else capture_legacy(http, args.capture_legacy)
        print(json.dumps(capture, sort_keys=True, separators=(",", ":")))
        return 0

    def fixture(path):
        if path is None:
            return None
        with open(path, encoding="utf-8") as stream:
            return json.load(stream)

    tests = {check.__name__: (check, InheritedHTTP) for check in (
        requirement_contract, graph_and_history, joint_plans, ecosystem_bounds, inherited_runtime, concurrency, dashboard
    )}
    tests["stage1_import"] = (lambda h: legacy_import(h, 1, fixture(args.stage1_fixture)), InheritedHTTP)
    tests["stage2_import"] = (lambda h: legacy_import(h, 2, fixture(args.stage2_fixture)), InheritedHTTP)
    for seed in (5603, 11093, 32801):
        tests[f"inherited_differential_{seed}"] = (lambda h, seed=seed: differential(h, seed, args.steps), InheritedHTTP)
    tests.update({check.__name__: (check, HTTP) for check in (
        advisory_revisions, late_scans_and_knowledge, accepted_risk, concurrent_retries
    )})
    tests["stage3_import"] = (lambda h: stage3_import(h, fixture(args.stage3_fixture)), HTTP)
    for seed in args.seed or (7403, 16057, 48119):
        tests[f"temporal_differential_{seed}"] = (lambda h, seed=seed: temporal_differential(h, seed, args.steps), HTTP)
    if args.case:
        if args.case not in tests:
            parser.error(f"unknown case {args.case!r}, available: {', '.join(tests)}")
        tests = {args.case: tests[args.case]}
    failed, blocked = 0, 0
    for name, (check, client) in tests.items():
        http = client(args.base_url)
        try:
            check(http)
        except CoverageUnavailable as exc:
            blocked += 1
            print(f"BLOCKED {name}: {exc}", flush=True)
        except Exception as exc:
            failed += 1
            print(f"FAIL {name}: {type(exc).__name__}: {exc}", flush=True)
            print("REPLAY " + json.dumps(http.trace, separators=(",", ":")), flush=True)
        else:
            print(f"PASS {name}", flush=True)
    print(f"STAGE 4 {len(tests) - failed - blocked} passed, {failed} failed, {blocked} blocked", flush=True)
    return 1 if failed else (2 if blocked else 0)


if __name__ == "__main__":
    sys.exit(main())
