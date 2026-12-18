#!/usr/bin/env python3
"""Stage 1 Spec-Only Acceptance Suite & Reference Model (<=16KB)."""
import concurrent.futures as cf
import copy
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

VER_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")

def pv(v):
    m = VER_RE.match(v)
    if not m:
        raise ValueError(v)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))

def in_range(v, r):
    i = pv(r["introduced"]) if r["introduced"] is not None else None
    f = pv(r["fixed"]) if r["fixed"] is not None else None
    return (i is None or v >= i) and (f is None or v < f)

def in_ranges(v, rs):
    return any(in_range(v, r) for r in rs)

def fb_delta(sev):
    return 7 if sev >= 90 else (30 if sev >= 70 else (90 if sev >= 40 else 180))

class Model:
    def __init__(self):
        self.day = 0
        self.teams = {}
        self.feed_tok = self.scan_tok = self.ops_tok = ""
        self.used_toks = set()
        self.deps = {}
        self.rels = {}
        self.advs = {}
        self.exps = {}
        self.plans = {}

    def reset(self, b):
        self.day = 0
        self.teams = {t["team_id"]: t["token"] for t in b["teams"]}
        self.feed_tok, self.scan_tok, self.ops_tok = b["feed_token"], b["scanner_token"], b["ops_token"]
        self.used_toks = set(self.teams.values()) | {self.feed_tok, self.scan_tok, self.ops_tok}
        self.deps = {
            d["deployment_id"]: {
                "deployment_id": d["deployment_id"], "team_id": d["team_id"],
                "criticality": d["criticality"], "windows": list(d["windows"]),
                "packages": {}, "last_scan_day": None,
            } for d in b["deployments"]
        }
        self.rels, self.advs, self.exps, self.plans = {}, {}, {}, {}

    def add_rel(self, pkg, ver, d):
        self.day = max(self.day, d)
        self.rels[(pkg, ver)] = d

    def add_adv(self, aid, pkg, ranges, sev, lik, d):
        self.day = max(self.day, d)
        self.advs[aid] = {
            "advisory_id": aid, "package": pkg, "ranges": copy.deepcopy(ranges),
            "severity": sev, "likelihood": lik, "published_day": d, "exploited_day": None,
        }
        for did, dep in self.deps.items():
            if pkg in dep["packages"] and in_ranges(pv(dep["packages"][pkg]), ranges):
                self.exps[(did, aid)] = {
                    "deployment_id": did, "advisory_id": aid, "package": pkg,
                    "version": dep["packages"][pkg], "opened_day": d, "fix_by": d + fb_delta(sev),
                }

    def exploited(self, aid, d):
        self.day = max(self.day, d)
        self.advs[aid]["exploited_day"] = d

    def scan(self, did, pkgs, d):
        self.day = max(self.day, d)
        dep = self.deps[did]
        dep["packages"] = {p["package"]: p["version"] for p in pkgs}
        dep["last_scan_day"] = d
        for aid, adv in self.advs.items():
            k, pkg = (did, aid), adv["package"]
            v = dep["packages"].get(pkg)
            if v is not None and in_ranges(pv(v), adv["ranges"]):
                if k in self.exps:
                    self.exps[k]["version"] = v
                else:
                    self.exps[k] = {
                        "deployment_id": did, "advisory_id": aid, "package": pkg,
                        "version": v, "opened_day": d, "fix_by": d + fb_delta(adv["severity"]),
                    }
            else:
                self.exps.pop(k, None)

    def change(self, did, d, crit=None, wins=None):
        self.day = max(self.day, d)
        if crit is not None:
            self.deps[did]["criticality"] = crit
        if wins is not None:
            self.deps[did]["windows"] = list(wins)

    def validate_plan(self, d, slots, upgs):
        if len(upgs) > slots:
            return f"len(upgrades)={len(upgs)} > {slots}"
        seen = set()
        for u in upgs:
            did, pkg, ver = u.get("deployment_id"), u.get("package"), u.get("version")
            if did not in self.deps:
                return f"unknown dep {did}"
            dep = self.deps[did]
            if (d % 7) not in dep["windows"]:
                return f"{did} window excludes day {d}"
            if pkg not in dep["packages"]:
                return f"{did} does not run {pkg}"
            if (pkg, ver) not in self.rels:
                return f"unreleased {(pkg, ver)}"
            if pv(ver) <= pv(dep["packages"][pkg]):
                return f"{ver} <= {dep['packages'][pkg]}"
            if (did, pkg) in seen:
                return f"dup {(did, pkg)}"
            seen.add((did, pkg))
        if len(upgs) < slots:
            for (did, aid), _ in self.exps.items():
                dep = self.deps[did]
                pkg = self.advs[aid]["package"]
                if (d % 7) not in dep["windows"] or (did, pkg) in seen:
                    continue
                cur = pv(dep["packages"][pkg])
                rs = self.advs[aid]["ranges"]
                for rp, rv in self.rels:
                    if rp == pkg and pv(rv) > cur and not in_ranges(pv(rv), rs):
                        return f"missed closure {(did, pkg, rv)} for {aid}"
        return None

    def get_dep(self, did):
        d = self.deps[did]
        return {
            "deployment_id": d["deployment_id"], "team_id": d["team_id"],
            "criticality": d["criticality"], "windows": list(d["windows"]),
            "packages": [{"package": p, "version": d["packages"][p]} for p in sorted(d["packages"])],
            "last_scan_day": d["last_scan_day"],
        }

    def get_exps(self, team_id=None, did=None, limit=100, after=None):
        ak = tuple(after.split("/", 1)) if after else None
        out = []
        for k in sorted(self.exps):
            d_id, a_id = k
            if team_id and self.deps[d_id]["team_id"] != team_id:
                continue
            if did and d_id != did:
                continue
            if ak and k <= ak:
                continue
            e, a = self.exps[k], self.advs[a_id]
            out.append({
                "deployment_id": d_id, "advisory_id": a_id, "package": e["package"],
                "version": e["version"], "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                "exploited": a["exploited_day"] is not None, "overdue": self.day > e["fix_by"],
            })
        return {"exposures": out[:limit], "has_more": len(out) > limit}

    def summary(self):
        d = self.day
        ov = ex = risk = 0
        for (did, aid), e in self.exps.items():
            dep, adv = self.deps[did], self.advs[aid]
            is_ov = d > e["fix_by"]
            is_ex = adv["exploited_day"] is not None and adv["exploited_day"] <= d
            ov += int(is_ov)
            ex += int(adv["exploited_day"] is not None)
            risk += dep["criticality"] * adv["severity"] * (10 if is_ex else 1) * (5 if is_ov else 1)
        return {"day": d, "open_exposures": len(self.exps), "overdue": ov, "exploited_open": ex, "risk": risk}

class Client:
    def __init__(self, base):
        self.base = base.rstrip("/")

    def req(self, method, path, tok=None, body=None, raw=None, ikey=None, timeout=2.0):
        hdrs = {}
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        if data is not None:
            hdrs["Content-Type"] = "application/json"
        if tok is not None:
            hdrs["Authorization"] = f"Bearer {tok}"
        if ikey is not None:
            hdrs["Idempotency-Key"] = ikey
        r = urllib.request.Request(f"{self.base}{path}", data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(r, timeout=timeout) as resp:
                b = resp.read()
                return resp.status, (json.loads(b.decode()) if b else None)
        except urllib.error.HTTPError as e:
            b = e.read()
            try:
                return e.code, (json.loads(b.decode()) if b else None)
            except Exception:
                return e.code, b.decode(errors="replace")

def eq(a, b, msg=""):
    if a != b:
        raise AssertionError(f"{msg}: expected {b!r}, got {a!r}")

def err(s, b, es, ec, msg=""):
    if s != es or not isinstance(b, dict) or not isinstance(b.get("error"), dict):
        raise AssertionError(f"{msg}: expected {es}/{ec}, got {s}/{b!r}")
    if b["error"].get("code") != ec or not isinstance(b["error"].get("message"), str) or not b["error"]["message"]:
        raise AssertionError(f"{msg}: expected code {ec}, got {b!r}")

def base_reset():
    return {
        "teams": [{"team_id": "t1", "token": "tok-t1"}, {"team_id": "t2", "token": "tok-t2"}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1, 4]},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "tok-feed", "scanner_token": "tok-scan", "ops_token": "tok-ops",
    }

def do_reset(c, m, p=None):
    p = p or base_reset()
    s, _ = c.req("POST", "/_test/reset", body=p, timeout=10.0)
    eq(s, 204, "reset")
    m.reset(p)

def t_health_reset(c):
    s, _ = c.req("GET", "/health")
    eq(s, 200, "health")
    m = Model()
    do_reset(c, m)
    s, _ = c.req("POST", "/releases", tok="tok-feed", ikey="r1", body={"package": "libz", "version": "1.0.0", "day": 1})
    eq(s, 201, "seed release")
    bads = [
        b"{bad",
        {"teams": [], "deployments": [], "feed_token": "", "scanner_token": "s", "ops_token": "o"},
        {"teams": [{"team_id": "t1", "token": "x"}], "deployments": [], "feed_token": "x", "scanner_token": "s", "ops_token": "o"},
        {"teams": [{"team_id": "t1", "token": "t"}], "deployments": [{"deployment_id": "d1", "team_id": "missing", "criticality": 3, "windows": [0]}], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
        {"teams": [{"team_id": "t1", "token": "t"}], "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 6, "windows": [0]}], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
        {"teams": [{"team_id": "t1", "token": "t"}], "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 0]}], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
        {"teams": [{"team_id": "t1", "token": "t"}], "deployments": [], "feed_token": "f", "scanner_token": "s", "ops_token": "o", "extra": 1},
    ]
    for i, bad in enumerate(bads):
        s, b = c.req("POST", "/_test/reset", raw=bad if isinstance(bad, bytes) else None, body=None if isinstance(bad, bytes) else bad, timeout=10.0)
        err(s, b, 422, "validation_failed", f"bad reset {i}")
    s, b = c.req("POST", "/releases", tok="tok-feed", ikey="r2", body={"package": "libz", "version": "1.0.0", "day": 1})
    err(s, b, 409, "already_released", "reset failure preserved state")

def t_auth_order(c):
    m = Model()
    do_reset(c, m)
    err(*c.req("GET", "/summary"), 401, "unauthenticated", "no tok")
    err(*c.req("GET", "/summary", tok="bad"), 401, "unauthenticated", "bad tok")
    err(*c.req("POST", "/deployments/missing/scans", tok="bad", raw=b"{"), 401, "unauthenticated", "401 before 404/422")
    err(*c.req("POST", "/deployments/missing/scans", tok="tok-t1", raw=b"{"), 403, "forbidden", "403 before 404/422")
    err(*c.req("GET", "/advisories/missing", tok="tok-feed"), 403, "forbidden", "403 before 404")
    err(*c.req("POST", "/deployments/missing/scans", tok="tok-scan", ikey="k1", raw=b"{"), 404, "not_found", "404 before 422")
    err(*c.req("GET", "/deployments/d2", tok="tok-t1"), 404, "not_found", "cross-team dep")
    err(*c.req("GET", "/exposures?deployment_id=d2", tok="tok-t1"), 404, "not_found", "cross-team exp")
    s, b = c.req("GET", "/deployments/d1", tok="tok-t1")
    eq((s, b), (200, {"deployment": m.get_dep("d1")}), "own dep")

def t_validation_stale(c):
    m = Model()
    do_reset(c, m)
    for i, v in enumerate(["1.2", "1.2.3.4", "01.0.0", "v1.0.0", "1.0.0-a", "1000000000.0.0", "-1.0.0"]):
        err(*c.req("POST", "/releases", tok="tok-feed", ikey=f"bv{i}", body={"package": "libz", "version": v, "day": 0}), 422, "validation_failed", v)
    for i, p in enumerate(["", "-a", "A", "a_b", "a"*65, "a.b"]):
        err(*c.req("POST", "/releases", tok="tok-feed", ikey=f"bp{i}", body={"package": p, "version": "1.0.0", "day": 0}), 422, "validation_failed", p)
    err(*c.req("POST", "/releases", tok="tok-feed", ikey="ef", body={"package": "libz", "version": "1.0.0", "day": 0, "x": 1}), 422, "validation_failed", "extra")
    err(*c.req("POST", "/releases", tok="tok-feed", ikey="bl", body={"package": "libz", "version": "1.0.0", "day": True}), 422, "validation_failed", "bool day")
    eq(c.req("POST", "/releases", tok="tok-feed", ikey="r9", body={"package": "libz", "version": "1.9.0", "day": 0})[0], 201)
    eq(c.req("POST", "/releases", tok="tok-feed", ikey="r10", body={"package": "libz", "version": "1.10.0", "day": 0})[0], 201)
    err(*c.req("POST", "/advisories", tok="tok-feed", ikey="abr", body={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.10.0", "fixed": "1.9.0"}], "severity": 50, "likelihood": 1, "day": 0}), 422, "validation_failed", "1.10>=1.9")
    err(*c.req("POST", "/deployments/d1/scans", tok="tok-scan", ikey="sf", body={"day": 100, "packages": [{"package": "libz", "version": "1.0.0"}]}), 409, "unknown_release", "fail day 100")
    eq(c.req("POST", "/releases", tok="tok-feed", ikey="r5", body={"package": "libz", "version": "2.0.0", "day": 5})[0], 201)
    err(*c.req("POST", "/releases", tok="tok-feed", ikey="r4", body={"package": "libz", "version": "2.1.0", "day": 4}), 409, "stale_time", "day 4 < 5")

def t_tokens_idem(c):
    m = Model()
    do_reset(c, m)
    err(*c.req("POST", "/releases", tok="tok-feed", body={"package": "libz", "version": "1.0.0", "day": 1}), 422, "validation_failed", "no ikey")
    err(*c.req("POST", "/releases", tok="tok-feed", ikey="", body={"package": "libz", "version": "1.0.0", "day": 1}), 422, "validation_failed", "empty ikey")
    err(*c.req("POST", "/releases", tok="tok-feed", ikey="x"*201, body={"package": "libz", "version": "1.0.0", "day": 1}), 422, "validation_failed", "long ikey")
    b1 = {"package": "libz", "version": "1.0.0", "day": 2}
    s1, r1 = c.req("POST", "/releases", tok="tok-feed", ikey="k1", body=b1)
    eq(s1, 201, "rel 1")
    eq(c.req("POST", "/releases", tok="tok-feed", ikey="k2", body={"package": "libz", "version": "2.0.0", "day": 10})[0], 201)
    eq(c.req("POST", "/releases", tok="tok-feed", ikey="k1", body=b1), (s1, r1), "replay before stale_time")
    err(*c.req("POST", "/releases", tok="tok-feed", ikey="k1", body={"package": "libz", "version": "3.0.0", "day": 10}), 409, "idempotency_key_reuse", "diff body")
    err(*c.req("POST", "/advisories", tok="tok-feed", ikey="k1", body={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 80, "likelihood": 1, "day": 10}), 409, "idempotency_key_reuse", "diff path")
    s_f, b_f = c.req("POST", "/releases", tok="tok-feed", ikey="kf", body=b1)
    err(s_f, b_f, 409, "already_released", "refusal")
    eq(c.req("POST", "/releases", tok="tok-feed", ikey="kf", body=b1), (s_f, b_f), "refusal replay")
    s, b = c.req("POST", "/tokens", tok="tok-ops", ikey="t1", body={"role": "feed", "token": "tok-feed-2", "day": 11})
    eq((s, b), (200, {"token": {"role": "feed", "day": 11}}), "rotate feed")
    err(*c.req("POST", "/releases", tok="tok-feed", ikey="ko", body={"package": "libz", "version": "3.0.0", "day": 11}), 401, "unauthenticated", "old tok")
    err(*c.req("POST", "/tokens", tok="tok-ops", ikey="t2", body={"team_id": "t1", "token": "tok-feed", "day": 11}), 409, "token_taken", "reused tok")
    eq(c.req("POST", "/releases", tok="tok-feed-2", ikey="k1", body=b1), (s1, r1), "ikey kept after rotation")
    err(*c.req("POST", "/tokens", tok="tok-ops", ikey="tb1", body={"role": "feed", "team_id": "t1", "token": "x", "day": 11}), 422, "validation_failed", "both")
    err(*c.req("POST", "/tokens", tok="tok-ops", ikey="tb2", body={"role": "ops", "token": "x", "day": 11}), 422, "validation_failed", "ops role")
    err(*c.req("POST", "/tokens", tok="tok-ops", ikey="tb3", body={"team_id": "none", "token": "x", "day": 11}), 404, "not_found", "unknown team")

def t_flow_export_import(c):
    m = Model()
    do_reset(c, m)
    for i, (p, v) in enumerate([("libz", "1.0.0"), ("libz", "1.1.0"), ("libz", "1.2.0"), ("openssl", "3.0.0")]):
        eq(c.req("POST", "/releases", tok="tok-feed", ikey=f"r{i}", body={"package": p, "version": v, "day": 0})[0], 201)
        m.add_rel(p, v, 0)
    pkgs = [{"package": "openssl", "version": "3.0.0"}, {"package": "libz", "version": "1.0.0"}]
    s, b = c.req("POST", "/deployments/d1/scans", tok="tok-scan", ikey="s1", body={"day": 1, "packages": pkgs})
    m.scan("d1", pkgs, 1)
    eq((s, b), (200, {"deployment": m.get_dep("d1")}), "scan sorted")
    eq(c.req("POST", "/advisories", tok="tok-feed", ikey="a1", body={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 90, "likelihood": 500, "day": 2})[0], 201)
    m.add_adv("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 90, 500, 2)
    pkgs2 = [{"package": "libz", "version": "1.1.0"}, {"package": "openssl", "version": "3.0.0"}]
    eq(c.req("POST", "/deployments/d1/scans", tok="tok-scan", ikey="s2", body={"day": 3, "packages": pkgs2})[0], 200)
    m.scan("d1", pkgs2, 3)
    eq(c.req("GET", "/exposures", tok="tok-t1"), (200, m.get_exps(team_id="t1")), "continuing exp")
    eq(c.req("POST", "/deployments/d1/changes", tok="tok-ops", ikey="c1", body={"day": 4, "criticality": 5})[0], 200)
    m.change("d1", 4, crit=5)
    eq(c.req("POST", "/advisories/A1/exploited", tok="tok-feed", ikey="e1", body={"day": 5})[0], 200)
    m.exploited("A1", 5)
    eq(c.req("GET", "/summary", tok="tok-ops"), (200, m.summary()), "summary d5")
    s, b = c.req("POST", "/plans", tok="tok-ops", ikey="p10", body={"day": 10, "slots": 5})
    eq(s, 201, "plan d10")
    upgs = b["plan"]["upgrades"]
    e = m.validate_plan(10, 5, upgs)
    if e:
        raise AssertionError(e)
    m.plans[10] = b["plan"]
    eq(upgs, [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}], "plan upgrade")
    err(*c.req("POST", "/plans", tok="tok-ops", ikey="p10d", body={"day": 10, "slots": 5}), 409, "already_planned", "dup plan")
    eq(c.req("GET", "/summary", tok="tok-ops"), (200, m.summary()), "summary d10")
    s, exp_doc = c.req("GET", "/_test/export", tok="tok-ops", timeout=10.0)
    eq(s, 200, "export")
    do_reset(c, Model())
    err(*c.req("POST", "/_test/import", body={"bad": 1}, timeout=10.0), 422, "validation_failed", "bad import")
    eq(c.req("GET", "/summary", tok="tok-ops")[1]["open_exposures"], 0, "unchanged after bad import")
    eq(c.req("POST", "/_test/import", body=exp_doc, timeout=10.0)[0], 204, "import")
    eq(c.req("GET", "/summary", tok="tok-ops"), (200, m.summary()), "restored summary")
    eq(c.req("POST", "/plans", tok="tok-ops", ikey="p10", body={"day": 10, "slots": 5})[1]["plan"]["upgrades"], upgs, "restored ikey")

def t_differential(c, seed=20261218, steps=120):
    rng = random.Random(seed)
    m = Model()
    teams = [{"team_id": f"team-{i}", "token": f"tok-t-{i}"} for i in range(4)]
    deps = [{"deployment_id": f"dep-{i:02d}", "team_id": teams[i % 4]["team_id"], "criticality": rng.randint(1, 5), "windows": sorted(rng.sample(range(7), rng.randint(1, 4)))} for i in range(10)]
    do_reset(c, m, {"teams": teams, "deployments": deps, "feed_token": "tf", "scanner_token": "ts", "ops_token": "to"})
    pkgs, vers = ["alpha", "bravo", "charlie", "delta"], ["0.1.0", "0.2.0", "1.0.0", "1.2.0", "1.10.0", "2.0.0"]
    day = adv_i = kc = 0
    for st in range(steps):
        if rng.random() < 0.35:
            day += rng.randint(1, 3)
        op = rng.choices(["rel", "adv", "exp", "scan", "chg", "plan", "exps", "sum"], [20, 15, 8, 25, 8, 12, 6, 6])[0]
        kc += 1
        ik = f"d-{seed}-{kc}"
        if op == "rel":
            p, v = rng.choice(pkgs), rng.choice(vers)
            s, b = c.req("POST", "/releases", tok=m.feed_tok, ikey=ik, body={"package": p, "version": v, "day": day})
            if (p, v) in m.rels:
                err(s, b, 409, "already_released", f"st {st}")
            else:
                eq(s, 201, f"st {st} rel")
                m.add_rel(p, v, day)
        elif op == "adv":
            adv_i += 1
            aid, p = f"A-{adv_i:03d}", rng.choice(pkgs)
            v1, v2 = sorted(rng.sample(vers, 2), key=pv)
            rs = [{"introduced": v1, "fixed": v2}]
            sev, lik = rng.choice([20, 50, 75, 95]), rng.randint(0, 1000)
            s, _ = c.req("POST", "/advisories", tok=m.feed_tok, ikey=ik, body={"advisory_id": aid, "package": p, "ranges": rs, "severity": sev, "likelihood": lik, "day": day})
            eq(s, 201, f"st {st} adv")
            m.add_adv(aid, p, rs, sev, lik, day)
        elif op == "exp" and m.advs:
            aid = rng.choice(list(m.advs))
            s, b = c.req("POST", f"/advisories/{aid}/exploited", tok=m.feed_tok, ikey=ik, body={"day": day})
            if m.advs[aid]["exploited_day"] is not None:
                err(s, b, 409, "already_exploited", f"st {st}")
            else:
                eq(s, 200, f"st {st} exp")
                m.exploited(aid, day)
        elif op == "scan":
            did = rng.choice(list(m.deps))
            by_p = {}
            for p, v in m.rels:
                by_p.setdefault(p, []).append(v)
            if not by_p:
                continue
            sp = [{"package": p, "version": rng.choice(by_p[p])} for p in rng.sample(list(by_p), rng.randint(0, len(by_p)))]
            s, b = c.req("POST", f"/deployments/{did}/scans", tok=m.scan_tok, ikey=ik, body={"day": day, "packages": sp})
            m.scan(did, sp, day)
            eq((s, b), (200, {"deployment": m.get_dep(did)}), f"st {st} scan")
        elif op == "chg":
            did = rng.choice(list(m.deps))
            cr, wi = rng.randint(1, 5), sorted(rng.sample(range(7), rng.randint(1, 4)))
            eq(c.req("POST", f"/deployments/{did}/changes", tok=m.ops_tok, ikey=ik, body={"day": day, "criticality": cr, "windows": wi})[0], 200)
            m.change(did, day, cr, wi)
        elif op == "plan":
            sl = rng.randint(0, 4)
            s, b = c.req("POST", "/plans", tok=m.ops_tok, ikey=ik, body={"day": day, "slots": sl})
            if day in m.plans:
                err(s, b, 409, "already_planned", f"st {st}")
            else:
                eq(s, 201, f"st {st} plan")
                upgs = b["plan"]["upgrades"]
                e = m.validate_plan(day, sl, upgs)
                if e:
                    raise AssertionError(f"st {st} plan: {e}")
                m.plans[day] = b["plan"]
                by_d = {}
                for u in upgs:
                    by_d.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
                for did, upd in by_d.items():
                    kc += 1
                    cur = dict(m.deps[did]["packages"])
                    cur.update(upd)
                    sp = [{"package": p, "version": v} for p, v in cur.items()]
                    eq(c.req("POST", f"/deployments/{did}/scans", tok=m.scan_tok, ikey=f"d-{seed}-{kc}", body={"day": day, "packages": sp})[0], 200)
                    m.scan(did, sp, day)
        elif op == "exps":
            col, after = [], None
            while True:
                qs = "limit=3" + (f"&after={urllib.parse.quote(after, safe='')}" if after else "")
                s, b = c.req("GET", f"/exposures?{qs}", tok=m.ops_tok)
                eq(s, 200, f"st {st} exps")
                col.extend(b["exposures"])
                if not b["has_more"]:
                    break
                last = b["exposures"][-1]
                after = f"{last['deployment_id']}/{last['advisory_id']}"
            eq(col, m.get_exps(limit=500)["exposures"], f"st {st} exps match")
        elif op == "sum":
            eq(c.req("GET", "/summary", tok=m.ops_tok), (200, m.summary()), f"st {st} sum")
    eq(c.req("GET", "/summary", tok=m.ops_tok), (200, m.summary()), "final diff sum")

def t_concurrency(c):
    do_reset(c, Model())
    with cf.ThreadPoolExecutor(max_workers=25) as pool:
        res = list(pool.map(lambda i: c.req("POST", "/releases", tok="tok-feed", ikey=f"c{i}", body={"package": f"pkg-{i%5}", "version": f"1.{i}.0", "day": 1})[0], range(50)))
    if any(s != 201 for s in res):
        raise AssertionError(f"concurrent release failed: {res}")
    with cf.ThreadPoolExecutor(max_workers=20) as pool:
        res2 = list(pool.map(lambda _: c.req("POST", "/releases", tok="tok-feed", ikey="cdup", body={"package": "pkg-0", "version": "9.0.0", "day": 2})[0], range(20)))
    if any(s != 201 for s in res2):
        raise AssertionError(f"concurrent retry failed: {res2}")

def main():
    c = Client(os.environ.get("BASE_URL") or (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"))
    dl = time.monotonic() + 60.0
    while time.monotonic() < dl:
        try:
            if c.req("GET", "/health", timeout=2.0)[0] == 200:
                break
        except Exception:
            pass
        time.sleep(0.25)
    else:
        raise RuntimeError("not healthy in 60s")
    for name, fn in [
        ("health_reset", lambda: t_health_reset(c)),
        ("auth_order", lambda: t_auth_order(c)),
        ("validation_stale", lambda: t_validation_stale(c)),
        ("tokens_idem", lambda: t_tokens_idem(c)),
        ("flow_export_import", lambda: t_flow_export_import(c)),
        ("differential", lambda: t_differential(c)),
        ("concurrency", lambda: t_concurrency(c)),
    ]:
        fn()
        print(f"PASS {name}")
    print("ALL STAGE 1 ACCEPTANCE CHECKS PASSED")
    return 0

if __name__ == "__main__":
    sys.exit(main())
