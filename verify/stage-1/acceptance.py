#!/usr/bin/env python3
"""
Stage 1 Spec-Only Blind Acceptance Suite & Reference Model for Exposure.
Derived strictly from the Stage 1 specification. Uses Python stdlib only.
"""

from __future__ import annotations

import concurrent.futures
import copy
import hashlib
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Set, Tuple

# ---------------------------------------------------------------------------
# Spec Constants & Validation Helpers
# ---------------------------------------------------------------------------

VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def parse_version(v: str) -> Tuple[int, int, int]:
    m = VERSION_RE.match(v)
    if not m:
        raise ValueError(f"Invalid version: {v!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def version_in_range(v: Tuple[int, int, int], r: Dict[str, Optional[str]]) -> bool:
    intro = parse_version(r["introduced"]) if r["introduced"] is not None else None
    fixed = parse_version(r["fixed"]) if r["fixed"] is not None else None
    if intro is not None and v < intro:
        return False
    if fixed is not None and v >= fixed:
        return False
    return True


def version_in_ranges(v: Tuple[int, int, int], ranges: List[Dict[str, Optional[str]]]) -> bool:
    return any(version_in_range(v, r) for r in ranges)


def fix_by_delta(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


# ---------------------------------------------------------------------------
# Reference Model
# ---------------------------------------------------------------------------

class ReferenceModel:
    """Exact observable state model of the Stage 1 Exposure specification."""

    def __init__(self) -> None:
        self.highest_day: int = 0
        self.teams: Dict[str, str] = {}  # team_id -> token
        self.feed_token: str = ""
        self.scanner_token: str = ""
        self.ops_token: str = ""
        self.used_tokens: Set[str] = set()
        self.deployments: Dict[str, Dict[str, Any]] = {}
        self.releases: Dict[Tuple[str, str], int] = {}  # (package, version) -> day
        self.advisories: Dict[str, Dict[str, Any]] = {}
        # open exposures keyed by (deployment_id, advisory_id)
        self.exposures: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.plans: Dict[int, Dict[str, Any]] = {}  # day -> plan

    def reset(self, body: Dict[str, Any]) -> None:
        self.highest_day = 0
        self.teams = {t["team_id"]: t["token"] for t in body["teams"]}
        self.feed_token = body["feed_token"]
        self.scanner_token = body["scanner_token"]
        self.ops_token = body["ops_token"]
        self.used_tokens = set(self.teams.values()) | {
            self.feed_token,
            self.scanner_token,
            self.ops_token,
        }
        self.deployments = {}
        for d in body["deployments"]:
            self.deployments[d["deployment_id"]] = {
                "deployment_id": d["deployment_id"],
                "team_id": d["team_id"],
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "packages": {},  # package -> version
                "last_scan_day": None,
            }
        self.releases = {}
        self.advisories = {}
        self.exposures = {}
        self.plans = {}

    def rotate_token(self, target_kind: str, target_id: str, new_token: str, day: int) -> None:
        self.highest_day = max(self.highest_day, day)
        self.used_tokens.add(new_token)
        if target_kind == "feed":
            self.feed_token = new_token
        elif target_kind == "scanner":
            self.scanner_token = new_token
        elif target_kind == "team":
            self.teams[target_id] = new_token

    def add_release(self, package: str, version: str, day: int) -> None:
        self.highest_day = max(self.highest_day, day)
        self.releases[(package, version)] = day

    def add_advisory(
        self,
        advisory_id: str,
        package: str,
        ranges: List[Dict[str, Optional[str]]],
        severity: int,
        likelihood: int,
        day: int,
    ) -> None:
        self.highest_day = max(self.highest_day, day)
        self.advisories[advisory_id] = {
            "advisory_id": advisory_id,
            "package": package,
            "ranges": copy.deepcopy(ranges),
            "severity": severity,
            "likelihood": likelihood,
            "published_day": day,
            "exploited_day": None,
        }
        # Check all deployments running this package
        for dep_id, dep in self.deployments.items():
            if package in dep["packages"]:
                ver_str = dep["packages"][package]
                if version_in_ranges(parse_version(ver_str), ranges):
                    self.exposures[(dep_id, advisory_id)] = {
                        "deployment_id": dep_id,
                        "advisory_id": advisory_id,
                        "package": package,
                        "version": ver_str,
                        "opened_day": day,
                        "fix_by": day + fix_by_delta(severity),
                    }

    def mark_exploited(self, advisory_id: str, day: int) -> None:
        self.highest_day = max(self.highest_day, day)
        self.advisories[advisory_id]["exploited_day"] = day

    def scan(self, deployment_id: str, packages: List[Dict[str, str]], day: int) -> None:
        self.highest_day = max(self.highest_day, day)
        dep = self.deployments[deployment_id]
        dep["packages"] = {p["package"]: p["version"] for p in packages}
        dep["last_scan_day"] = day

        # Close exposures that no longer hold, update version on continuing ones, open new ones
        for adv_id, adv in self.advisories.items():
            key = (deployment_id, adv_id)
            pkg = adv["package"]
            if pkg in dep["packages"]:
                ver_str = dep["packages"][pkg]
                exposed = version_in_ranges(parse_version(ver_str), adv["ranges"])
            else:
                ver_str = ""
                exposed = False

            if exposed:
                if key in self.exposures:
                    # Continues to hold: same opened_day and fix_by, updated version
                    self.exposures[key]["version"] = ver_str
                else:
                    self.exposures[key] = {
                        "deployment_id": deployment_id,
                        "advisory_id": adv_id,
                        "package": pkg,
                        "version": ver_str,
                        "opened_day": day,
                        "fix_by": day + fix_by_delta(adv["severity"]),
                    }
            else:
                self.exposures.pop(key, None)

    def change_deployment(
        self,
        deployment_id: str,
        day: int,
        criticality: Optional[int] = None,
        windows: Optional[List[int]] = None,
    ) -> None:
        self.highest_day = max(self.highest_day, day)
        dep = self.deployments[deployment_id]
        if criticality is not None:
            dep["criticality"] = criticality
        if windows is not None:
            dep["windows"] = list(windows)

    def record_plan(self, day: int, slots: int, upgrades: List[Dict[str, str]]) -> None:
        self.highest_day = max(self.highest_day, day)
        self.plans[day] = {"day": day, "slots": slots, "upgrades": copy.deepcopy(upgrades)}

    def validate_plan(self, day: int, slots: int, upgrades: List[Dict[str, str]]) -> Optional[str]:
        """Validate a plan against §1 rules 3 & 4 and §10. Returns error string or None."""
        if len(upgrades) > slots:
            return f"len(upgrades)={len(upgrades)} > slots={slots}"
        seen_dp: Set[Tuple[str, str]] = set()
        for u in upgrades:
            dep_id = u.get("deployment_id")
            pkg = u.get("package")
            ver = u.get("version")
            if dep_id not in self.deployments:
                return f"unknown deployment {dep_id!r} in plan"
            dep = self.deployments[dep_id]
            if (day % 7) not in dep["windows"]:
                return f"deployment {dep_id!r} window {dep['windows']} excludes day {day} (mod 7 = {day % 7})"
            if pkg not in dep["packages"]:
                return f"deployment {dep_id!r} does not run package {pkg!r}"
            if (pkg, ver) not in self.releases:
                return f"upgrade target ({pkg!r}, {ver!r}) is not released"
            if parse_version(ver) <= parse_version(dep["packages"][pkg]):
                return f"upgrade version {ver!r} not newer than running {dep['packages'][pkg]!r}"
            if (dep_id, pkg) in seen_dp:
                return f"duplicate (deployment_id, package) ({dep_id!r}, {pkg!r}) in plan"
            seen_dp.add((dep_id, pkg))

        # Rule 4: fewer than slots only when no further allowed upgrade would close an open exposure
        if len(upgrades) < slots:
            for (dep_id, adv_id), exp in self.exposures.items():
                dep = self.deployments[dep_id]
                pkg = exp["package"]
                if (day % 7) not in dep["windows"]:
                    continue
                if (dep_id, pkg) in seen_dp:
                    continue
                cur_ver = parse_version(dep["packages"][pkg])
                adv_ranges = self.advisories[adv_id]["ranges"]
                for (r_pkg, r_ver) in self.releases:
                    if r_pkg == pkg and parse_version(r_ver) > cur_ver:
                        if not version_in_ranges(parse_version(r_ver), adv_ranges):
                            return (
                                f"plan has {len(upgrades)} < {slots} upgrades, yet "
                                f"({dep_id}, {pkg} -> {r_ver}) would close {adv_id}"
                            )
        return None

    def get_deployment(self, deployment_id: str) -> Dict[str, Any]:
        dep = self.deployments[deployment_id]
        pkgs = [
            {"package": p, "version": dep["packages"][p]}
            for p in sorted(dep["packages"].keys())
        ]
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
            "packages": pkgs,
            "last_scan_day": dep["last_scan_day"],
        }

    def get_exposures(
        self,
        team_id: Optional[str] = None,
        deployment_id: Optional[str] = None,
        limit: int = 100,
        after: Optional[str] = None,
    ) -> Dict[str, Any]:
        after_key: Optional[Tuple[str, str]] = None
        if after is not None:
            a_dep, a_adv = after.split("/", 1)
            after_key = (a_dep, a_adv)

        items = []
        for key in sorted(self.exposures.keys()):
            dep_id, adv_id = key
            if team_id is not None and self.deployments[dep_id]["team_id"] != team_id:
                continue
            if deployment_id is not None and dep_id != deployment_id:
                continue
            if after_key is not None and key <= after_key:
                continue
            exp = self.exposures[key]
            adv = self.advisories[adv_id]
            items.append({
                "deployment_id": exp["deployment_id"],
                "advisory_id": exp["advisory_id"],
                "package": exp["package"],
                "version": exp["version"],
                "opened_day": exp["opened_day"],
                "fix_by": exp["fix_by"],
                "exploited": adv["exploited_day"] is not None,
                "overdue": self.highest_day > exp["fix_by"],
            })
        has_more = len(items) > limit
        return {"exposures": items[:limit], "has_more": has_more}

    def get_summary(self) -> Dict[str, Any]:
        d = self.highest_day
        open_count = len(self.exposures)
        overdue_count = 0
        exploited_count = 0
        risk = 0
        for (dep_id, adv_id), exp in self.exposures.items():
            dep = self.deployments[dep_id]
            adv = self.advisories[adv_id]
            is_overdue = d > exp["fix_by"]
            is_exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= d
            if is_overdue:
                overdue_count += 1
            if adv["exploited_day"] is not None:
                exploited_count += 1
            w = (
                dep["criticality"]
                * adv["severity"]
                * (10 if is_exploited else 1)
                * (5 if is_overdue else 1)
            )
            risk += w
        return {
            "day": d,
            "open_exposures": open_count,
            "overdue": overdue_count,
            "exploited_open": exploited_count,
            "risk": risk,
        }


# ---------------------------------------------------------------------------
# HTTP Client & Assertion Helpers
# ---------------------------------------------------------------------------

class HttpClient:
    def __init__(self, base_url: str, timeout: float = 2.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        token: Optional[str] = None,
        body: Any = None,
        raw_body: Optional[bytes] = None,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Tuple[int, Any, bytes]:
        url = f"{self.base_url}{path}"
        headers: Dict[str, str] = {}
        data: Optional[bytes] = None
        if raw_body is not None:
            data = raw_body
            headers["Content-Type"] = "application/json"
        elif body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        if extra_headers:
            headers.update(extra_headers)

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        t = timeout if timeout is not None else self.timeout
        try:
            with urllib.request.urlopen(req, timeout=t) as resp:
                raw = resp.read()
                parsed = json.loads(raw.decode("utf-8")) if raw else None
                return resp.status, parsed, raw
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                parsed = json.loads(raw.decode("utf-8")) if raw else None
            except Exception:
                parsed = raw.decode("utf-8", errors="replace")
            return e.code, parsed, raw


def assert_eq(actual: Any, expected: Any, msg: str = "") -> None:
    if actual != expected:
        raise AssertionError(f"{msg}: expected {expected!r}, got {actual!r}")


def assert_error(status: int, body: Any, expected_status: int, expected_code: str, msg: str = "") -> None:
    if status != expected_status:
        raise AssertionError(f"{msg}: expected status {expected_status}, got {status} (body={body!r})")
    if not isinstance(body, dict) or "error" not in body or not isinstance(body["error"], dict):
        raise AssertionError(f"{msg}: malformed error envelope: {body!r}")
    err = body["error"]
    if err.get("code") != expected_code:
        raise AssertionError(f"{msg}: expected error.code={expected_code!r}, got {err.get('code')!r} (body={body!r})")
    if not isinstance(err.get("message"), str) or not err["message"]:
        raise AssertionError(f"{msg}: error.message must be non-empty string (body={body!r})")


def wait_for_health(client: HttpClient, max_wait: float = 60.0) -> None:
    deadline = time.monotonic() + max_wait
    last_err: Optional[Exception] = None
    while time.monotonic() < deadline:
        try:
            status, _, _ = client.request("GET", "/health", timeout=2.0)
            if status == 200:
                return
        except Exception as e:
            last_err = e
        time.sleep(0.25)
    raise RuntimeError(f"Service did not become healthy within {max_wait}s (last_err={last_err})")


# ---------------------------------------------------------------------------
# Clause-by-Clause Acceptance Tests
# ---------------------------------------------------------------------------

def base_reset_payload() -> Dict[str, Any]:
    return {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1, 4]},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scan",
        "ops_token": "tok-ops",
    }


def reset_both(client: HttpClient, model: ReferenceModel, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    p = payload if payload is not None else base_reset_payload()
    status, body, _ = client.request("POST", "/_test/reset", body=p, timeout=10.0)
    assert_eq(status, 204, "POST /_test/reset")
    model.reset(p)
    return p


def test_health_and_reset_validation(client: HttpClient) -> None:
    status, _, _ = client.request("GET", "/health")
    assert_eq(status, 200, "GET /health")

    # Seed valid state first
    model = ReferenceModel()
    reset_both(client, model)
    s, b, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="r1",
                             body={"package": "libz", "version": "1.0.0", "day": 1})
    assert_eq(s, 201, "seed release before invalid reset")

    # Invalid reset payloads must return 422 and change nothing
    bad_resets = [
        b"{not json",
        {"teams": [], "deployments": [], "feed_token": "", "scanner_token": "s", "ops_token": "o"},
        {"teams": [{"team_id": "t1", "token": "dup"}], "deployments": [], "feed_token": "dup", "scanner_token": "s", "ops_token": "o"},
        {"teams": [{"team_id": "t1", "token": "t"}], "deployments": [{"deployment_id": "d1", "team_id": "missing", "criticality": 3, "windows": [0]}], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
        {"teams": [{"team_id": "t1", "token": "t"}], "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 6, "windows": [0]}], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
        {"teams": [{"team_id": "t1", "token": "t"}], "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 0]}], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
        {"teams": [{"team_id": "t1", "token": "t"}], "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": []}], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
        {"teams": [{"team_id": "t1", "token": "t"}], "deployments": [], "feed_token": "f", "scanner_token": "s", "ops_token": "o", "extra": 1},
    ]
    for i, bad in enumerate(bad_resets):
        if isinstance(bad, bytes):
            s, b, _ = client.request("POST", "/_test/reset", raw_body=bad, timeout=10.0)
        else:
            s, b, _ = client.request("POST", "/_test/reset", body=bad, timeout=10.0)
        assert_error(s, b, 422, "validation_failed", f"bad reset #{i}")

    # Verify state was unchanged (highest day still 1, release still exists -> 409 already_released)
    s, b, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="r2",
                             body={"package": "libz", "version": "1.0.0", "day": 1})
    assert_error(s, b, 409, "already_released", "state unchanged after invalid reset")


def test_auth_roles_and_check_order(client: HttpClient) -> None:
    model = ReferenceModel()
    reset_both(client, model)

    # 1. Missing / unknown token -> 401
    s, b, _ = client.request("GET", "/summary")
    assert_error(s, b, 401, "unauthenticated", "missing token")
    s, b, _ = client.request("GET", "/summary", token="unknown-tok")
    assert_error(s, b, 401, "unauthenticated", "unknown token")

    # 2. Check order: token (401) before forbidden (403) before path (404) before body (422)
    s, b, _ = client.request("POST", "/deployments/no-such-dep/scans", token="bad-tok", raw_body=b"{bad")
    assert_error(s, b, 401, "unauthenticated", "401 before 404/422")

    # Forbidden (403) before path (404) and body (422)
    s, b, _ = client.request("POST", "/deployments/no-such-dep/scans", token="tok-t1", raw_body=b"{bad")
    assert_error(s, b, 403, "forbidden", "403 before 404/422 for team on scan")
    s, b, _ = client.request("GET", "/advisories/no-such-adv", token="tok-feed")
    assert_error(s, b, 403, "forbidden", "403 before 404 for feed on GET advisory")
    s, b, _ = client.request("GET", "/summary", token="tok-t1")
    assert_error(s, b, 403, "forbidden", "403 for team on summary")

    # Path (404) before body (422)
    s, b, _ = client.request("POST", "/deployments/no-such-dep/scans", token="tok-scan",
                             idempotency_key="k1", raw_body=b"{bad")
    assert_error(s, b, 404, "not_found", "404 before 422 on scan")
    s, b, _ = client.request("POST", "/advisories/no-such-adv/exploited", token="tok-feed",
                             idempotency_key="k2", body={"day": -5})
    assert_error(s, b, 404, "not_found", "404 before 422 on exploited")

    # Team accessing another team's deployment -> 404 not_found (not 403)
    s, b, _ = client.request("GET", "/deployments/d2", token="tok-t1")
    assert_error(s, b, 404, "not_found", "team t1 cannot see t2 deployment d2")
    s, b, _ = client.request("GET", "/exposures?deployment_id=d2", token="tok-t1")
    assert_error(s, b, 404, "not_found", "team t1 cannot filter exposures by d2")

    # Team accessing own deployment -> 200
    s, b, _ = client.request("GET", "/deployments/d1", token="tok-t1")
    assert_eq(s, 200, "team t1 own deployment d1")
    assert_eq(b, {"deployment": model.get_deployment("d1")}, "d1 initial state")


def test_versions_names_and_validation(client: HttpClient) -> None:
    model = ReferenceModel()
    reset_both(client, model)

    # Invalid versions -> 422
    bad_versions = ["1.2", "1.2.3.4", "01.0.0", "1.02.0", "v1.0.0", "1.0.0-rc1", "1000000000.0.0", "-1.0.0", ""]
    for i, v in enumerate(bad_versions):
        s, b, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key=f"bv-{i}",
                                 body={"package": "libz", "version": v, "day": 0})
        assert_error(s, b, 422, "validation_failed", f"bad version {v!r}")

    # Invalid package names -> 422
    bad_pkgs = ["", "-libz", "LibZ", "lib_z", "a" * 65, "lib.z"]
    for i, p in enumerate(bad_pkgs):
        s, b, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key=f"bp-{i}",
                                 body={"package": p, "version": "1.0.0", "day": 0})
        assert_error(s, b, 422, "validation_failed", f"bad package {p!r}")

    # Extra field -> 422, bool as int -> 422
    s, b, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="ef-1",
                             body={"package": "libz", "version": "1.0.0", "day": 0, "extra": 1})
    assert_error(s, b, 422, "validation_failed", "extra field on release")
    s, b, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="bool-1",
                             body={"package": "libz", "version": "1.0.0", "day": True})
    assert_error(s, b, 422, "validation_failed", "bool as day")

    # Version numeric comparison: 1.10.0 > 1.9.0
    s, b, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="rel-9",
                             body={"package": "libz", "version": "1.9.0", "day": 0})
    assert_eq(s, 201, "release 1.9.0")
    s, b, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="rel-10",
                             body={"package": "libz", "version": "1.10.0", "day": 0})
    assert_eq(s, 201, "release 1.10.0")

    # Invalid range (introduced >= fixed) -> 422
    s, b, _ = client.request("POST", "/advisories", token="tok-feed", idempotency_key="adv-bad-range",
                             body={"advisory_id": "A-bad", "package": "libz",
                                   "ranges": [{"introduced": "1.10.0", "fixed": "1.9.0"}],
                                   "severity": 50, "likelihood": 500, "day": 0})
    assert_error(s, b, 422, "validation_failed", "1.10.0 >= 1.9.0 in range")

    s, b, _ = client.request("POST", "/advisories", token="tok-feed", idempotency_key="adv-eq-range",
                             body={"advisory_id": "A-eq", "package": "libz",
                                   "ranges": [{"introduced": "1.9.0", "fixed": "1.9.0"}],
                                   "severity": 50, "likelihood": 500, "day": 0})
    assert_error(s, b, 422, "validation_failed", "introduced == fixed in range")


def test_stale_time_and_day_monotonicity(client: HttpClient) -> None:
    model = ReferenceModel()
    reset_both(client, model)

    # Error responses do not advance highest accepted day
    s, b, _ = client.request("POST", "/deployments/d1/scans", token="tok-scan", idempotency_key="s-fail",
                             body={"day": 100, "packages": [{"package": "libz", "version": "1.0.0"}]})
    assert_error(s, b, 409, "unknown_release", "scan unknown release at day 100")

    # Day 5 should still be accepted because day 100 failed!
    s, b, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="r-5",
                             body={"package": "libz", "version": "1.0.0", "day": 5})
    assert_eq(s, 201, "day 5 accepted after failed day 100")

    # Day 4 is now stale -> 409 stale_time
    s, b, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="r-4",
                             body={"package": "libz", "version": "1.1.0", "day": 4})
    assert_error(s, b, 409, "stale_time", "day 4 < highest 5")


def test_tokens_and_idempotency(client: HttpClient) -> None:
    model = ReferenceModel()
    reset_both(client, model)

    # Missing/invalid Idempotency-Key -> 422
    s, b, _ = client.request("POST", "/releases", token="tok-feed",
                             body={"package": "libz", "version": "1.0.0", "day": 1})
    assert_error(s, b, 422, "validation_failed", "missing Idempotency-Key")
    s, b, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="",
                             body={"package": "libz", "version": "1.0.0", "day": 1})
    assert_error(s, b, 422, "validation_failed", "empty Idempotency-Key")
    s, b, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="x" * 201,
                             body={"package": "libz", "version": "1.0.0", "day": 1})
    assert_error(s, b, 422, "validation_failed", "too long Idempotency-Key")

    # Valid release with key k-rel
    body1 = {"package": "libz", "version": "1.0.0", "day": 2}
    s1, b1, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="k-rel", body=body1)
    assert_eq(s1, 201, "first release")

    # Advance day to 10
    s, _, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="k-rel-2",
                             body={"package": "libz", "version": "2.0.0", "day": 10})
    assert_eq(s, 201, "advance day to 10")

    # Replay k-rel at day 10 (even though day=2 < 10) -> returns 201!
    s_rep, b_rep, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="k-rel", body=body1)
    assert_eq((s_rep, b_rep), (s1, b1), "idempotent replay before stale_time")

    # Reuse k-rel with different body -> 409 idempotency_key_reuse
    s, b, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="k-rel",
                             body={"package": "libz", "version": "3.0.0", "day": 10})
    assert_error(s, b, 409, "idempotency_key_reuse", "different body")

    # Reuse k-rel on different path -> 409 idempotency_key_reuse
    s, b, _ = client.request("POST", "/advisories", token="tok-feed", idempotency_key="k-rel",
                             body={"advisory_id": "A1", "package": "libz",
                                   "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                                   "severity": 80, "likelihood": 100, "day": 10})
    assert_error(s, b, 409, "idempotency_key_reuse", "different path")

    # First response was a refusal (409 already_released) -> replay returns same 409
    s_ref, b_ref, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="k-refusal", body=body1)
    assert_error(s_ref, b_ref, 409, "already_released", "first refusal")
    s_ref2, b_ref2, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="k-refusal", body=body1)
    assert_eq((s_ref2, b_ref2), (s_ref, b_ref), "replay of refusal")

    # Rotate feed token via POST /tokens
    s, b, _ = client.request("POST", "/tokens", token="tok-ops", idempotency_key="tok-1",
                             body={"role": "feed", "token": "tok-feed-new", "day": 11})
    assert_eq(s, 200, "rotate feed token")
    assert_eq(b, {"token": {"role": "feed", "day": 11}}, "rotate feed token response")

    # Old feed token is unknown -> 401
    s, b, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key="k-old",
                             body={"package": "libz", "version": "3.0.0", "day": 11})
    assert_error(s, b, 401, "unauthenticated", "old feed token rejected")

    # Cannot reuse old token -> 409 token_taken
    s, b, _ = client.request("POST", "/tokens", token="tok-ops", idempotency_key="tok-2",
                             body={"team_id": "t1", "token": "tok-feed", "day": 11})
    assert_error(s, b, 409, "token_taken", "previously held token rejected")

    # New feed token keeps feed's idempotency keys!
    s_rep3, b_rep3, _ = client.request("POST", "/releases", token="tok-feed-new", idempotency_key="k-rel", body=body1)
    assert_eq((s_rep3, b_rep3), (s1, b1), "idempotency key survives token rotation")

    # POST /tokens validation: both role and team_id -> 422; invalid role -> 422; unknown team -> 404
    s, b, _ = client.request("POST", "/tokens", token="tok-ops", idempotency_key="tok-bad1",
                             body={"role": "feed", "team_id": "t1", "token": "t-x", "day": 11})
    assert_error(s, b, 422, "validation_failed", "both role and team_id")
    s, b, _ = client.request("POST", "/tokens", token="tok-ops", idempotency_key="tok-bad2",
                             body={"role": "ops", "token": "t-x", "day": 11})
    assert_error(s, b, 422, "validation_failed", "role=ops not allowed")
    s, b, _ = client.request("POST", "/tokens", token="tok-ops", idempotency_key="tok-bad3",
                             body={"team_id": "no-team", "token": "t-x", "day": 11})
    assert_error(s, b, 404, "not_found", "unknown team_id")


def test_exposures_plans_risk_and_export_import(client: HttpClient) -> None:
    model = ReferenceModel()
    reset_both(client, model)

    # Releases: libz 1.0.0, 1.1.0, 1.2.0; openssl 3.0.0, 3.0.1
    for i, (pkg, ver) in enumerate([
        ("libz", "1.0.0"), ("libz", "1.1.0"), ("libz", "1.2.0"),
        ("openssl", "3.0.0"), ("openssl", "3.0.1"),
    ]):
        s, _, _ = client.request("POST", "/releases", token="tok-feed", idempotency_key=f"r-{i}",
                                 body={"package": pkg, "version": ver, "day": 0})
        assert_eq(s, 201, f"release {pkg} {ver}")
        model.add_release(pkg, ver, 0)

    # Scan d1 (t1, crit=3, windows=[0,3]) on day 1 with libz 1.0.0, openssl 3.0.0
    s, b, _ = client.request("POST", "/deployments/d1/scans", token="tok-scan", idempotency_key="sc-1",
                             body={"day": 1, "packages": [
                                 {"package": "openssl", "version": "3.0.0"},
                                 {"package": "libz", "version": "1.0.0"},
                             ]})
    assert_eq(s, 200, "scan d1")
    model.scan("d1", [{"package": "openssl", "version": "3.0.0"}, {"package": "libz", "version": "1.0.0"}], 1)
    assert_eq(b, {"deployment": model.get_deployment("d1")}, "d1 packages sorted")

    # Publish A1 on libz [1.0.0, 1.2.0) sev=90 (fix_by = +7) on day 2 -> opens exposure on d1
    s, b, _ = client.request("POST", "/advisories", token="tok-feed", idempotency_key="adv-1",
                             body={"advisory_id": "A1", "package": "libz",
                                   "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                   "severity": 90, "likelihood": 500, "day": 2})
    assert_eq(s, 201, "advisory A1")
    model.add_advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 90, 500, 2)

    # Scan d1 with libz 1.1.0 on day 3 -> still in [1.0.0, 1.2.0), so opened_day=2, fix_by=9 unchanged!
    s, _, _ = client.request("POST", "/deployments/d1/scans", token="tok-scan", idempotency_key="sc-2",
                             body={"day": 3, "packages": [
                                 {"package": "libz", "version": "1.1.0"},
                                 {"package": "openssl", "version": "3.0.0"},
                             ]})
    assert_eq(s, 200, "rescan d1 with 1.1.0")
    model.scan("d1", [{"package": "libz", "version": "1.1.0"}, {"package": "openssl", "version": "3.0.0"}], 3)

    s, b, _ = client.request("GET", "/exposures", token="tok-t1")
    assert_eq(s, 200, "GET /exposures t1")
    assert_eq(b, model.get_exposures(team_id="t1"), "continuing exposure preserves opened_day & fix_by")

    # Change d1 criticality to 5 on day 4 -> does NOT change fix_by, affects weight
    s, b, _ = client.request("POST", "/deployments/d1/changes", token="tok-ops", idempotency_key="ch-1",
                             body={"day": 4, "criticality": 5})
    assert_eq(s, 200, "change d1 criticality")
    model.change_deployment("d1", 4, criticality=5)

    # Mark A1 exploited on day 5
    s, b, _ = client.request("POST", "/advisories/A1/exploited", token="tok-feed", idempotency_key="exp-1",
                             body={"day": 5})
    assert_eq(s, 200, "mark A1 exploited")
    model.mark_exploited("A1", 5)

    # Check summary on day 5: weight = 5 * 90 * 10 * 1 = 4500
    s, b, _ = client.request("GET", "/summary", token="tok-ops")
    assert_eq(s, 200, "summary day 5")
    assert_eq(b, model.get_summary(), "summary day 5 exact")

    # Request plan on day 10 (10 % 7 == 3, which is in d1's windows [0, 3])
    # Note: on day 10, A1 is overdue (10 > 9)! First test summary on day 10 via plan.
    s, b, _ = client.request("POST", "/plans", token="tok-ops", idempotency_key="pl-10",
                             body={"day": 10, "slots": 5})
    assert_eq(s, 201, "plan day 10")
    upgrades = b["plan"]["upgrades"]
    err = model.validate_plan(10, 5, upgrades)
    if err:
        raise AssertionError(f"Invalid plan day 10: {err}")
    model.record_plan(10, 5, upgrades)
    assert_eq(len(upgrades), 1, "exactly 1 exposure to close")
    assert_eq(upgrades[0], {"deployment_id": "d1", "package": "libz", "version": "1.2.0"}, "closes A1")

    # Plan does NOT change what d1 runs!
    s, b, _ = client.request("GET", "/deployments/d1", token="tok-ops")
    assert_eq(b["deployment"]["packages"][0]["version"], "1.1.0", "plan does not mutate running packages")

    # Duplicate plan on day 10 -> 409 already_planned
    s, b, _ = client.request("POST", "/plans", token="tok-ops", idempotency_key="pl-10-dup",
                             body={"day": 10, "slots": 5})
    assert_error(s, b, 409, "already_planned", "second plan same day")

    # Summary on day 10: overdue=1, exploited_open=1, risk = 5 * 90 * 10 * 5 = 22500
    s, b, _ = client.request("GET", "/summary", token="tok-ops")
    assert_eq(b, model.get_summary(), "summary day 10 overdue+exploited")

    # Export -> Reset -> Invalid Import -> Valid Import
    s, exported, _ = client.request("GET", "/_test/export", token="tok-ops", timeout=10.0)
    assert_eq(s, 200, "GET /_test/export")

    reset_both(client, ReferenceModel())

    # Invalid import -> 422 and changes nothing
    s, b, _ = client.request("POST", "/_test/import", body={"not": "valid"}, timeout=10.0)
    assert_error(s, b, 422, "validation_failed", "invalid import document")
    s, b, _ = client.request("GET", "/summary", token="tok-ops")
    assert_eq(b["open_exposures"], 0, "state unchanged after failed import")

    # Valid import -> 204 and restores exact state + idempotency
    s, _, _ = client.request("POST", "/_test/import", body=exported, timeout=10.0)
    assert_eq(s, 204, "POST /_test/import")
    s, b, _ = client.request("GET", "/summary", token="tok-ops")
    assert_eq(b, model.get_summary(), "summary restored after import")

    # Idempotency key from before export still replays!
    s, b, _ = client.request("POST", "/plans", token="tok-ops", idempotency_key="pl-10",
                             body={"day": 10, "slots": 5})
    assert_eq(s, 201, "idempotency key restored after import")
    assert_eq(b["plan"]["upgrades"], upgrades, "idempotency body restored after import")


def run_differential_test(client: HttpClient, seed: int = 20261218, steps: int = 120) -> None:
    """Differential test: random operation sequences against ReferenceModel vs Service."""
    rng = random.Random(seed)
    model = ReferenceModel()

    teams = [{"team_id": f"team-{i}", "token": f"tok-team-{i}"} for i in range(4)]
    deployments = []
    for i in range(10):
        wins = sorted(rng.sample(range(7), rng.randint(1, 4)))
        deployments.append({
            "deployment_id": f"dep-{i:02d}",
            "team_id": teams[i % len(teams)]["team_id"],
            "criticality": rng.randint(1, 5),
            "windows": wins,
        })
    reset_payload = {
        "teams": teams,
        "deployments": deployments,
        "feed_token": "tok-feed-diff",
        "scanner_token": "tok-scan-diff",
        "ops_token": "tok-ops-diff",
    }
    reset_both(client, model, reset_payload)

    pkgs = ["alpha", "bravo", "charlie", "delta"]
    versions = ["0.1.0", "0.2.0", "1.0.0", "1.2.0", "1.10.0", "2.0.0"]
    day = 0
    adv_counter = 0
    key_counter = 0

    for step in range(steps):
        if rng.random() < 0.35:
            day += rng.randint(1, 3)

        op = rng.choices(
            ["release", "advisory", "exploited", "scan", "change", "plan", "exposures", "summary"],
            weights=[20, 15, 8, 25, 8, 12, 6, 6],
            k=1,
        )[0]
        key_counter += 1
        ikey = f"diff-{seed}-{key_counter}"

        if op == "release":
            pkg = rng.choice(pkgs)
            ver = rng.choice(versions)
            s, b, _ = client.request(
                "POST", "/releases", token=model.feed_token, idempotency_key=ikey,
                body={"package": pkg, "version": ver, "day": day},
            )
            if (pkg, ver) in model.releases:
                assert_error(s, b, 409, "already_released", f"step {step} release")
            else:
                assert_eq(s, 201, f"step {step} release")
                model.add_release(pkg, ver, day)

        elif op == "advisory":
            adv_counter += 1
            adv_id = f"ADV-{adv_counter:03d}"
            pkg = rng.choice(pkgs)
            v1, v2 = sorted(rng.sample(versions, 2), key=parse_version)
            ranges = [{"introduced": v1, "fixed": v2}]
            sev = rng.choice([20, 50, 75, 95])
            lik = rng.randint(0, 1000)
            s, b, _ = client.request(
                "POST", "/advisories", token=model.feed_token, idempotency_key=ikey,
                body={
                    "advisory_id": adv_id, "package": pkg, "ranges": ranges,
                    "severity": sev, "likelihood": lik, "day": day,
                },
            )
            assert_eq(s, 201, f"step {step} advisory")
            model.add_advisory(adv_id, pkg, ranges, sev, lik, day)

        elif op == "exploited" and model.advisories:
            adv_id = rng.choice(list(model.advisories.keys()))
            s, b, _ = client.request(
                "POST", f"/advisories/{adv_id}/exploited", token=model.feed_token,
                idempotency_key=ikey, body={"day": day},
            )
            if model.advisories[adv_id]["exploited_day"] is not None:
                assert_error(s, b, 409, "already_exploited", f"step {step} exploited")
            else:
                assert_eq(s, 200, f"step {step} exploited")
                model.mark_exploited(adv_id, day)

        elif op == "scan":
            dep_id = rng.choice(list(model.deployments.keys()))
            released_by_pkg: Dict[str, List[str]] = {}
            for p, v in model.releases:
                released_by_pkg.setdefault(p, []).append(v)
            if not released_by_pkg:
                continue
            chosen_pkgs = rng.sample(list(released_by_pkg.keys()), rng.randint(0, len(released_by_pkg)))
            scan_pkgs = [{"package": p, "version": rng.choice(released_by_pkg[p])} for p in chosen_pkgs]
            s, b, _ = client.request(
                "POST", f"/deployments/{dep_id}/scans", token=model.scanner_token,
                idempotency_key=ikey, body={"day": day, "packages": scan_pkgs},
            )
            assert_eq(s, 200, f"step {step} scan")
            model.scan(dep_id, scan_pkgs, day)
            assert_eq(b, {"deployment": model.get_deployment(dep_id)}, f"step {step} scan body")

        elif op == "change":
            dep_id = rng.choice(list(model.deployments.keys()))
            crit = rng.randint(1, 5)
            wins = sorted(rng.sample(range(7), rng.randint(1, 4)))
            s, b, _ = client.request(
                "POST", f"/deployments/{dep_id}/changes", token=model.ops_token,
                idempotency_key=ikey, body={"day": day, "criticality": crit, "windows": wins},
            )
            assert_eq(s, 200, f"step {step} change")
            model.change_deployment(dep_id, day, criticality=crit, windows=wins)

        elif op == "plan":
            slots = rng.randint(0, 4)
            s, b, _ = client.request(
                "POST", "/plans", token=model.ops_token, idempotency_key=ikey,
                body={"day": day, "slots": slots},
            )
            if day in model.plans:
                assert_error(s, b, 409, "already_planned", f"step {step} plan")
            else:
                assert_eq(s, 201, f"step {step} plan")
                upgrades = b["plan"]["upgrades"]
                err = model.validate_plan(day, slots, upgrades)
                if err:
                    raise AssertionError(f"step {step} invalid plan: {err}")
                model.record_plan(day, slots, upgrades)
                # Simulate teams carrying out the plan via scanner reports
                by_dep: Dict[str, Dict[str, str]] = {}
                for u in upgrades:
                    by_dep.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
                for dep_id, upd in by_dep.items():
                    key_counter += 1
                    cur = dict(model.deployments[dep_id]["packages"])
                    cur.update(upd)
                    scan_pkgs = [{"package": p, "version": v} for p, v in cur.items()]
                    s2, _, _ = client.request(
                        "POST", f"/deployments/{dep_id}/scans", token=model.scanner_token,
                        idempotency_key=f"diff-{seed}-{key_counter}",
                        body={"day": day, "packages": scan_pkgs},
                    )
                    assert_eq(s2, 200, f"step {step} apply plan scan")
                    model.scan(dep_id, scan_pkgs, day)

        elif op == "exposures":
            # Paginate all exposures with small limit=3 and compare to model
            collected = []
            after: Optional[str] = None
            while True:
                qs = "limit=3" + (f"&after={urllib.parse.quote(after, safe='')}" if after else "")
                s, b, _ = client.request("GET", f"/exposures?{qs}", token=model.ops_token)
                assert_eq(s, 200, f"step {step} GET /exposures")
                collected.extend(b["exposures"])
                if not b["has_more"]:
                    break
                last = b["exposures"][-1]
                after = f"{last['deployment_id']}/{last['advisory_id']}"
            expected_all = model.get_exposures(limit=500)["exposures"]
            assert_eq(collected, expected_all, f"step {step} paginated exposures")

        elif op == "summary":
            s, b, _ = client.request("GET", "/summary", token=model.ops_token)
            assert_eq(s, 200, f"step {step} GET /summary")
            assert_eq(b, model.get_summary(), f"step {step} summary")

    # Final full state check
    s, b, _ = client.request("GET", "/summary", token=model.ops_token)
    assert_eq(s, 200, "final diff summary")
    assert_eq(b, model.get_summary(), "final diff summary match")


def test_concurrency(client: HttpClient) -> None:
    model = ReferenceModel()
    reset_both(client, model)

    def do_release(i: int) -> Tuple[int, int]:
        s, _, _ = client.request(
            "POST", "/releases", token="tok-feed", idempotency_key=f"conc-{i}",
            body={"package": f"pkg-{i % 5}", "version": f"1.{i}.0", "day": 1},
        )
        return i, s

    with concurrent.futures.ThreadPoolExecutor(max_workers=25) as pool:
        results = list(pool.map(do_release, range(50)))
    for i, s in results:
        assert_eq(s, 201, f"concurrent release {i}")

    # Concurrent idempotent retries of the same key
    def do_retry(_: int) -> int:
        s, _, _ = client.request(
            "POST", "/releases", token="tok-feed", idempotency_key="conc-dup",
            body={"package": "pkg-0", "version": "9.0.0", "day": 2},
        )
        return s

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        statuses = list(pool.map(do_retry, range(20)))
    if any(s != 201 for s in statuses):
        raise AssertionError(f"Concurrent idempotent retries returned non-201: {statuses}")


def main() -> int:
    base_url = os.environ.get("BASE_URL") or (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080")
    client = HttpClient(base_url)
    wait_for_health(client, max_wait=60.0)

    checks = [
        ("health_and_reset_validation", lambda: test_health_and_reset_validation(client)),
        ("auth_roles_and_check_order", lambda: test_auth_roles_and_check_order(client)),
        ("versions_names_and_validation", lambda: test_versions_names_and_validation(client)),
        ("stale_time_and_day_monotonicity", lambda: test_stale_time_and_day_monotonicity(client)),
        ("tokens_and_idempotency", lambda: test_tokens_and_idempotency(client)),
        ("exposures_plans_risk_and_export_import", lambda: test_exposures_plans_risk_and_export_import(client)),
        ("differential_test", lambda: run_differential_test(client, seed=20261218, steps=120)),
        ("concurrency_test", lambda: test_concurrency(client)),
    ]

    for name, fn in checks:
        fn()
        print(f"PASS {name}")

    print("ALL STAGE 1 ACCEPTANCE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
