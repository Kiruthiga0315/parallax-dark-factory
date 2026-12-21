import base64

call("/_test/import", 204, LEGACY_FIXTURE["export"])
legacy = call("/advisories/legacy-a")["advisory"]
assert (legacy["amended_day"], legacy["withdrawn_day"], legacy["severity"]) == (None, None, 90)
row, = exposures("?as_of=6&known=6")
assert (row["ecosystem"], row["version"], row["via"], row["opened_day"],
        row["accepted_until"]) == ("heron", "1.0.0", ["app"], 6, None), row
assert call("/summary?as_of=6&known=6") == dict(
    day=6, open_exposures=1, overdue=0, exploited_open=0, risk=270)
for path in ("/exposures", "/summary"):
    call(path + "?as_of=5&known=5", 422, error="validation_failed")
scan_body = LEGACY_FIXTURE["scan_body"]
call("/deployments/legacy/scans", 409, scan_body, "scan", "new-key", error="stale_time")
assert call("/deployments/legacy/scans", 200, scan_body, "scan", "s3-legacy-scan",
            raw=True) == base64.b64decode(LEGACY_FIXTURE["scan_raw"])
assert call("/advisories", 201, LEGACY_FIXTURE["advisory_body"], "feed",
            "s3-legacy-advisory", raw=True) == base64.b64decode(LEGACY_FIXTURE["advisory_raw"])
scan("legacy", 6, [pkg("libz", ecosystem="heron")])
assert exposures("?as_of=6&known=6")[0]["via"] == ["libz"]
amended = call("/advisories/legacy-a/amendments", 200, dict(day=7, severity=70), "feed")
assert amended["advisory"]["amended_day"] == 7 and exposures()[0]["fix_by"] == 36
assert exposures("?as_of=6&known=6")[0]["fix_by"] == 13
print("PASS S4-044–050 genuine Stage 3 export, legacy state, exact replay, scan and knowledge floors",
      flush=True)
