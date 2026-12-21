import base64

reset("legacy")
release("libz", "1.0.0", ecosystem="heron")
release("app", "1.0.0", [requires("libz", fixed="2.0")], ecosystem="heron")
inventory = [pkg("app", ecosystem="heron"), pkg("libz", ecosystem="heron")]
scan_body = dict(day=5, packages=inventory)
scan_raw = call("/deployments/legacy/scans", 200, scan_body, "scan", "s3-legacy-scan", raw=True)
advisory_body = dict(advisory_id="legacy-a", package="libz", ecosystem="heron",
                     severity=90, likelihood=10, day=6, ranges=[bounds(fixed="2.0")])
advisory_raw = call("/advisories", 201, advisory_body, "feed", "s3-legacy-advisory", raw=True)
fixture = dict(export=call("/_test/export"), scan_body=scan_body,
               scan_raw=base64.b64encode(scan_raw).decode(),
               advisory_body=advisory_body, advisory_raw=base64.b64encode(advisory_raw).decode())
print("LEGACY " + json.dumps(fixture, separators=(",", ":")), flush=True)
