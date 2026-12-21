def single(day=None, known=None):
    query = "" if day is None else f"?as_of={day}"
    if known is not None:
        query += f"&known={known}"
    row, = exposures(query)
    return row


def revise(aid, operation, body, status=200, token="feed", key=None, error=None, raw=False):
    return call(f"/advisories/{aid}/{operation}", status, body, token, key, error, raw)


def failure(result, code):
    assert result["error"]["code"] == code, result


reset("d1")
release("libz", "1.0.0")
release("libz", "2.0.0")
scan("d1", 1, [pkg("libz")])
ranges = [bounds(fixed="2.0.0")]
published = call("/advisories", 201, dict(
    advisory_id="A", ecosystem="wren", package="libz", day=1,
    ranges=ranges, severity=72, likelihood=20), "feed")["advisory"]
assert (published["amended_day"], published["withdrawn_day"]) == (None, None), published
assert (single()["opened_day"], single()["fix_by"]) == (1, 31)

for operation in ("amendments", "withdrawal", "exploited"):
    revise("A", operation, dict(day=4, severity=95) if operation == "amendments" else dict(day=4),
           403, "ops", error="forbidden")
for invalid in ({}, dict(day=4), dict(day=4, severity=101), dict(day=4, ranges=[]),
                dict(day=4, ranges=[bounds("1.0.0", "1.0.0-rc")])):
    revise("A", "amendments", invalid, 422, error="validation_failed")
revise("A", "withdrawal", dict(day=4, ranges=ranges), 422, error="validation_failed")
body = dict(day=4, severity=95)
amend_raw = revise("A", "amendments", body, key="severity", raw=True)
amended = json.loads(amend_raw)["advisory"]
assert (amended["ranges"], amended["severity"], amended["amended_day"],
        amended["withdrawn_day"]) == (ranges, 95, 4, None), amended
assert revise("A", "amendments", body, key="severity", raw=True) == amend_raw
revise("A", "amendments", dict(day=4, severity=96), 409, key="severity",
       error="idempotency_key_reuse")
assert (single()["opened_day"], single()["fix_by"]) == (1, 8)
assert single(3)["fix_by"] == 31
summary(3, 1, 0, 0, 216)
summary(4, 1, 0, 0, 285)

amended = revise("A", "amendments", dict(day=6, ranges=[bounds("1.1.0", "2.0.0")]))["advisory"]
assert not exposures() and amended["severity"] == 95
reopened = revise("A", "amendments", dict(day=6, ranges=ranges))["advisory"]
assert (reopened["severity"], reopened["amended_day"]) == (95, 6)
assert (single(5)["opened_day"], single(6)["opened_day"], single(6)["fix_by"]) == (1, 6, 13)

for invalid in (-1, 13, 1.5, "4", True):
    revise("A", "exploited", dict(day=12, since=invalid), 422, error="validation_failed")
revise("A", "exploited", dict(day=12, since=0), 409, error="before_publication")
assert revise("A", "exploited", dict(day=12, since=4))["advisory"]["exploited_day"] == 4
assert single(3)["exploited"] is False and single(4)["exploited"] is True
assert single(5, 11)["exploited"] is False and single(5, 12)["exploited"] is True
assert call("/summary?as_of=5&known=11")["risk"] == 285
assert call("/summary?as_of=5&known=12")["risk"] == 2850

withdraw_raw = revise("A", "withdrawal", dict(day=14), key="withdraw", raw=True)
assert json.loads(withdraw_raw)["advisory"]["withdrawn_day"] == 14
assert not exposures() and not exposures("?as_of=14")
assert single(13)["overdue"] is False
assert revise("A", "withdrawal", dict(day=14), key="withdraw", raw=True) == withdraw_raw
for operation, data in (
    ("withdrawal", dict(day=14)),
    ("amendments", dict(day=14, severity=10)),
    ("exploited", dict(day=14, since=9)),
):
    revise("A", operation, data, 409, error="withdrawn")
assert revise("A", "amendments", body, key="severity", raw=True) == amend_raw
advisory("B", "libz", 14, "2.0.0")
assert revise("B", "exploited", dict(day=15))["advisory"]["exploited_day"] == 15
assert [(row["advisory_id"], row["opened_day"]) for row in exposures()] == [("B", 14)]
print("PASS S4-002–025 revisions, same-day episodes, retroactive flag, due dates and withdrawal",
      flush=True)

reset("d1")
for version in ("1.0.0", "1.2.0", "2.0.0"):
    release("libz", version)
advisory("A", "libz", 1, "2.0.0")
scan("d1", 10, [pkg("libz", "1.2.0")])
scan("d1", 17, [pkg("libz", "2.0.0")])
call("/plans", 201, dict(day=20, slots=0))
call("/deployments/d1/scans", 409, dict(day=5, packages=[pkg("libz")]), "scan", error="stale_time")
revise("A", "amendments", dict(day=19, severity=95), 409, error="stale_time")
late = scan("d1", 6, [pkg("libz")])["deployment"]
assert late["last_scan_day"] == 17 and late["packages"] == [pkg("libz", "2.0.0")], late
assert not exposures() and not exposures("?as_of=5") and not exposures("?as_of=17")
assert (single(6)["version"], single(6)["opened_day"]) == ("1.0.0", 6)
assert (single(11)["version"], single(11)["opened_day"]) == ("1.2.0", 6)
assert not exposures("?as_of=6&known=19")
assert single(11, 19)["opened_day"] == 10 and single(11, 20)["opened_day"] == 6
assert call("/summary?as_of=15&known=19")["risk"] == 270
assert call("/summary?as_of=15&known=20")["risk"] == 1350
for day, version, latest in ((6, "1.0.0", 6), (11, "1.2.0", 10), (17, "2.0.0", 17)):
    row = call(f"/deployments/d1?as_of={day}")["deployment"]
    assert (row["packages"], row["last_scan_day"]) == ([pkg("libz", version)], latest), row
scan("d1", 10, [pkg("libz", "2.0.0")])
assert not exposures("?as_of=10")
scan("d1", 10, [pkg("libz")])
assert (single(10)["opened_day"], single(10)["version"]) == (10, "1.0.0")
assert call("/deployments/d1")["deployment"]["last_scan_day"] == 17
for path in ("/exposures", "/summary"):
    for query in ("known=20", "as_of=6&known=5", "as_of=6&known=21", "as_of=6&known=6.5",
                  "as_of=-1&known=21"):
        call(f"{path}?{query}", 422, error="validation_failed")
assert not exposures("?as_of=6&known=6")
print("PASS S4-017–032 late-scan limits, accepted ordering, historical and knowledge-cutoff reads",
      flush=True)

reset("d1", "d2")
release("libz")
release("libz", "2.0.0")
scan("d1", 1, [pkg("libz")])
advisory("A", "libz", 1, "2.0.0")
body = dict(deployment_id="d1", advisory_id="A", day=5, until=8)
for invalid in (dict(body, until=4), dict(body, until="8")):
    call("/acceptances", 422, invalid, "team", error="validation_failed")
for target in ("d2", "unknown"):
    call("/acceptances", 404, dict(body, deployment_id=target), "team", error="not_found")
call("/acceptances", 409, dict(body, advisory_id="unknown"), "team", error="not_exposed")
call("/acceptances", 409, dict(body, deployment_id="d2"), error="not_exposed")
call("/acceptances", 403, body, "feed", error="forbidden")
first_raw = call("/acceptances", 201, body, "team", "accept-first", raw=True)
assert json.loads(first_raw) == {"acceptance": dict(deployment_id="d1", advisory_id="A", **{
    "from": 5, "until": 8})}
assert call("/acceptances", 201, body, "team", "accept-first", raw=True) == first_raw
call("/acceptances", 409, dict(body, until=9), "team", "accept-first", error="idempotency_key_reuse")
call("/acceptances", 201, dict(body, day=6, until=10))
call("/acceptances", 201, dict(body, day=7, until=9))
accepted_plan = call("/plans", 201, dict(day=9, slots=1))["plan"]
assert single(4)["accepted_until"] is None
assert single(5)["accepted_until"] == 8
assert single(8)["accepted_until"] == 10
assert single(9)["accepted_until"] == 10 and single(9)["overdue"] is False
summary(9, 1, 0, 0, 0)
plan = call("/plans", 201, dict(day=10, slots=0))
assert single(10)["accepted_until"] == 10 and not single(10)["overdue"]
summary(10, 1, 0, 0, 0)
plan = call("/plans", 201, dict(day=11, slots=1))["plan"]
assert plan["upgrades"] == [dict(pkg("libz", "2.0.0"), deployment_id="d1")], plan
assert single()["accepted_until"] is None and single()["overdue"] is True
assert call("/deployments/d1")["deployment"]["packages"] == [pkg("libz")]
assert call("/deployments/d1")["deployment"]["last_scan_day"] == 1
summary(11, 1, 1, 0, 1350)
scan("d1", 12, [pkg("libz", "2.0.0")])
assert not exposures() and single(11)["version"] == "1.0.0"
print("PASS S4-033–043 risk acceptance, overlap, expiry, plan and scanner-confirmed application",
      flush=True)
print("S4-051 optional policy accepted-day plan:", accepted_plan["upgrades"], flush=True)
