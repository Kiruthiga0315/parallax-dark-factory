import base64, json, os
from urllib.request import Request, urlopen
from urllib.error import HTTPError

base = os.environ["BASE_URL"].rstrip("/")
sequence = 0

def call(path, status, body=None, token="ops", key=None, error=None):
    global sequence
    sequence += 1
    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + token,
               "Idempotency-Key": key or f"customer-{sequence}"}
    req = Request(base + path, json.dumps(body).encode() if body is not None else None, headers)
    try:
        response = urlopen(req, timeout=10)
    except HTTPError as failure:
        response = failure
    with response:
        raw = response.read()
        assert response.status == status, (path, status, response.status, raw)
    data = json.loads(raw) if raw else None
    if error:
        assert data["error"]["code"] == error, data
    return data

legacy = json.loads(base64.b64decode("eyJkYXRhIjoiZUp5bFU5RnVnekFNL0JjL2V5VnB0ejNzVjBLRUl2QXExQlFxRXEycXB2Nzc3Q1FVMXIyc200UUl2b3Z0eThVWVl6U0NCb1RQR2pvNitmRnlwQ0dHR3Q0TUkrM1V4NzUxdm84WFJuYTQzdFAwSFdNMWVOcTdsbWttSTduakRNZUVuUHVoRzgrcG5FS05XOXpoTTc3Z3E3MWFadCtKdWlhT0J4cFNpb1FwYXp5RkZjeFJRa1ByaG9HbUZTUElyZkdzK2FlSUpVRzRHcTcyQ3RhaU1SRExLcDNaZzdJQWFrYWxMd2Y1WFNCcHlGRlJzdUJTbDZONUVUVFZ6ZDVrYUlkdzV3R0k4M25qNktXeDNxaU40bFhCWGZxYUZ1cjJtRVZ6MmYwMGtTY1hpSUdxZklaeXZVNHVVYkVoSjljZTNKNnl1ejU3L2tGVDZNZHNVMnJFUGdGdWxVNjVwUkt6ZnlyRWZoZjNadHRtdGNYUmFqVjdWYVlxb2I1SjEwdkgrYkovSzhDbXM2aTdNYy9IZVhESXZRdXhFVzNOLzFVOStNL0kyTm92YXlBbVpRPT0iLCJmb3JtYXQiOiJleHBvc3VyZS1zdGFnZS0xIiwic2hhMjU2IjoiNjUwZWVhY2JkMGNhMDFkYmEzZGE5ZDc5YzQxMjdlNTQ2NjA3ZDAxZjE0NzdmODVlZDU4MmE4MDgwNzFlM2U0NiJ9"))
call("/_test/import", 204, legacy)
assert call("/summary", 200)["day"] == 1
assert call("/summary?as_of=1", 200)["day"] == 1
call("/summary?as_of=0", 422, error="validation_failed")
assert call("/deployments/legacy", 200)["deployment"]["packages"] == [
    dict(ecosystem="plain", package="old", version="1.0.0")]
release = dict(package="old", version="1.0.0", day=0)
assert call("/releases", 201, release, "feed", "legacy-release") == {"release": release}
print("PASS S3-001, S3-033: real Stage 1 export, migrated scan, and exact Stage 1 replay", flush=True)

call("/_test/reset", 204, dict(teams=[dict(team_id="t", token="team"), dict(team_id="u", token="other")],
    deployments=[dict(deployment_id=d, team_id="u" if d=="d3" else "t", criticality=3,
                      windows=list(range(7))) for d in ("d1","d2","d3")],
    feed_token="feed", scanner_token="scan", ops_token="ops"))

def version(eco, text):
    return dict(ecosystem=eco, package="libz", version=text)

for eco, versions in {
    "plain": ("1.9.0","1.10.0"),
    "wren": ("1.0.0-rc","1.0.0-2+build"),
    "heron": ("2.0rc1","2.0","2.0.post1"),
    "crane": ("1.2~rc1","1.2-01"),
}.items():
    for text in versions:
        release = dict(**version(eco,text), day=0)
        assert call("/releases",201,release,"feed") == {"release":dict(release, requires=[])}
for eco, equal in [("wren","1.0.0-2+alternate"),("heron","0!2.0.0"),("crane","1.2-1")]:
    call("/releases",409,dict(**version(eco,equal),day=0),"feed",error="already_released")
call("/releases",422,dict(**version("wren","1.0.0-02"),day=0),"feed",error="validation_failed")
call("/exposures?ecosystem=other",422,error="validation_failed")
packages=[version("heron","2.0.0rc1"),version("plain","1.9.0"),
          version("wren","1.0.0-rc+seen"),version("crane","1.2~rc01")]
for d in ("d1","d2","d3"):
    saved = call(f"/deployments/{d}/scans",200,dict(day=1,packages=packages),"scan")["deployment"]
    assert saved["packages"] == sorted(packages,key=lambda p:p["ecosystem"])
for eco, bound, severity in [("plain","1.10.0",100),("wren","1.0.0-2",93),("heron","2.0",91),("crane","1.2-1",95)]:
    call("/advisories",201,dict(ecosystem=eco,package="libz",advisory_id=eco,
        severity=severity,likelihood=500,day=1,ranges=[dict(introduced=None,fixed=bound)]),"feed")
yank = dict(**version("heron","2.0.0"),day=2)
assert call("/yanks",200,yank,"feed","yank") == {"yank":dict(**version("heron","2.0"),day=2)}
assert call("/yanks",200,yank,"feed","yank") == {"yank":dict(**version("heron","2.0"),day=2)}
call("/deployments/d3/scans",200,dict(day=2,packages=[version("heron","2.0.0")]),"scan")
freeze = dict(deployment_id="d3",day=2,**{"from":2,"until":3})
call("/freezes",404,freeze,"team",error="not_found")
freeze["deployment_id"]="d2"
assert call("/freezes",201,freeze,"team") == {"freeze":freeze}
first_plan = call("/plans",201,dict(day=3,slots=50))["plan"]["upgrades"]
assert len(first_plan)==4 and {u["deployment_id"] for u in first_plan}=={"d1"}, first_plan
assert next(u for u in first_plan if u["ecosystem"]=="heron")==dict(deployment_id="d1",**version("heron","2.0.post1"))
call("/deployments/d1/scans",200,dict(day=3,packages=[version("plain","1.10.0"),version("wren","1.0.0-2"),
    version("crane","1.2-1"),version("heron","2.0.post1")]),"scan")
call("/deployments/d2/scans",200,dict(day=4,packages=[version("heron","2.0rc1")]),"scan")
call("/deployments/d3/scans",200,dict(day=4,packages=[version("heron","2.0rc1")]),"scan")
grouped = call("/plans",201,dict(day=4,slots=1))["plan"]["upgrades"]
assert sorted(grouped,key=lambda u:u["deployment_id"]) == [
    dict(deployment_id=d,**version("heron","2.0.post1")) for d in ("d2","d3")], grouped
call("/advisories/heron/exploited",200,dict(day=10),"feed")
print("PASS S3-001 inherited Ecosystems, Versions, Plans, Yanked releases, Freezes", flush=True)
