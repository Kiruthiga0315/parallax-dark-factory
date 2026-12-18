import base64, json, os
from pathlib import Path
from tempfile import gettempdir
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from playwright.sync_api import sync_playwright, expect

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
assert call("/deployments/legacy", 200)["deployment"]["packages"] == [
    dict(ecosystem="plain", package="old", version="1.0.0")]
release = dict(package="old", version="1.0.0", day=0)
assert call("/releases", 201, release, "feed", "legacy-release") == {"release": release}
print("PASS Upgrades: real Stage 1 export, migrated scan, and exact Stage 1 replay", flush=True)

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
        assert call("/releases",201,release,"feed") == {"release":release}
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
print("PASS Ecosystems, Versions, Plans, Yanked releases, Freezes", flush=True)

summary = call("/summary",200)
expected_rows = call("/exposures?limit=50",200)["exposures"]
assert len(expected_rows)==2
with sync_playwright() as p:
    browser = p.chromium.launch(args=["--no-zygote","--single-process","--disable-dev-shm-usage","--disable-gpu"])
    page = browser.new_page(device_scale_factor=0.4)
    requests, errors, failures = [], [], []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("request",lambda request:requests.append(request.url))
    page.on("requestfailed",lambda request:failures.append(request.url))
    for width in (390,768,1280):
        page.set_viewport_size({"width":width,"height":900})
        page.goto(base+"/dashboard")
        find=page.get_by_test_id
        token=find("dashboard-token")
        expect(token).to_be_visible()
        expect(find("summary-day")).to_be_hidden()
        page.keyboard.press("Tab")
        expect(token).to_be_focused()
        page.keyboard.type("team")
        page.keyboard.press("Tab")
        expect(find("dashboard-open")).to_be_focused()
        page.keyboard.press("Enter")
        expect(find("dashboard-error")).to_be_visible()
        assert find("dashboard-error").inner_text().strip()
        expect(find("summary-day")).to_be_hidden()
        expect(page.locator('[data-testid^="exposure-"]:visible')).to_have_count(0)
        token.fill("ops")
        find("dashboard-open").click()
        for field,value in summary.items():
            expect(find("summary-"+field.replace("_","-"))).to_have_text(str(value))
        expect(find("dashboard-error")).to_be_hidden()
        filters=find("exposures-ecosystem")
        assert set(filters.locator("option").evaluate_all("(xs) => xs.map(x => x.value)"))=={"","plain","wren","heron","crane"}
        container=find("exposures")
        ids=container.locator(":scope > *").evaluate_all("(xs) => xs.map(x => x.dataset.testid)")
        assert ids == [f'exposure-{row["deployment_id"]}/{row["advisory_id"]}' for row in expected_rows], ids
        for row in expected_rows:
            root=f'exposure-{row["deployment_id"]}/{row["advisory_id"]}'
            for suffix,value in {"package":row["ecosystem"]+" "+row["package"],"version":row["version"],
                                 "due":str(row["fix_by"]),"state":"exploited"}.items():
                expect(find(root+"-"+suffix)).to_have_text(value)
        filters.select_option("crane")
        expect(find("exposure-d2/heron")).to_be_hidden()
        find("dashboard-refresh").click()
        expect(filters).to_have_value("crane")
        expect(token).to_have_value("ops")
        expect(find("summary-day")).to_have_text("10")
        expect(find("exposure-d2/heron")).to_be_hidden()
        filters.select_option("heron")
        expect(find("exposure-d2/heron")).to_be_visible()
        assert not errors and not failures and all(url.startswith(base+"/") for url in requests), (errors,failures,requests)
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
        folder=Path(gettempdir()) / "customer" / "screens-2"
        folder.mkdir(parents=True,exist_ok=True)
        shot = page.screenshot(path=str(folder/f"dashboard-{width}.jpg"),full_page=True, quality=32)
        if width == 1280:
            print(f"SCREENSHOT {width} "+base64.b64encode(shot).decode(),flush=True)
        print(f"PASS Dashboard {width}px: keyboard, auth, summary, ordered rows, filters, refresh, same-origin requests",flush=True)
    browser.close()
