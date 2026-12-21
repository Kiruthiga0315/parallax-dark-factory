import base64
import json
import os
from urllib.request import Request, urlopen

from playwright.sync_api import expect, sync_playwright

BASE = os.environ["BASE_URL"].rstrip("/")


def call(path, status, body=None, token="ops", key=None):
    request = Request(BASE + path, json.dumps(body).encode() if body is not None else None,
                      {"Content-Type": "application/json", "Authorization": "Bearer " + token,
                       "Idempotency-Key": key or "browser-fixture"})
    with urlopen(request, timeout=10) as response:
        assert response.status == status, (path, response.status)
        return json.load(response) if status != 204 else None


call("/_test/reset", 204, dict(
    teams=[dict(team_id="t", token="team")],
    deployments=[dict(deployment_id="d1", team_id="t", criticality=3, windows=[0])],
    feed_token="feed", scanner_token="scan", ops_token="ops"))
packages = [dict(ecosystem=eco, package="lib" + eco, version="1.0.0")
            for eco in ("plain", "wren", "heron")]
for package in packages:
    call("/releases", 201, dict(package, day=0), "feed", f"release-{package['ecosystem']}")
call("/deployments/d1/scans", 200, dict(day=1, packages=packages), "scan")
for index in range(52):
    eco = ("heron", "plain", "wren")[index % 3]
    severity = 70 if eco == "wren" else 90
    call("/advisories", 201,
         dict(advisory_id=f"A{index:02}", package="lib" + eco, ecosystem=eco,
              severity=severity, likelihood=500, day=1,
              ranges=[dict(introduced=None, fixed="2.0.0")]), "feed", f"adv-{index}")
call("/advisories/A00/exploited", 200, dict(day=10), "feed")
summary = call("/summary", 200)

with sync_playwright() as p:
    browser = p.chromium.launch(args=["--no-zygote", "--single-process",
                                      "--disable-dev-shm-usage", "--disable-gpu"])
    page = browser.new_page(device_scale_factor=0.45)
    page_errors, transport_errors, network, console = [], [], [], []
    page.on("pageerror", lambda error: page_errors.append(str(error)))
    page.on("requestfailed", lambda request: transport_errors.append(request.url))
    page.on("response", lambda response: network.append((response.url, response.status)))
    page.on("console", lambda message: console.append((message.type, message.text)))

    for width in CHECK_WIDTHS:
        page.set_viewport_size(dict(width=width, height=850))
        page.goto(BASE + "/dashboard")
        find = page.get_by_test_id
        token = find("dashboard-token")
        summary_day = find("summary-day")
        rows = find("exposures").locator(":scope > *")
        expect(token).to_be_visible()
        expect(summary_day).to_be_hidden()
        expect(page.locator('[data-testid^="exposure-"]:visible')).to_have_count(0)

        page.keyboard.press("Tab")
        expect(token).to_be_focused()
        page.keyboard.type("team")
        page.keyboard.press("Tab")
        expect(find("dashboard-open")).to_be_focused()
        page.keyboard.press("Enter")
        expect(find("dashboard-error")).to_be_visible()
        assert find("dashboard-error").inner_text().strip()
        expect(summary_day).to_be_hidden()
        expect(page.locator('[data-testid^="exposure-"]:visible')).to_have_count(0)
        token.fill("ops")

        def slow_response(route):
            import time
            time.sleep(0.20)
            route.continue_()

        page.route("**/summary", slow_response, times=1)
        find("dashboard-open").focus()
        page.keyboard.press("Enter")
        expect(summary_day).to_be_hidden(timeout=500)
        expect(summary_day).to_have_text("10")
        expect(find("dashboard-error")).to_be_hidden()
        for field, value in summary.items():
            expect(find("summary-" + field.replace("_", "-"))).to_have_text(str(value))

        selector = find("exposures-ecosystem")
        values = selector.locator("option").evaluate_all("(options) => options.map(x => x.value)")
        assert set(values) == {"", "plain", "wren", "heron", "crane"}, values
        expected = call("/exposures?limit=50", 200)["exposures"]
        expect(rows).to_have_count(50)
        ids = rows.evaluate_all("(rows) => rows.map(x => x.dataset.testid)")
        assert ids == [f'exposure-{row["deployment_id"]}/{row["advisory_id"]}'
                       for row in expected], ids
        for row in expected[:3]:
            root = f'exposure-{row["deployment_id"]}/{row["advisory_id"]}'
            state = "exploited" if row["exploited"] else "overdue" if row["overdue"] else "open"
            for suffix, value in {"package": row["ecosystem"] + " " + row["package"],
                                  "version": row["version"], "due": str(row["fix_by"]),
                                  "state": state}.items():
                expect(find(root + "-" + suffix)).to_have_text(value)

        selector.select_option("crane")
        expect(rows).to_have_count(0)
        find("dashboard-refresh").focus()
        page.keyboard.press("Enter")
        expect(selector).to_have_value("crane")
        expect(token).to_have_value("ops")
        expect(summary_day).to_have_text("10")
        expect(rows).to_have_count(0)
        selector.focus()
        page.keyboard.press("w")
        expect(selector).to_have_value("wren")
        expect(rows).to_have_count(17)
        assert all("wren " in row for row in rows.all_inner_texts()), rows.all_inner_texts()

        for control in (token, selector, find("dashboard-open"), find("dashboard-refresh")):
            name = control.get_attribute("aria-label") or control.get_attribute("aria-labelledby")
            label = control.evaluate("(el) => [...(el.labels || [])].some(l => l.innerText.trim())")
            assert name or label or control.inner_text().strip() and control.evaluate(
                "(el) => el.tagName === 'BUTTON'"), (width, control)
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
        assert not page_errors, page_errors
        assert not transport_errors, transport_errors
        assert all(url.startswith(BASE + "/") for url, _ in network), network
        assert all(status < 400 or status == 403 and
                   url.split("?")[0].endswith(("/summary", "/exposures"))
                   for url, status in network), network
        unexpected = [message for level, message in console
                      if level == "error" and "403" not in message]
        assert not unexpected, unexpected
        ratios = page.evaluate(r"""() => {
            const channels = color => color.match(/[0-9.]+/g).map(Number);
            const linear = value => {
                const n = value / 255;
                return n <= 0.04045 ? n / 12.92 : ((n + 0.055) / 1.055) ** 2.4;
            };
            const luminance = color => {
                const [r, g, b] = color.slice(0, 3).map(linear);
                return 0.2126 * r + 0.7152 * g + 0.0722 * b;
            };
            return Object.fromEntries(
                ['dashboard-open', 'dashboard-refresh', 'summary-day', 'summary-risk',
                 'exposures-ecosystem', 'exposure-d1/A02-state'].map(id => {
                    let el = document.querySelector('[data-testid="' + id + '"]');
                    const fg = channels(getComputedStyle(el).color);
                    let bg = channels(getComputedStyle(el).backgroundColor);
                    while (bg[3] === 0 && el.parentElement) {
                        el = el.parentElement;
                        bg = channels(getComputedStyle(el).backgroundColor);
                    }
                    if (bg[3] === 0) bg = [255, 255, 255];
                    const values = [luminance(fg), luminance(bg)].sort((a, b) => b - a);
                    return [id, Number(((values[0] + 0.05) / (values[1] + 0.05)).toFixed(2))];
                }));
        }""")
        print(f"CONTRAST {width} {json.dumps(ratios, sort_keys=True)}", flush=True)
        print(f"PASS dashboard {width}px keyboard, loading, rejected token, 50-row cap, "
              "state labels, filter, refresh, control names and network", flush=True)
        if CAPTURE:
            shot = page.screenshot(type="jpeg", quality=28, full_page=False)
            print(f"SCREENSHOT {width} " + base64.b64encode(shot).decode(), flush=True)
    browser.close()
