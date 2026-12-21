"""Builder dashboard check against the isolated candidate."""
import json
import os
from urllib.request import Request, urlopen

from playwright.sync_api import sync_playwright

BASE = os.environ["BASE_URL"].rstrip("/")


def post(path, body, token=None, key=None, status=201):
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers.update({"Authorization": f"Bearer {token}", "Idempotency-Key": key})
    with urlopen(Request(BASE + path, json.dumps(body).encode(), headers)) as response:
        assert response.status == status, (path, response.status)


def main():
    post("/_test/reset", {
        "teams": [{"team_id": "team", "token": "team-token"}],
        "deployments": [{"deployment_id": "d1", "team_id": "team", "criticality": 5, "windows": [0]}],
        "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
    }, status=204)
    for ecosystem, version in (("heron", "1.0"), ("crane", "1.0")):
        post("/releases", {"ecosystem": ecosystem, "package": "lib", "version": version, "day": 0},
             "feed-token", ecosystem)
        post("/advisories", {
            "ecosystem": ecosystem, "package": "lib", "advisory_id": ecosystem,
            "severity": 90, "likelihood": 0, "day": 0, "ranges": [{"introduced": None, "fixed": None}],
        }, "feed-token", f"{ecosystem}-advisory")
    post("/deployments/d1/scans", {"day": 0, "packages": [
        {"ecosystem": "heron", "package": "lib", "version": "1.0.0"},
        {"ecosystem": "crane", "package": "lib", "version": "1.0"},
    ]}, "scanner-token", "scan", 200)

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(args=["--no-sandbox"])
        page = browser.new_page(viewport={"width": 390, "height": 780})
        errors = []
        external = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on("request", lambda request: external.append(request.url) if not request.url.startswith(BASE + "/") else None)
        page.goto(BASE + "/dashboard")
        summary = page.get_by_test_id("summary-open-exposures")
        assert not summary.is_visible()
        page.get_by_test_id("dashboard-token").fill("team-token")
        page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("dashboard-error").wait_for(state="visible")
        assert not summary.is_visible()
        page.get_by_test_id("dashboard-token").fill("ops-token")
        page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("exposure-d1/crane").wait_for()
        assert summary.inner_text() == "2"
        page.get_by_test_id("exposures-ecosystem").select_option("heron")
        page.get_by_test_id("exposure-d1/crane").wait_for(state="detached")
        assert page.get_by_test_id("exposure-d1/heron-package").inner_text() == "heron lib"
        assert page.get_by_test_id("exposure-d1/heron-version").inner_text() == "1.0.0"
        assert page.get_by_test_id("exposure-d1/heron-due").inner_text() == "7"
        assert page.get_by_test_id("exposure-d1/heron-state").inner_text() == "open"
        day = 10**32 + 1
        post("/advisories/heron/exploited", {"day": day}, "feed-token", "exploit", 200)
        page.get_by_test_id("dashboard-refresh").click()
        page.wait_for_function("(day) => document.querySelector('[data-testid=summary-day]').textContent === day", arg=str(day))
        assert page.get_by_test_id("exposure-d1/heron-state").inner_text() == "exploited"
        assert page.get_by_test_id("exposures-ecosystem").input_value() == "heron"
        assert not errors and not external, (errors, external)
        assert page.evaluate("document.documentElement.scrollWidth === innerWidth")
        browser.close()
    print("PASS: offline mobile dashboard, ops authentication, ecosystem filtering, refresh, and exact decimal days")


if __name__ == "__main__":
    main()
