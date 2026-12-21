"""Stage 3 source mutations and exact-tree in-process checks."""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from urllib.error import HTTPError
from urllib.parse import urlsplit

PRODUCT = "ac04ea9a062112e541bddcf078df03a1d7126567"
FREEZE = "81b54c8a69c423339a49f9f5cf04575286b98d97"
CUSTOMER = "910e4f3ecc189feccb5771dd858a03e33e67f1c2"
HERE = Path(__file__).resolve().parent
DEFAULT_SHIPPED = Path("/Users/kiruthiga/Dark Factory/operator/reference/kickoff/challenges/exposure/test")

MUTANTS = (
    ("S3-017 skip outgoing requirements", "policy.py",
     "for target, interval in self.catalog.requirements.get((source, version), ()):",
     "for target, interval in ():"),
    ("S3-018 skip unchanged dependents", "policy.py",
     "for dependent, interval in self.original_incoming[source]:",
     "for dependent, interval in ():"),
    ("S3-019 omit joint sets", "policy.py",
     "for deployment, package, targets in joint:",
     "for deployment, package, targets in ():"),
    ("S3-023 read start instead of end of day", "store.py",
     "AND ({alias}.until IS NULL OR (length({alias}.until), {alias}.until) > (length(:day), :day))",
     "AND ({alias}.until IS NULL OR (length({alias}.until), {alias}.until) >= (length(:day), :day))"),
    ("S3-024 use current ancestry", "store.py",
     "graphs[group] = dependency_roots(db, *group, as_of)",
     "graphs[group] = dependency_roots(db, *group, None)"),
    ("S3-025 exclude exact flag day", "store.py",
     'int(row["exploited"]) <= day', 'int(row["exploited"]) < day'),
    ("S3-038 ignore imported lower bound", "store.py",
     "if not int(floor) <= day <= int(latest):", "if not 0 <= day <= int(latest):"),
)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=HERE.parent)


def unpack(stage, root):
    archive = git("archive", PRODUCT, stage)
    with tarfile.open(fileobj=io.BytesIO(archive)) as source:
        source.extractall(root, filter="data")


def transport(stage, database):
    from types import SimpleNamespace
    sys.path.insert(0, str(stage))
    from server import Handler
    from store import Store
    store = Store(str(database))

    class Stream:
        def __init__(self, raw):
            self.raw = io.BytesIO(raw)
            self.written = io.BytesIO()

        def settimeout(self, timeout):
            pass

        def makefile(self, mode, buffering):
            return self.raw if mode == "rb" else self.written

        def sendall(self, data):
            self.written.write(data)

    def request(method, path, headers, data, declared_length=None):
        headers = {name: value for name, value in headers.items() if name.lower() != "content-length"}
        length = len(data) if declared_length is None else declared_length
        raw = f"{method} {path} HTTP/1.0\r\nContent-Length: {length}\r\n"
        raw += "".join(f"{name}: {value}\r\n" for name, value in headers.items())
        stream = Stream(raw.encode() + b"\r\n" + data)
        Handler(stream, ("mutation-replay", 0), SimpleNamespace(store=store))
        head, body = stream.written.getvalue().split(b"\r\n\r\n", 1)
        fields = [line.decode("latin-1").split(": ", 1) for line in head.split(b"\r\n")[1:]]
        status = int(head.split(b" ", 2)[1])
        return status, dict(fields), body

    def urllib(request_in, timeout=None):
        status, headers, body = request(request_in.get_method(), request_in.selector,
                                        request_in.headers, request_in.data or b"")
        result = io.BytesIO(body)
        result.status = status
        result.headers = headers
        if status >= 400:
            raise HTTPError(request_in.full_url, status, "", headers, result)
        return result

    return request, urllib


def route_browser(request):
    try:
        from playwright.sync_api import Browser, BrowserContext, BrowserType
    except ImportError:
        return

    def install(original):
        def page_with_transport(owner, *args, **kwargs):
            page = original(owner, *args, **kwargs)

            def route_to_handler(route):
                incoming = route.request
                url = urlsplit(incoming.url)
                path = url.path + ("?" + url.query if url.query else "")
                status, headers, body = request(incoming.method, path, incoming.headers,
                                                incoming.post_data_buffer or b"")
                route.fulfill(status=status, headers=headers, body=body)

            page.route(os.environ["BASE_URL"] + "/**", route_to_handler)
            return page
        return page_with_transport

    Browser.new_page = install(Browser.new_page)
    BrowserContext.new_page = install(BrowserContext.new_page)
    launch = BrowserType.launch

    def launch_local(browser, *args, **kwargs):
        # The sandbox can launch the headless shell in one process. Keep the
        # suite's origin and other flags, and run its assertions unchanged.
        if kwargs.get("channel") == "chromium":
            del kwargs["channel"]
        flags = kwargs.get("args", [])
        kwargs["args"] = list(dict.fromkeys([*flags, "--no-zygote", "--single-process", "--disable-gpu"]))
        return launch(browser, *args, **kwargs)

    BrowserType.launch = launch_local


def run_shipped(request, shipped_root):
    import httpx
    import pytest
    sys.path.insert(0, str(shipped_root.parents[2]))
    original = httpx.Client.__init__

    def connect(client, *args, **kwargs):
        def dispatch(incoming):
            status, headers, body = request(incoming.method, incoming.url.raw_path.decode(),
                                            incoming.headers, incoming.read())
            return httpx.Response(status, headers=headers, content=body)
        kwargs["transport"] = httpx.MockTransport(dispatch)
        original(client, *args, **kwargs)

    httpx.Client.__init__ = connect
    return pytest.main(["-q", "--import-mode=importlib", "-p", "no:cacheprovider", "-p", "harness.plugin",
                        "--base-url", os.environ["BASE_URL"], "--implementation-stage", "3",
                        *(str(shipped_root / f"stage_{i}") for i in (1, 2, 3))])


def run_customer(mode, open_request):
    from urllib import request
    request.urlopen = open_request
    case = mode.removeprefix("customer-")
    path = f"customer/stage-3-{case}.py"
    settings = {"__name__": "__main__", "__file__": path}
    if case == "dashboard":
        from playwright.sync_api import Route
        # Continue the customer delay route into the in-process HTTP adapter.
        Route.continue_ = Route.fallback
        settings.update(CHECK_WIDTHS=(390, 768, 1280), CAPTURE=False)
    if case == "migration":
        settings["LEGACY_FIXTURE"] = json.loads(git("show", f"{CUSTOMER}:customer/stage-3-legacy-fixture.json"))
    exec(compile(git("show", f"{CUSTOMER}:{path}"), path, "exec"), settings)
    return 0


def interrupted_write(request, stage3):
    stage3.reset()
    initial = stage3.call("/_test/export")
    headers = {"Authorization": "Bearer feed", "Content-Type": "application/json",
               "Idempotency-Key": "interrupted"}
    for body, length in ((b"{", 100), (b"{", 1), (b"", 0)):
        status, _, raw = request("POST", "/releases", headers, body, declared_length=length)
        stage3.eq("S3-001 incomplete or malformed body", (422, "validation_failed"),
                  (status, json.loads(raw)["error"]["code"]))
    stage3.eq("S3-001 interrupted write leaves snapshot intact", initial, stage3.call("/_test/export"))
    stage3.release("recovered", "1.0.0", key="interrupted")
    print("PASS interrupted and malformed writes leave state and retry key intact")


def child(mode, stage, verifier_file, fixtures, shipped_root):
    import importlib.util
    os.environ["BASE_URL"] = "http://mutation.invalid"
    request, urllib = transport(stage, stage.parent / f"{mode.replace(':', '-')}.sqlite3")
    if mode == "breaker":
        import stage3
        stage3.urlopen = urllib
        stage3.dependency_plans()
        stage3.historical_boundaries()
        interrupted_write(request, stage3)
        return 0
    if mode in ("shipped", "verifier", "builder-browser", "customer-dashboard"):
        route_browser(request)
    if mode == "shipped":
        return run_shipped(request, shipped_root)
    if mode == "builder-browser":
        sys.path.insert(0, str(stage / "tests"))
        import browser
        browser.urlopen = urllib
        browser.main()
        return 0
    if mode.startswith("customer-"):
        return run_customer(mode, urllib)
    if mode.startswith("builder-capture"):
        level = int(mode[-1])
        sys.path.insert(0, str(stage / "tests"))
        import probe
        probe.urlopen = urllib
        (probe.scenario if level == 1 else probe.stage_two)()
        document = probe.call("/_test/export")
        (fixtures / f"builder{level}.json").write_text(json.dumps(document))
        return 0
    spec = importlib.util.spec_from_file_location("frozen", verifier_file)
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    verifier.urlopen = urllib
    if mode.startswith("capture"):
        level = int(mode[-1])
        result = verifier.capture_legacy(verifier.HTTP(os.environ["BASE_URL"]), level)
        (fixtures / f"stage{level}.json").write_text(json.dumps(result))
        return 0
    sys.argv[:] = [str(verifier_file), "--stage1-fixture", str(fixtures / "stage1.json"),
                   "--stage2-fixture", str(fixtures / "stage2.json")]
    return verifier.main()


def run(args, env):
    return subprocess.run([sys.executable, "-B", *map(str, args)], env=env, text=True,
                          capture_output=True, timeout=120)


def summarize(label, result):
    import re
    lines = (result.stdout + result.stderr).splitlines()
    selected = [line for line in lines if line.startswith(
        ("PASS", "FAIL", "BLOCKED", "STAGE 3", "FAILED", "ERROR", "AssertionError", "==="))
        or re.match(r"^\d+ (?:passed|failed|error|skipped)", line)]
    print(f"  {label} exit={result.returncode}")
    setup_error = label == "shipped" and any(line.startswith("ERROR ") for line in lines)
    for line in (lines if setup_error else selected or lines[-4:]):
        print(f"    {line}")


def main():
    shipped = Path(os.getenv("EXPOSURE_SHIPPED_TEST", DEFAULT_SHIPPED))
    environment = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    with tempfile.TemporaryDirectory(prefix="exposure-breaker-") as directory:
        root = Path(directory)
        verifier = root / "acceptance.py"
        verifier.write_bytes(git("show", f"{FREEZE}:verify/stage-3/acceptance.py"))
        for level in (1, 2):
            stage = f"stage-{level}"
            unpack(stage, root)
            capture = run([__file__, f"capture:{level}", root / stage, verifier, root, shipped], environment)
            assert capture.returncode == 0, capture.stdout + capture.stderr
            capture = run([__file__, f"builder-capture:{level}", root / stage, verifier, root, shipped], environment)
            assert capture.returncode == 0, capture.stdout + capture.stderr
            environment[f"STAGE_{('ONE', 'TWO')[level-1]}_EXPORT"] = (root / f"builder{level}.json").read_text()
            print(f"Captured genuine Stage {level} export from {PRODUCT}:{stage}")

        builder_kills = shipped_kills = verifier_kills = customer_kills = band_kills = 0
        uncaught = []
        customer_cases = tuple(f"customer-{case}" for case in ("http", "migration", "regression", "dashboard"))
        for index, patch in enumerate((None, *MUTANTS)):
            case_root = root / str(index)
            case_root.mkdir()
            unpack("stage-3", case_root)
            stage = case_root / "stage-3"
            name = patch[0] if patch else "Exact revision baseline"
            print(name)
            if patch:
                _, filename, old, new = patch
                target = stage / filename
                original = target.read_text()
                assert original.count(old) == 1, (filename, old)
                target.write_text(original.replace(old, new))
            results = {"builder": run([stage / "tests/in_process.py"], environment)}
            for label in ("builder-browser", "shipped", "verifier", "breaker", *customer_cases):
                results[label] = run([__file__, label, stage, verifier, root, shipped], environment)
            for label, result in results.items():
                summarize(label, result)
            kills = {
                "builder": any("AssertionError" in results[label].stderr
                               for label in ("builder", "builder-browser")),
                "shipped": "FAILED " in results["shipped"].stdout,
                "verifier": any(line.startswith("FAIL ") for line in results["verifier"].stdout.splitlines()),
                "breaker": "AssertionError" in results["breaker"].stderr,
                "customer": any("AssertionError" in results[label].stderr for label in customer_cases),
            }
            if not patch:
                assert all(results[label].returncode == 0 for label in
                           ("builder", "builder-browser", "shipped", "breaker", *customer_cases))
                assert results["verifier"].returncode in (0, 2) and not kills["verifier"]
                continue
            print("  caught-by " + (", ".join(label for label, caught in kills.items() if caught) or "UNCAUGHT"))
            builder_kills += kills["builder"]
            shipped_kills += kills["shipped"]
            verifier_kills += kills["verifier"]
            customer_kills += kills["customer"]
            band_kills += kills["builder"] or kills["verifier"] or kills["breaker"] or kills["customer"]
            if not any(kills.values()):
                uncaught.append(name)
        print(f"seeded={len(MUTANTS)} builder={builder_kills} shipped={shipped_kills} "
              f"verifier={verifier_kills} customer={customer_kills} band={band_kills} "
              f"equivalent=0 uncaught={len(uncaught)}")
        if uncaught:
            print("UNCAUGHT " + ", ".join(uncaught))


if __name__ == "__main__":
    if len(sys.argv) == 1:
        main()
    else:
        mode, *paths = sys.argv[1:]
        sys.exit(child(mode, *map(Path, paths)))
