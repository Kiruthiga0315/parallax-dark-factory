import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from contract import Failure, ID, decode, encoded, invalid, matching, missing, number
from store import (Store, advisory, advisory_row, deployment, deployment_row, export_state,
                   exposures, historical_day, import_state, knowledge_cutoff, mutate, reset, summary)
from versions import ecosystem

DASHBOARD_ASSETS = {
    "/dashboard": ("dashboard.html", "text/html; charset=utf-8"),
    "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
    "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
}


ROUTES = (
    ("POST", r"/tokens", "token", ("ops",)),
    ("POST", r"/releases", "release", ("feed",)),
    ("POST", r"/yanks", "yank", ("feed",)),
    ("POST", r"/freezes", "freeze", ("team", "ops")),
    ("POST", r"/acceptances", "accept", ("team", "ops")),
    ("POST", r"/advisories", "publish", ("feed",)),
    ("POST", r"/advisories/([^/]+)/exploited", "exploit", ("feed",)),
    ("POST", r"/advisories/([^/]+)/amendments", "amend", ("feed",)),
    ("POST", r"/advisories/([^/]+)/withdrawal", "withdraw", ("feed",)),
    ("GET", r"/advisories/([^/]+)", "advisory", ("ops",)),
    ("POST", r"/deployments/([^/]+)/scans", "scan", ("scanner",)),
    ("POST", r"/deployments/([^/]+)/changes", "change", ("ops",)),
    ("GET", r"/deployments/([^/]+)", "deployment", ("team", "ops")),
    ("GET", r"/exposures", "exposures", ("team", "ops")),
    ("GET", r"/summary", "summary", ("ops",)),
    ("POST", r"/plans", "plan", ("ops",)),
)
ROUTES = tuple((method, re.compile(pattern), action, roles) for method, pattern, action, roles in ROUTES)


def authenticate(db, header):
    match = re.fullmatch(r"Bearer +(.+)", header or "", flags=re.IGNORECASE)
    if match:
        token = match[1]
        candidates = [token]
        try:
            utf8 = token.encode("latin-1").decode("utf-8")
        except UnicodeError:
            pass
        else:
            if utf8 != token:
                candidates.append(utf8)
        for candidate in candidates:
            row = db.execute("SELECT role, caller FROM tokens WHERE token = ? AND active = 1", (candidate,)).fetchone()
            if row is not None:
                return tuple(row)
    raise Failure(401, "unauthenticated", "A valid bearer token is required.")


def query_values(query):
    try:
        return parse_qs(query, keep_blank_values=True, errors="strict", max_num_fields=16)
    except (ValueError, UnicodeError):
        invalid("Invalid query.")


def as_of_query(db, values):
    days = values.get("as_of", [None])
    if len(days) != 1:
        invalid("Invalid as_of day.")
    return historical_day(db, days[0])


def temporal_query(db, values):
    as_of = as_of_query(db, values)
    known = values.get("known", [None])
    if len(known) != 1:
        invalid("Invalid known day.")
    return as_of, knowledge_cutoff(db, as_of, known[0])


def exposure_query(db, identity, query):
    values = query_values(query)
    dep_id = values.get("deployment_id", [None])[0]
    if dep_id is not None:
        deployment_row(db, dep_id, identity)
    if not values.keys() <= {"deployment_id", "limit", "after", "ecosystem", "as_of", "known"} or any(
        len(parts) != 1 for name, parts in values.items() if name not in ("as_of", "known")
    ):
        invalid("Invalid exposure query.")
    raw_limit = values.get("limit", ["100"])[0]
    if not re.fullmatch(r"[0-9]+", raw_limit):
        invalid("Invalid exposure limit.")
    limit = number(int(raw_limit), 1, 500)
    after = values.get("after", [None])[0]
    if after is not None:
        after = after.split("/")
        if len(after) != 2:
            invalid("Invalid exposure cursor.")
        for part in after:
            matching(part, ID)
    name = ecosystem(values["ecosystem"][0]) if "ecosystem" in values else None
    return exposures(db, identity, dep_id, limit, after, name, *temporal_query(db, values))


class Handler(BaseHTTPRequestHandler):
    server_version = "Exposure"

    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def log_request(self, code="-", size="-"):
        pass

    def respond(self, status, body):
        data = b"" if body is None else encoded(body).encode("ascii")
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        if status != 204:
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def read_chunks(self, maximum):
        payload = bytearray()
        while True:
            line = self.rfile.readline(8193)
            chunk = line.partition(b";")[0].strip()
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", chunk):
                invalid("Invalid chunk size.")
            size = int(chunk, 16)
            if size == 0:
                for _ in range(64):
                    trailer = self.rfile.readline(8193)
                    if trailer == b"\r\n":
                        return bytes(payload)
                    if not trailer.endswith(b"\r\n"):
                        break
                invalid("Invalid chunk trailers.")
            if size > maximum - len(payload):
                invalid("The request body is too large.")
            data = self.rfile.read(size)
            if len(data) != size or self.rfile.read(2) != b"\r\n":
                invalid("Incomplete chunk.")
            payload.extend(data)

    def read_body(self, maximum):
        lengths = self.headers.get_all("Content-Length") or []
        encodings = self.headers.get_all("Transfer-Encoding") or []
        if encodings:
            if lengths or len(encodings) != 1 or encodings[0].lower().strip() != "chunked":
                invalid("Invalid request framing.")
            return self.read_chunks(maximum)
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,12}", lengths[0]):
            invalid("A valid Content-Length or chunked framing is required.")
        length = int(lengths[0])
        if length > maximum:
            invalid("The request body is too large.")
        raw = self.rfile.read(length)
        if len(raw) != length:
            invalid("Incomplete request body.")
        return raw

    def serve(self):
        try:
            status, body = self.dispatch()
        except Failure as error:
            status, body = error.status, error.body
        except TimeoutError:
            status, body = 422, {"error": {"code": "validation_failed", "message": "Incomplete request body."}}
        try:
            if status is not None:
                self.respond(status, body)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    def dispatch(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        store = self.server.store
        if self.command == "GET" and path in DASHBOARD_ASSETS:
            filename, content_type = DASHBOARD_ASSETS[path]
            payload = Path(__file__).with_name(filename).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'")
            self.end_headers()
            self.wfile.write(payload)
            return None, None
        if self.command == "GET" and path == "/health":
            return 200, {"status": "ok"}
        if self.command == "GET" and path == "/_test/export":
            return 200, store.read(export_state)
        if self.command == "POST" and path in ("/_test/reset", "/_test/import"):
            action = reset if path == "/_test/reset" else import_state
            body = decode(self.read_body(256 * 1024 * 1024))
            return store.write(lambda db: action(db, body))

        for method, pattern, action, roles in ROUTES:
            match = pattern.fullmatch(path)
            if method == self.command and match:
                break
        else:
            missing()
        record_id = unquote(match[1]) if match.lastindex else None
        authorization = self.headers.get("Authorization")

        def authorized_target(db):
            identity = authenticate(db, authorization)
            if identity[0] not in roles:
                raise Failure(403, "forbidden", "The caller cannot perform this operation.")
            row = None
            if action in ("scan", "change", "deployment"):
                row = deployment_row(db, record_id, identity)
            elif action in ("advisory", "exploit", "amend", "withdraw"):
                row = advisory_row(db, record_id)
            return identity, row

        if self.command == "GET":
            def read(db):
                identity, row = authorized_target(db)
                if action == "deployment":
                    return 200, deployment(db, row, as_of_query(db, query_values(parsed.query)))
                if action == "advisory":
                    return 200, advisory(row)
                if action == "exposures":
                    return 200, exposure_query(db, identity, parsed.query)
                return 200, summary(db, *temporal_query(db, query_values(parsed.query)))
            return store.read(read)

        # Reject unauthorized or unknown targets before reading the body.
        # Recheck under the write transaction, since a reset or rotation can race a read.
        store.read(authorized_target)
        body = decode(self.read_body(8 * 1024 * 1024))
        keys = self.headers.get_all("Idempotency-Key") or []
        key = keys[0] if len(keys) == 1 else None
        if key is not None:
            try:
                key = key.encode("latin-1").decode("utf-8")
            except UnicodeError:
                pass

        def write(db):
            identity, row = authorized_target(db)
            return mutate(db, identity, path, action, row, body, key)
        return store.write(write)

    do_GET = serve
    do_POST = serve


class Server(ThreadingHTTPServer):
    request_queue_size = 128


def main():
    # Versions are bounded by their grammar. Days intentionally have no
    # fixed-width integer limit in the API.
    sys.set_int_max_str_digits(0)
    path = os.environ.get("EXPOSURE_DB", "/data/exposure.sqlite3")
    port = int(os.environ.get("PORT", "8080"))
    store = Store(path)
    server = Server(("0.0.0.0", port), Handler)
    server.store = store
    print(f"Exposure is listening on port {server.server_port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
