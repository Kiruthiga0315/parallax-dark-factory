import base64
import binascii
import hashlib
import hmac
import json
import sqlite3
import threading
import zlib
from pathlib import Path

from contract import Failure, conflict, encoded, invalid, missing, validate, validate_reset
from policy import affected, fix_by, ranges, upgrades
from versions import version_key


LEGACY_TABLES = {
    "metadata": 3, "teams": 1, "tokens": 4, "deployments": 5,
    "releases": 3, "installed": 3, "advisories": 7, "exposures": 4,
    "plans": 2, "retries": 7,
}
TABLES = dict(LEGACY_TABLES, releases=6, installed=5, advisories=8, freezes=4)
FORMAT = "exposure-stage-2"
LEGACY_FORMAT = "exposure-stage-1"
SNAPSHOT_LIMIT = 512 * 1024 * 1024


class Store:
    def __init__(self, path):
        self.path = path
        self.writer = threading.Lock()
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.write_db = self.connect()
        self.write_db.execute("PRAGMA journal_mode=WAL")
        schema = Path(__file__).with_name("schema.sql").read_text()
        self.write_db.executescript(schema)

    def connect(self):
        db = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False)
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        db.row_factory = sqlite3.Row
        return db

    def read(self, operation):
        db = self.connect()
        try:
            db.execute("BEGIN")
            return operation(db)
        finally:
            db.close()

    def write(self, operation):
        with self.writer:
            db = self.write_db
            db.execute("BEGIN IMMEDIATE")
            try:
                response = operation(db)
                db.commit()
                return response
            finally:
                if db.in_transaction:
                    db.rollback()


def clear(db):
    for table in reversed(TABLES):
        db.execute(f"DELETE FROM {table}")


def reset(db, body):
    validate_reset(body)
    clear(db)
    db.execute("INSERT INTO metadata VALUES (1, '0', ?)", (encoded(body),))
    for role in ("feed", "scanner", "ops"):
        db.execute("INSERT INTO tokens VALUES (?, ?, ?, 1)", (body[f"{role}_token"], role, ""))
    for team in body["teams"]:
        db.execute("INSERT INTO teams VALUES (?)", (team["team_id"],))
        db.execute("INSERT INTO tokens VALUES (?, 'team', ?, 1)", (team["token"], team["team_id"]))
    for dep in body["deployments"]:
        db.execute("INSERT INTO deployments VALUES (?, ?, ?, ?, NULL)",
                   (dep["deployment_id"], dep["team_id"], dep["criticality"], encoded(dep["windows"])))
    return 204, None


def export_state(db):
    compressor = zlib.compressobj()
    payload = bytearray()
    digest = hashlib.sha256()

    def append(part):
        raw = part.encode("ascii")
        digest.update(raw)
        payload.extend(compressor.compress(raw))

    # Encode table rows incrementally so exporting a long journal does not build
    # an additional in-memory copy of the entire database.
    append("[")
    for index, table in enumerate(TABLES):
        if index:
            append(",")
        append("[")
        for row_index, row in enumerate(db.execute(f"SELECT * FROM {table} ORDER BY 1, 2" if TABLES[table] > 1
                                                   else f"SELECT * FROM {table} ORDER BY 1")):
            if row_index:
                append(",")
            append(encoded(tuple(row)))
        append("]")
    append("]")
    payload.extend(compressor.flush())
    return {"format": FORMAT, "sha256": digest.hexdigest(), "data": base64.b64encode(payload).decode("ascii")}


def migrate_rows(table, rows):
    for row in rows:
        if table == "releases":
            package, version, day = row
            yield "plain", package, version, encoded(version_key("plain", version)), day, None
        elif table == "installed":
            deployment, package, version = row
            yield deployment, "plain", package, version, encoded(version_key("plain", version))
        elif table == "advisories":
            yield row[0], "plain", *row[1:]
        else:
            # Old plan and retry JSON is historical. Preserve it as written.
            yield row


def import_state(db, body):
    if type(body) is not dict or set(body) != {"format", "sha256", "data"}:
        invalid("Expected an Exposure state export.")
    if body["format"] not in (FORMAT, LEGACY_FORMAT):
        invalid("Expected an Exposure state export.")
    legacy = body["format"] == LEGACY_FORMAT
    source_tables = LEGACY_TABLES if legacy else TABLES
    try:
        compressed = base64.b64decode(body["data"], validate=True)
        inflater = zlib.decompressobj()
        raw = inflater.decompress(compressed, SNAPSHOT_LIMIT + 1)
        if len(raw) > SNAPSHOT_LIMIT or not inflater.eof or inflater.unused_data:
            invalid("Invalid snapshot payload.")
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), body["sha256"]):
            invalid("Invalid snapshot checksum.")
        data = json.loads(raw)
        if type(data) is not list or len(data) != len(source_tables):
            invalid("Invalid snapshot tables.")
        clear(db)
        for (table, width), rows in zip(source_tables.items(), data):
            if type(rows) is not list or (table == "metadata" and len(rows) != 1):
                invalid("Invalid snapshot table.")
            if any(type(row) is not list or len(row) != width for row in rows):
                invalid("Invalid snapshot rows.")
            placeholders = ",".join("?" for _ in range(TABLES[table]))
            db.executemany(f"INSERT INTO {table} VALUES ({placeholders})", migrate_rows(table, rows) if legacy else rows)
        day, initial = db.execute("SELECT day, initial FROM metadata").fetchone()
        if int(day) < 0 or str(int(day)) != day:
            invalid("Invalid snapshot day.")
        if initial is not None:
            validate_reset(json.loads(initial))
        if db.execute("PRAGMA foreign_key_check").fetchone():
            invalid("Invalid snapshot references.")
    except (ValueError, TypeError, OverflowError, RecursionError, AttributeError, binascii.Error, sqlite3.Error, zlib.error):
        invalid("Invalid snapshot data.")
    return 204, None


def current_day(db):
    return int(db.execute("SELECT day FROM metadata").fetchone()[0])


def deployment_row(db, dep_id, identity):
    row = db.execute("SELECT * FROM deployments WHERE id = ?", (dep_id,)).fetchone()
    if row is None or (identity[0] == "team" and row["team"] != identity[1]):
        missing()
    return row


def advisory_row(db, advisory_id):
    row = db.execute("SELECT * FROM advisories WHERE id = ?", (advisory_id,)).fetchone()
    if row is None:
        missing()
    return row


def day_or_none(value):
    return None if value is None else int(value)


def deployment(db, row):
    installed = db.execute("SELECT ecosystem, package, version FROM installed WHERE deployment = ? ORDER BY ecosystem, package",
                           (row["id"],))
    return {"deployment": {
        "deployment_id": row["id"], "team_id": row["team"], "criticality": row["criticality"],
        "windows": json.loads(row["windows"]), "last_scan_day": day_or_none(row["last_scan"]),
        "packages": [dict(item) for item in installed],
    }}


def advisory(row):
    return {"advisory": {
        "advisory_id": row["id"], "ecosystem": row["ecosystem"], "package": row["package"], "ranges": json.loads(row["ranges"]),
        "severity": row["severity"], "likelihood": row["likelihood"],
        "published_day": int(row["published"]), "exploited_day": day_or_none(row["exploited"]),
    }}


def exposures(db, identity, dep_id, limit, after, ecosystem):
    filters = []
    values = []
    if identity[0] == "team":
        filters.append("d.team = ?")
        values.append(identity[1])
    if dep_id is not None:
        filters.append("e.deployment = ?")
        values.append(dep_id)
    if ecosystem is not None:
        filters.append("a.ecosystem = ?")
        values.append(ecosystem)
    if after is not None:
        filters.append("(e.deployment, e.advisory) > (?, ?)")
        values.extend(after)
    where = " AND ".join(filters) if filters else "1"
    values.append(limit + 1)
    rows = db.execute(f"""
        SELECT e.deployment, e.advisory, e.opened, e.fix_by, a.ecosystem, a.package, a.exploited, i.version
        FROM exposures e
        JOIN deployments d ON d.id = e.deployment
        JOIN advisories a ON a.id = e.advisory
        JOIN installed i ON i.deployment = e.deployment AND i.ecosystem = a.ecosystem AND i.package = a.package
        WHERE {where}
        ORDER BY e.deployment, e.advisory LIMIT ?
    """, values).fetchall()
    day = current_day(db)
    return {"exposures": [{
        "deployment_id": row["deployment"], "advisory_id": row["advisory"],
        "ecosystem": row["ecosystem"], "package": row["package"],
        "version": row["version"], "opened_day": int(row["opened"]), "fix_by": int(row["fix_by"]),
        "exploited": row["exploited"] is not None, "overdue": day > int(row["fix_by"]),
    } for row in rows[:limit]], "has_more": len(rows) > limit}


def summary(db):
    day = current_day(db)
    # Decimal days are stored as text to preserve integers outside SQLite's
    # signed 64-bit range. Canonical decimal strings compare by length first.
    row = db.execute("""
        SELECT count(*), coalesce(sum(overdue), 0), coalesce(sum(exploited), 0),
               coalesce(sum(criticality * severity * (1 + 9 * exploited) * (1 + 4 * overdue)), 0)
        FROM (
            SELECT d.criticality, a.severity, a.exploited IS NOT NULL AS exploited,
                   (length(e.fix_by), e.fix_by) < (length(:day), :day) AS overdue
            FROM exposures e
            JOIN deployments d ON d.id = e.deployment
            JOIN advisories a ON a.id = e.advisory
        )
    """, {"day": str(day)}).fetchone()
    return dict(zip(("day", "open_exposures", "overdue", "exploited_open", "risk"), (day, *row)))


def exchange_token(db, body):
    if "team_id" in body:
        role, caller = "team", body["team_id"]
        if db.execute("SELECT 1 FROM teams WHERE id = ?", (caller,)).fetchone() is None:
            missing()
        target = {"team_id": caller}
    else:
        role, caller = body["role"], ""
        target = {"role": role}
    token = body["token"]
    if db.execute("SELECT 1 FROM tokens WHERE token = ?", (token,)).fetchone():
        conflict("token_taken", "The token has already been assigned.")
    db.execute("UPDATE tokens SET active = 0 WHERE role = ? AND caller = ? AND active = 1", (role, caller))
    db.execute("INSERT INTO tokens VALUES (?, ?, ?, 1)", (token, role, caller))
    return 200, {"token": {**target, "day": body["day"]}}


def release_identity(body):
    ecosystem = body.get("ecosystem", "plain")
    return ecosystem, body["package"], encoded(version_key(ecosystem, body["version"]))


def release(db, body):
    ecosystem, package, key = release_identity(body)
    if db.execute("SELECT 1 FROM releases WHERE ecosystem = ? AND package = ? AND version_key = ?",
                  (ecosystem, package, key)).fetchone():
        conflict("already_released", "The package version has already been released.")
    db.execute("INSERT INTO releases VALUES (?, ?, ?, ?, ?, NULL)",
               (ecosystem, package, body["version"], key, str(body["day"])))
    return 201, {"release": {**body, "ecosystem": ecosystem}}


def yank(db, body):
    ecosystem, package, key = release_identity(body)
    row = db.execute("SELECT version, yanked FROM releases WHERE ecosystem = ? AND package = ? AND version_key = ?",
                     (ecosystem, package, key)).fetchone()
    if row is None:
        conflict("unknown_release", "The package version has not been released.")
    if row["yanked"] is not None:
        conflict("already_yanked", "The package version has already been yanked.")
    db.execute("UPDATE releases SET yanked = ? WHERE ecosystem = ? AND package = ? AND version_key = ?",
               (str(body["day"]), ecosystem, package, key))
    return 200, {"yank": {"ecosystem": ecosystem, "package": package, "version": row["version"], "day": body["day"]}}


def publish(db, body):
    advisory_id = body["advisory_id"]
    if db.execute("SELECT 1 FROM advisories WHERE id = ?", (advisory_id,)).fetchone():
        conflict("already_exists", "The advisory already exists.")
    day = body["day"]
    ecosystem = body.get("ecosystem", "plain")
    raw_ranges = encoded(body["ranges"])
    db.execute("INSERT INTO advisories VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
               (advisory_id, ecosystem, body["package"], raw_ranges, body["severity"], body["likelihood"], str(day)))
    intervals = ranges(ecosystem, raw_ranges)
    due = str(fix_by(day, body["severity"]))
    rows = db.execute("SELECT deployment, version FROM installed WHERE ecosystem = ? AND package = ?",
                      (ecosystem, body["package"]))
    db.executemany("INSERT INTO exposures VALUES (?, ?, ?, ?)", (
        (deployment_id, advisory_id, str(day), due)
        for deployment_id, version in rows if affected(version_key(ecosystem, version), intervals)
    ))
    return 201, advisory(advisory_row(db, advisory_id))


def exploit(db, row, body):
    if row["exploited"] is not None:
        conflict("already_exploited", "The advisory has already been flagged.")
    db.execute("UPDATE advisories SET exploited = ? WHERE id = ?", (str(body["day"]), row["id"]))
    return 200, advisory(advisory_row(db, row["id"]))


def scan(db, row, body, identity):
    dep_id = row["id"]
    before = {
        (ecosystem, package): version
        for ecosystem, package, version in db.execute(
            "SELECT ecosystem, package, version FROM installed WHERE deployment = ?", (dep_id,)
        )
    }
    after = {(entry.get("ecosystem", "plain"), entry["package"]): entry["version"] for entry in body["packages"]}
    changed = {package for package in before.keys() | after.keys() if before.get(package) != after.get(package)}
    day = body["day"]
    for ecosystem, package in changed:
        text = after.get((ecosystem, package))
        identity_key = (dep_id, ecosystem, package)
        version = None if text is None else version_key(ecosystem, text)
        if version is None:
            db.execute("DELETE FROM installed WHERE deployment = ? AND ecosystem = ? AND package = ?", identity_key)
        else:
            key = encoded(version)
            if db.execute("SELECT 1 FROM releases WHERE ecosystem = ? AND package = ? AND version_key = ?",
                          (ecosystem, package, key)).fetchone() is None:
                conflict("unknown_release", "The scan references an unreleased package version.")
            db.execute("""
                INSERT INTO installed VALUES (?, ?, ?, ?, ?)
                ON CONFLICT DO UPDATE SET version = excluded.version, version_key = excluded.version_key
            """, (*identity_key, text, key))
        closing = []
        opening = []
        for advisory_id, raw, severity in db.execute(
            "SELECT id, ranges, severity FROM advisories WHERE ecosystem = ? AND package = ?", (ecosystem, package)
        ):
            if version is not None and affected(version, ranges(ecosystem, raw)):
                opening.append((dep_id, advisory_id, str(day), str(fix_by(day, severity))))
            else:
                closing.append((dep_id, advisory_id))
        db.executemany("DELETE FROM exposures WHERE deployment = ? AND advisory = ?", closing)
        db.executemany("INSERT OR IGNORE INTO exposures VALUES (?, ?, ?, ?)", opening)
    db.execute("UPDATE deployments SET last_scan = ? WHERE id = ?", (str(day), dep_id))
    return 200, deployment(db, deployment_row(db, dep_id, identity))


def freeze(db, body, identity):
    dep_id = body["deployment_id"]
    deployment_row(db, dep_id, identity)
    db.execute("INSERT INTO freezes VALUES (?, ?, ?, ?)",
               (dep_id, str(body["from"]), str(body["until"]), str(body["day"])))
    return 201, {"freeze": body}


def change(db, row, body, identity):
    dep_id = row["id"]
    new_windows = encoded(body["windows"]) if "windows" in body else row["windows"]
    db.execute("UPDATE deployments SET criticality = ?, windows = ? WHERE id = ?",
               (body.get("criticality", row["criticality"]), new_windows, dep_id))
    return 200, deployment(db, deployment_row(db, dep_id, identity))


def plan(db, body):
    day = body["day"]
    if db.execute("SELECT 1 FROM plans WHERE day = ?", (str(day),)).fetchone():
        conflict("already_planned", "A plan already exists for the day.")
    response = {"plan": {"day": day, "slots": body["slots"], "upgrades": upgrades(db, day, body["slots"])}}
    db.execute("INSERT INTO plans VALUES (?, ?)", (str(day), encoded(response)))
    return 201, response


def mutate(db, identity, path, action, row, body, key):
    validate(action, body)
    if key is None or not 1 <= len(key) <= 200:
        invalid("An Idempotency-Key of 1 to 200 characters is required.")
    canonical = encoded(body)
    cached = db.execute(
        "SELECT path, body, status, response FROM retries WHERE role = ? AND caller = ? AND key = ?",
        (*identity, key),
    ).fetchone()
    if cached is not None:
        if cached["path"] != path or cached["body"] != canonical:
            conflict("idempotency_key_reuse", "The caller has already used this key for a different request.")
        return cached["status"], json.loads(cached["response"])

    db.execute("SAVEPOINT mutation")
    try:
        day = body["day"]
        if day < current_day(db):
            conflict("stale_time", "The request day is earlier than the highest accepted day.")
        if action == "scan":
            status, response = scan(db, row, body, identity)
        elif action == "change":
            status, response = change(db, row, body, identity)
        elif action == "freeze":
            status, response = freeze(db, body, identity)
        elif action == "exploit":
            status, response = exploit(db, row, body)
        else:
            status, response = COLLECTION_ACTIONS[action](db, body)
        db.execute("UPDATE metadata SET day = ? WHERE singleton = 1", (str(day),))
    except Failure as error:
        db.execute("ROLLBACK TO mutation")
        status, response = error.status, error.body
    db.execute("RELEASE mutation")
    db.execute("INSERT INTO retries VALUES (?, ?, ?, ?, ?, ?, ?)",
               (*identity, key, path, canonical, status, encoded(response)))
    return status, response


COLLECTION_ACTIONS = {"release": release, "yank": yank, "publish": publish, "token": exchange_token, "plan": plan}
