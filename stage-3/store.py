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
STAGE_TWO_TABLES = dict(LEGACY_TABLES, releases=6, installed=5, advisories=8, freezes=4)
TABLES = dict(STAGE_TWO_TABLES, metadata=4, releases=7, deployment_history=6,
              installed_history=7, exposure_history=6)
FORMAT = "exposure-stage-3"
STAGE_TWO_FORMAT = "exposure-stage-2"
LEGACY_FORMAT = "exposure-stage-1"
FORMATS = {FORMAT: TABLES, STAGE_TWO_FORMAT: STAGE_TWO_TABLES, LEGACY_FORMAT: LEGACY_TABLES}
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
    db.execute("UPDATE metadata SET history_floor = NULL")
    for table in reversed(TABLES):
        db.execute(f"DELETE FROM {table}")


def seed_history(db, day):
    db.execute("""
        INSERT INTO deployment_history
        SELECT id, ?, NULL, criticality, windows, last_scan FROM deployments
    """, (day,))
    db.execute("""
        INSERT INTO installed_history
        SELECT deployment, ecosystem, package, ?, NULL, version, version_key FROM installed
    """, (day,))
    db.execute("""
        INSERT INTO exposure_history
        SELECT deployment, advisory, ?, NULL, opened, fix_by FROM exposures
    """, (day,))
    db.execute("UPDATE metadata SET history_floor = ?", (day,))


def reset(db, body):
    validate_reset(body)
    clear(db)
    db.execute("INSERT INTO metadata VALUES (1, '0', ?, NULL)", (encoded(body),))
    for role in ("feed", "scanner", "ops"):
        db.execute("INSERT INTO tokens VALUES (?, ?, ?, 1)", (body[f"{role}_token"], role, ""))
    for team in body["teams"]:
        db.execute("INSERT INTO teams VALUES (?)", (team["team_id"],))
        db.execute("INSERT INTO tokens VALUES (?, 'team', ?, 1)", (team["token"], team["team_id"]))
    for dep in body["deployments"]:
        db.execute("INSERT INTO deployments VALUES (?, ?, ?, ?, NULL)",
                   (dep["deployment_id"], dep["team_id"], dep["criticality"], encoded(dep["windows"])))
    seed_history(db, "0")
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


def migrate_rows(table, rows, source):
    for row in rows:
        if table == "metadata":
            yield *row[:3], None
        elif table == "releases" and source == LEGACY_FORMAT:
            package, version, day = row
            yield "plain", package, version, encoded(version_key("plain", version)), day, None, "[]"
        elif table == "releases" and source == STAGE_TWO_FORMAT:
            yield *row, "[]"
        elif table == "installed" and source == LEGACY_FORMAT:
            deployment, package, version = row
            yield deployment, "plain", package, version, encoded(version_key("plain", version))
        elif table == "advisories" and source == LEGACY_FORMAT:
            yield row[0], "plain", *row[1:]
        else:
            # Old plan and retry JSON is historical. Preserve it as written.
            yield row


def import_state(db, body):
    if type(body) is not dict or set(body) != {"format", "sha256", "data"}:
        invalid("Expected an Exposure state export.")
    source = body["format"]
    if type(source) is not str or source not in FORMATS:
        invalid("Expected an Exposure state export.")
    source_tables = FORMATS[source]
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
            db.executemany(f"INSERT INTO {table} VALUES ({placeholders})", migrate_rows(table, rows, source))
        day, initial = db.execute("SELECT day, initial FROM metadata").fetchone()
        if int(day) < 0 or str(int(day)) != day:
            invalid("Invalid snapshot day.")
        if source == FORMAT:
            floor = data[0][0][3]
            if type(floor) is not str or not 0 <= int(floor) <= int(day) or str(int(floor)) != floor:
                invalid("Invalid snapshot history floor.")
            db.execute("UPDATE metadata SET history_floor = ?", (floor,))
        else:
            seed_history(db, day)
        if initial is not None:
            validate_reset(json.loads(initial))
        if db.execute("PRAGMA foreign_key_check").fetchone():
            invalid("Invalid snapshot references.")
    except (ValueError, TypeError, OverflowError, RecursionError, AttributeError, binascii.Error, sqlite3.Error, zlib.error):
        invalid("Invalid snapshot data.")
    return 204, None


def current_day(db):
    return int(db.execute("SELECT day FROM metadata").fetchone()[0])


def historical_day(db, raw):
    if raw is None:
        return None
    if not raw.isascii() or not raw.isdecimal():
        invalid("Invalid as_of day.")
    day = int(raw)
    latest, floor = db.execute("SELECT day, history_floor FROM metadata").fetchone()
    if not int(floor) <= day <= int(latest):
        invalid("Invalid as_of day.")
    return None if day == int(latest) else day


def visible(alias):
    # Canonical decimal strings retain exact ordering even above SQLite's
    # signed integer limit.
    return f"""(length({alias}.since), {alias}.since) <= (length(:day), :day)
           AND ({alias}.until IS NULL OR (length({alias}.until), {alias}.until) > (length(:day), :day))"""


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


def deployment(db, row, as_of=None):
    dep_id, team = row["id"], row["team"]
    parameters = {"deployment": dep_id, "day": str(as_of)}
    if as_of is not None:
        row = db.execute(f"SELECT * FROM deployment_history h WHERE id = :deployment AND {visible('h')}",
                         parameters).fetchone()
    installed = db.execute(f"""
        SELECT ecosystem, package, version
        FROM {inventory_at(as_of)} i WHERE deployment = :deployment
        ORDER BY ecosystem, package
    """, parameters)
    return {"deployment": {
        "deployment_id": dep_id, "team_id": team, "criticality": row["criticality"],
        "windows": json.loads(row["windows"]), "last_scan_day": day_or_none(row["last_scan"]),
        "packages": [dict(item) for item in installed],
    }}


def advisory(row):
    return {"advisory": {
        "advisory_id": row["id"], "ecosystem": row["ecosystem"], "package": row["package"], "ranges": json.loads(row["ranges"]),
        "severity": row["severity"], "likelihood": row["likelihood"],
        "published_day": int(row["published"]), "exploited_day": day_or_none(row["exploited"]),
    }}


def inventory_at(as_of):
    if as_of is None:
        return "installed"
    return f"(SELECT * FROM installed_history h WHERE {visible('h')})"


def exposure_at(as_of):
    if as_of is None:
        return "exposures"
    return f"(SELECT * FROM exposure_history h WHERE {visible('h')})"


def dependency_roots(db, dep_id, ecosystem, as_of):
    parents = {}
    for package, requirements in db.execute(f"""
        SELECT i.package, r.requires
        FROM {inventory_at(as_of)} i
        JOIN releases r USING (ecosystem, package, version_key)
        WHERE i.deployment = :deployment AND i.ecosystem = :ecosystem
    """, {"deployment": dep_id, "ecosystem": ecosystem, "day": str(as_of)}):
        parents[package] = json.loads(requirements)
    incoming = {package: set() for package in parents}
    for source, requirements in parents.items():
        for requirement in requirements:
            target = requirement["package"]
            if target in incoming:
                incoming[target].add(source)
    return incoming


def ancestors(package, incoming):
    pending = [package]
    visited = {package}
    roots = []
    while pending:
        source = pending.pop()
        parents = incoming[source]
        if not parents:
            roots.append(source)
        pending.extend(parents - visited)
        visited.update(parents)
    return sorted(roots)


def exposures(db, identity, dep_id, limit, after, ecosystem, as_of=None):
    filters = []
    day = current_day(db) if as_of is None else as_of
    values = {"day": str(day), "limit": limit + 1}
    if identity[0] == "team":
        filters.append("d.team = :team")
        values["team"] = identity[1]
    if dep_id is not None:
        filters.append("e.deployment = :deployment")
        values["deployment"] = dep_id
    if ecosystem is not None:
        filters.append("a.ecosystem = :ecosystem")
        values["ecosystem"] = ecosystem
    if after is not None:
        filters.append("(e.deployment, e.advisory) > (:after_deployment, :after_advisory)")
        values["after_deployment"], values["after_advisory"] = after
    where = " AND ".join(filters) if filters else "1"
    rows = db.execute(f"""
        SELECT e.deployment, e.advisory, e.opened, e.fix_by, a.ecosystem, a.package, a.exploited, i.version
        FROM {exposure_at(as_of)} e
        JOIN deployments d ON d.id = e.deployment
        JOIN advisories a ON a.id = e.advisory
        JOIN {inventory_at(as_of)} i ON i.deployment = e.deployment AND i.ecosystem = a.ecosystem AND i.package = a.package
        WHERE {where}
        ORDER BY e.deployment, e.advisory LIMIT :limit
    """, values).fetchall()
    graphs = {}
    paths = {}

    def via(row):
        group = row["deployment"], row["ecosystem"]
        package = row["package"]
        key = (*group, package)
        if key not in paths:
            if group not in graphs:
                graphs[group] = dependency_roots(db, *group, as_of)
            paths[key] = ancestors(package, graphs[group])
        return paths[key]

    return {"exposures": [{
        "deployment_id": row["deployment"], "advisory_id": row["advisory"],
        "ecosystem": row["ecosystem"], "package": row["package"],
        "version": row["version"], "opened_day": int(row["opened"]), "fix_by": int(row["fix_by"]),
        "exploited": row["exploited"] is not None and int(row["exploited"]) <= day,
        "overdue": day > int(row["fix_by"]), "via": via(row),
    } for row in rows[:limit]], "has_more": len(rows) > limit}


def summary(db, as_of=None):
    day = current_day(db) if as_of is None else as_of
    # Decimal days are stored as text to preserve integers outside SQLite's
    # signed 64-bit range. Canonical decimal strings compare by length first.
    deployments = "deployments" if as_of is None else (
        f"(SELECT * FROM deployment_history h WHERE {visible('h')})"
    )
    row = db.execute(f"""
        SELECT count(*), coalesce(sum(overdue), 0), coalesce(sum(exploited), 0),
               coalesce(sum(criticality * severity * (1 + 9 * exploited) * (1 + 4 * overdue)), 0)
        FROM (
            SELECT d.criticality, a.severity,
                   coalesce((length(a.exploited), a.exploited) <= (length(:day), :day), 0) AS exploited,
                   (length(e.fix_by), e.fix_by) < (length(:day), :day) AS overdue
            FROM {exposure_at(as_of)} e
            JOIN {deployments} d ON d.id = e.deployment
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
    requirements = body.get("requires", [])
    db.execute("INSERT INTO releases VALUES (?, ?, ?, ?, ?, NULL, ?)",
               (ecosystem, package, body["version"], key, str(body["day"]), encoded(requirements)))
    return 201, {"release": {**body, "ecosystem": ecosystem, "requires": requirements}}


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
        # History triggers use the mutation day inside this savepoint. A refused
        # mutation restores both the preceding clock and any provisional rows.
        db.execute("UPDATE metadata SET day = ? WHERE singleton = 1", (str(day),))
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
    except Failure as error:
        db.execute("ROLLBACK TO mutation")
        status, response = error.status, error.body
    db.execute("RELEASE mutation")
    db.execute("INSERT INTO retries VALUES (?, ?, ?, ?, ?, ?, ?)",
               (*identity, key, path, canonical, status, encoded(response)))
    return status, response


COLLECTION_ACTIONS = {"release": release, "yank": yank, "publish": publish, "token": exchange_token, "plan": plan}
