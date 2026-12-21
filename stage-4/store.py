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
from policy import accepted_until_sql, affected, fix_by, ranges, upgrades
from timeline import exposures_at, inventory_at, rewrite_scan_history, visible
from versions import version_key


LEGACY_TABLES = {
    "metadata": 3, "teams": 1, "tokens": 4, "deployments": 5,
    "releases": 3, "installed": 3, "advisories": 7, "exposures": 4,
    "plans": 2, "retries": 7,
}
STAGE_TWO_TABLES = dict(LEGACY_TABLES, releases=6, installed=5, advisories=8, freezes=4)
STAGE_THREE_TABLES = dict(STAGE_TWO_TABLES, metadata=4, releases=7, deployment_history=6,
                          installed_history=7, exposure_history=6)
TABLES = dict(STAGE_THREE_TABLES, metadata=7, advisories=11, installed_history=8, exposure_history=7,
              day_boundaries=2, scan_events=4, advisory_revisions=6, acceptances=5,
              installed_archive=9, exposure_archive=8)
FORMAT = "exposure-stage-4"
STAGE_THREE_FORMAT = "exposure-stage-3"
STAGE_TWO_FORMAT = "exposure-stage-2"
LEGACY_FORMAT = "exposure-stage-1"
FORMATS = {FORMAT: TABLES, STAGE_THREE_FORMAT: STAGE_THREE_TABLES,
           STAGE_TWO_FORMAT: STAGE_TWO_TABLES, LEGACY_FORMAT: LEGACY_TABLES}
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
        SELECT deployment, ecosystem, package, ?, NULL, version, version_key, 0 FROM installed
    """, (day,))
    db.execute("""
        INSERT INTO exposure_history
        SELECT deployment, advisory, ?, NULL, opened, fix_by, 0 FROM exposures
    """, (day,))
    db.execute("UPDATE metadata SET history_floor = ?", (day,))


def reset(db, body):
    validate_reset(body)
    clear(db)
    db.execute("INSERT INTO metadata VALUES (1, '0', ?, NULL, '0', 0, 0)", (encoded(body),))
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
            if source == FORMAT:
                yield *row[:3], None, *row[4:6], 0
            else:
                yield *row[:3], None, row[1], 0, 0
        elif table == "releases" and source == LEGACY_FORMAT:
            package, version, day = row
            yield "plain", package, version, encoded(version_key("plain", version)), day, None, "[]"
        elif table == "releases" and source == STAGE_TWO_FORMAT:
            yield *row, "[]"
        elif table == "installed" and source == LEGACY_FORMAT:
            deployment, package, version = row
            yield deployment, "plain", package, version, encoded(version_key("plain", version))
        elif table == "advisories" and source != FORMAT:
            if source == LEGACY_FORMAT:
                row = (row[0], "plain", *row[1:])
            yield *row, None, None, None if row[-1] is None else 0
        elif table in ("installed_history", "exposure_history") and source != FORMAT:
            yield *row, 0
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
        if source in (FORMAT, STAGE_THREE_FORMAT):
            floor = data[0][0][3]
            if type(floor) is not str or not 0 <= int(floor) <= int(day) or str(int(floor)) != floor:
                invalid("Invalid snapshot history floor.")
            db.execute("UPDATE metadata SET history_floor = ?", (floor,))
        else:
            seed_history(db, day)
        if source != FORMAT:
            db.execute("""
                INSERT INTO advisory_revisions
                SELECT id, 0, published, ranges, severity, 0 FROM advisories
            """)
        else:
            migration, sequence, rewriting = data[0][0][4:]
            if (type(migration) is not str or not int(floor) <= int(migration) <= int(day)
                    or str(int(migration)) != migration or type(sequence) is not int or sequence < 0
                    or type(rewriting) is not int or rewriting != 0):
                invalid("Invalid snapshot knowledge bounds.")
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
    return day


def knowledge_cutoff(db, as_of, raw):
    if raw is None:
        return None
    if as_of is None or not raw.isascii() or not raw.isdecimal():
        invalid("Invalid known day.")
    known = int(raw)
    latest, migration = db.execute("SELECT day, migration_floor FROM metadata").fetchone()
    if not max(as_of, int(migration)) <= known <= int(latest):
        invalid("Invalid known day.")
    day = str(known)
    boundary = db.execute("""
        SELECT first_seq FROM day_boundaries
        WHERE (length(day), day) > (length(?), ?)
        ORDER BY length(day), day LIMIT 1
    """, (day, day)).fetchone()
    return None if boundary is None else boundary[0] - 1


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
    if as_of is not None and as_of != current_day(db):
        row = db.execute(f"SELECT * FROM deployment_history h WHERE id = :deployment AND {visible('h')}",
                         parameters).fetchone()
        scan = db.execute("""
            SELECT day FROM scan_events WHERE deployment = :deployment
            AND (length(day), day) <= (length(:day), :day)
            ORDER BY length(day) DESC, day DESC, seq DESC LIMIT 1
        """, parameters).fetchone()
        last_scan = row["last_scan"] if scan is None else scan[0]
    else:
        as_of = None
        last_scan = row["last_scan"]
    installed = db.execute(f"""
        SELECT ecosystem, package, version
        FROM {inventory_at(as_of)} i WHERE deployment = :deployment
        ORDER BY ecosystem, package
    """, parameters)
    return {"deployment": {
        "deployment_id": dep_id, "team_id": team, "criticality": row["criticality"],
        "windows": json.loads(row["windows"]), "last_scan_day": day_or_none(last_scan),
        "packages": [dict(item) for item in installed],
    }}


def advisory(row):
    return {"advisory": {
        "advisory_id": row["id"], "ecosystem": row["ecosystem"], "package": row["package"], "ranges": json.loads(row["ranges"]),
        "severity": row["severity"], "likelihood": row["likelihood"],
        "published_day": int(row["published"]), "exploited_day": day_or_none(row["exploited"]),
        "amended_day": day_or_none(row["amended"]), "withdrawn_day": day_or_none(row["withdrawn"]),
    }}


def dependency_roots(db, dep_id, ecosystem, as_of, cutoff):
    parents = {}
    for package, requirements in db.execute(f"""
        SELECT i.package, r.requires
        FROM {inventory_at(as_of, cutoff)} i
        JOIN releases r USING (ecosystem, package, version_key)
        WHERE i.deployment = :deployment AND i.ecosystem = :ecosystem
    """, {"deployment": dep_id, "ecosystem": ecosystem, "day": str(as_of), "cutoff": cutoff}):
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


def exposures(db, identity, dep_id, limit, after, ecosystem, as_of=None, cutoff=None):
    filters = []
    latest = current_day(db)
    day = latest if as_of is None else as_of
    if day == latest:
        as_of = None
    values = {"day": str(day), "limit": limit + 1, "cutoff": cutoff}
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
        SELECT e.deployment, e.advisory, e.opened, e.fix_by, a.ecosystem, a.package, a.exploited, a.exploited_seq,
               i.version, ({accepted_until_sql()}) AS accepted_until
        FROM {exposures_at(as_of, cutoff)} e
        JOIN deployments d ON d.id = e.deployment
        JOIN advisories a ON a.id = e.advisory
        JOIN {inventory_at(as_of, cutoff)} i ON i.deployment = e.deployment AND i.ecosystem = a.ecosystem AND i.package = a.package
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
                graphs[group] = dependency_roots(db, *group, as_of, cutoff)
            paths[key] = ancestors(package, graphs[group])
        return paths[key]

    return {"exposures": [{
        "deployment_id": row["deployment"], "advisory_id": row["advisory"],
        "ecosystem": row["ecosystem"], "package": row["package"],
        "version": row["version"], "opened_day": int(row["opened"]), "fix_by": int(row["fix_by"]),
        "exploited": row["exploited"] is not None and int(row["exploited"]) <= day
                     and (cutoff is None or row["exploited_seq"] <= cutoff),
        "overdue": row["accepted_until"] is None and day > int(row["fix_by"]), "via": via(row),
        "accepted_until": day_or_none(row["accepted_until"]),
    } for row in rows[:limit]], "has_more": len(rows) > limit}


def summary(db, as_of=None, cutoff=None):
    latest = current_day(db)
    day = latest if as_of is None else as_of
    if day == latest:
        as_of = None
    # Decimal days are stored as text to preserve integers outside SQLite's
    # signed 64-bit range. Canonical decimal strings compare by length first.
    deployments = "deployments" if as_of is None else (
        f"(SELECT * FROM deployment_history h WHERE {visible('h')})"
    )
    severity_join = ""
    severity = "a.severity"
    revisions = ""
    if as_of is not None:
        revisions = """
            WITH historical_severity AS MATERIALIZED (
                SELECT r.advisory, r.severity FROM advisory_revisions r JOIN (
                    SELECT advisory, max(seq) AS seq FROM advisory_revisions
                    WHERE (length(day), day) <= (length(:day), :day) GROUP BY advisory
                ) latest USING (advisory, seq)
            )
        """
        severity_join = "JOIN historical_severity history ON history.advisory = a.id"
        severity = "history.severity"
    row = db.execute(f"""
        {revisions}
        SELECT count(*), coalesce(sum(overdue), 0), coalesce(sum(exploited), 0),
               coalesce(sum(unaccepted * criticality * severity * (1 + 9 * exploited) * (1 + 4 * overdue)), 0)
        FROM (
            SELECT criticality, severity, exploited, unaccepted,
                   unaccepted AND (length(fix_by), fix_by) < (length(:day), :day) AS overdue
            FROM (
                SELECT d.criticality, {severity} AS severity, e.fix_by,
                       coalesce((length(a.exploited), a.exploited) <= (length(:day), :day)
                                AND (:cutoff IS NULL OR a.exploited_seq <= :cutoff), 0) AS exploited,
                       NOT EXISTS ({accepted_until_sql()}) AS unaccepted
                FROM {exposures_at(as_of, cutoff)} e
                JOIN {deployments} d ON d.id = e.deployment
                JOIN advisories a ON a.id = e.advisory
                {severity_join}
            )
        )
    """, {"day": str(day), "cutoff": cutoff}).fetchone()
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
    db.execute("INSERT INTO advisories VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL)",
               (advisory_id, ecosystem, body["package"], raw_ranges, body["severity"], body["likelihood"], str(day)))
    record_advisory_revision(db, advisory_id, day)
    intervals = ranges(ecosystem, raw_ranges)
    due = str(fix_by(day, body["severity"]))
    rows = db.execute("SELECT deployment, version FROM installed WHERE ecosystem = ? AND package = ?",
                      (ecosystem, body["package"]))
    db.executemany("INSERT INTO exposures VALUES (?, ?, ?, ?)", (
        (deployment_id, advisory_id, str(day), due)
        for deployment_id, version in rows if affected(version_key(ecosystem, version), intervals)
    ))
    return 201, advisory(advisory_row(db, advisory_id))


def record_advisory_revision(db, advisory_id, day):
    db.execute("""
        INSERT INTO advisory_revisions
        SELECT id, (SELECT sequence FROM metadata), ?, ranges, severity, withdrawn IS NOT NULL
        FROM advisories WHERE id = ?
    """, (str(day), advisory_id))


def ensure_active(row):
    if row["withdrawn"] is not None:
        conflict("withdrawn", "The advisory has been withdrawn.")


def amend(db, row, body):
    ensure_active(row)
    identifier = row["id"]
    day = body["day"]
    raw = encoded(body["ranges"]) if "ranges" in body else row["ranges"]
    severity = body.get("severity", row["severity"])
    db.execute("UPDATE advisories SET ranges = ?, severity = ?, amended = ? WHERE id = ?",
               (raw, severity, str(day), identifier))
    record_advisory_revision(db, identifier, day)
    intervals = ranges(row["ecosystem"], raw)
    deployments = db.execute("""
        SELECT i.deployment, i.version, e.opened FROM installed i
        LEFT JOIN exposures e ON i.deployment = e.deployment AND e.advisory = ?
        WHERE i.ecosystem = ? AND i.package = ?
    """, (identifier, row["ecosystem"], row["package"])).fetchall()
    for deployment_id, version, opened in deployments:
        if affected(version_key(row["ecosystem"], version), intervals):
            opened = str(day) if opened is None else opened
            due = str(fix_by(int(opened), severity))
            db.execute("""
                INSERT INTO exposures VALUES (?, ?, ?, ?)
                ON CONFLICT (deployment, advisory) DO UPDATE SET fix_by = excluded.fix_by
                WHERE fix_by <> excluded.fix_by
            """, (deployment_id, identifier, opened, due))
        elif opened is not None:
            db.execute("DELETE FROM exposures WHERE deployment = ? AND advisory = ?", (deployment_id, identifier))
    return 200, advisory(advisory_row(db, identifier))


def withdraw(db, row, body):
    ensure_active(row)
    identifier = row["id"]
    db.execute("UPDATE advisories SET withdrawn = ? WHERE id = ?", (str(body["day"]), identifier))
    record_advisory_revision(db, identifier, body["day"])
    db.execute("DELETE FROM exposures WHERE advisory = ?", (identifier,))
    return 200, advisory(advisory_row(db, identifier))


def exploit(db, row, body):
    ensure_active(row)
    since = body.get("since", body["day"])
    if since < int(row["published"]):
        conflict("before_publication", "The exploit day precedes advisory publication.")
    if row["exploited"] is not None:
        conflict("already_exploited", "The advisory has already been flagged.")
    db.execute("UPDATE advisories SET exploited = ?, exploited_seq = (SELECT sequence FROM metadata) WHERE id = ?",
               (str(since), row["id"]))
    return 200, advisory(advisory_row(db, row["id"]))


def scan(db, row, body, identity, latest, migration):
    dep_id = row["id"]
    day = body["day"]
    after = {(entry.get("ecosystem", "plain"), entry["package"]): entry["version"] for entry in body["packages"]}
    db.execute("INSERT INTO scan_events SELECT sequence, ?, ?, ? FROM metadata",
               (dep_id, str(day), encoded([(*package, text) for package, text in sorted(after.items())])))
    if day < latest:
        for (ecosystem, package), text in after.items():
            require_released(db, ecosystem, package, encoded(version_key(ecosystem, text)))
        rewrite_scan_history(db, dep_id, day, migration)
        return 200, deployment(db, deployment_row(db, dep_id, identity))
    before = {
        (ecosystem, package): version
        for ecosystem, package, version in db.execute(
            "SELECT ecosystem, package, version FROM installed WHERE deployment = ?", (dep_id,)
        )
    }
    changed = {package for package in before.keys() | after.keys() if before.get(package) != after.get(package)}
    for ecosystem, package in changed:
        text = after.get((ecosystem, package))
        identity_key = (dep_id, ecosystem, package)
        version = None if text is None else version_key(ecosystem, text)
        if version is None:
            db.execute("DELETE FROM installed WHERE deployment = ? AND ecosystem = ? AND package = ?", identity_key)
        else:
            key = encoded(version)
            require_released(db, ecosystem, package, key)
            db.execute("""
                INSERT INTO installed VALUES (?, ?, ?, ?, ?)
                ON CONFLICT DO UPDATE SET version = excluded.version, version_key = excluded.version_key
            """, (*identity_key, text, key))
        closing = []
        opening = []
        for advisory_id, raw, severity in db.execute(
            "SELECT id, ranges, severity FROM advisories WHERE ecosystem = ? AND package = ? AND withdrawn IS NULL",
            (ecosystem, package)
        ):
            if version is not None and affected(version, ranges(ecosystem, raw)):
                opening.append((dep_id, advisory_id, str(day), str(fix_by(day, severity))))
            else:
                closing.append((dep_id, advisory_id))
        db.executemany("DELETE FROM exposures WHERE deployment = ? AND advisory = ?", closing)
        db.executemany("INSERT OR IGNORE INTO exposures VALUES (?, ?, ?, ?)", opening)
    db.execute("UPDATE deployments SET last_scan = ? WHERE id = ?", (str(day), dep_id))
    return 200, deployment(db, deployment_row(db, dep_id, identity))


def require_released(db, ecosystem, package, key):
    if db.execute("SELECT 1 FROM releases WHERE ecosystem = ? AND package = ? AND version_key = ?",
                  (ecosystem, package, key)).fetchone() is None:
        conflict("unknown_release", "The scan references an unreleased package version.")


def accept(db, body, identity):
    dep_id, identifier = body["deployment_id"], body["advisory_id"]
    deployment_row(db, dep_id, identity)
    if db.execute("SELECT 1 FROM exposures WHERE deployment = ? AND advisory = ?",
                  (dep_id, identifier)).fetchone() is None:
        conflict("not_exposed", "The deployment has no open exposure to this advisory.")
    db.execute("INSERT INTO acceptances SELECT sequence, ?, ?, ?, ? FROM metadata",
               (dep_id, identifier, str(body["day"]), str(body["until"])))
    return 201, {"acceptance": {"deployment_id": dep_id, "advisory_id": identifier,
                                "from": body["day"], "until": body["until"]}}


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
    validate(action, body, row["ecosystem"] if action == "amend" else None)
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
        latest, migration = map(int, db.execute("SELECT day, migration_floor FROM metadata").fetchone())
        earliest = max(migration, latest - 14) if action == "scan" else latest
        if day < earliest:
            conflict("stale_time", "The request day is earlier than the highest accepted day.")
        # History triggers use the mutation day inside this savepoint. A refused
        # mutation restores both the preceding clock and any provisional rows.
        db.execute("UPDATE metadata SET day = ?, sequence = sequence + 1", (str(max(latest, day)),))
        if day > latest:
            db.execute("INSERT INTO day_boundaries SELECT day, sequence FROM metadata")
        if action == "scan":
            status, response = scan(db, row, body, identity, latest, migration)
        elif action == "change":
            status, response = change(db, row, body, identity)
        elif action == "freeze":
            status, response = freeze(db, body, identity)
        elif action == "accept":
            status, response = accept(db, body, identity)
        elif action in ADVISORY_ACTIONS:
            status, response = ADVISORY_ACTIONS[action](db, row, body)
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
ADVISORY_ACTIONS = {"exploit": exploit, "amend": amend, "withdraw": withdraw}
