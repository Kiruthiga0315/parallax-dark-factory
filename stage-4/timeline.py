import json
from collections import defaultdict
from itertools import groupby

from contract import encoded
from policy import affected, fix_by, ranges
from versions import version_key


def visible(alias):
    return f"""(length({alias}.since), {alias}.since) <= (length(:day), :day)
           AND ({alias}.until IS NULL OR (length({alias}.until), {alias}.until) > (length(:day), :day))"""


def temporal_table(table, columns, day, cutoff):
    if day is None:
        return table
    latest = f"SELECT {columns} FROM {table}_history h WHERE {visible('h')}"
    if cutoff is None:
        return f"({latest})"
    older = f"SELECT {columns} FROM {table}_archive h WHERE {visible('h')} AND :cutoff < h.retired"
    return f"({latest} AND h.recorded <= :cutoff UNION ALL {older} AND h.recorded <= :cutoff)"


def inventory_at(day, cutoff=None):
    return temporal_table("installed", "deployment, ecosystem, package, version, version_key", day, cutoff)


def exposures_at(day, cutoff=None):
    # The live collection is plural, but its history tables record one exposure per row.
    if day is None:
        return "exposures"
    return temporal_table("exposure", "deployment, advisory, opened, fix_by", day, cutoff)


def replace_suffix(db, table, dep_id, start, intervals, keys):
    key_width = len(keys)
    existing = defaultdict(set)
    proposed = defaultdict(set)
    # Clip current intervals at the suffix boundary for comparison.
    for row in db.execute(f"""
        SELECT * FROM {table}_history WHERE deployment = :deployment
        AND (until IS NULL OR (length(until), until) > (length(:day), :day))
    """, {"deployment": dep_id, "day": start}):
        key = tuple(row[1:key_width + 1])
        since, until, first, second = row[key_width + 1:-1]
        since = start if (len(since), since) < (len(start), start) else since
        existing[key].add((since, until, first, second))
    for row in intervals:
        proposed[row[1:key_width + 1]].add(row[key_width + 1:])
    changed = {key for key in existing.keys() | proposed.keys() if existing[key] != proposed[key]}
    if not changed:
        return
    key_match = " AND ".join(f"{key} = ?" for key in keys)
    db.executemany(f"""
        DELETE FROM {table}_history WHERE deployment = ? AND {key_match}
        AND (length(since), since) >= (length(?), ?)
    """, ((dep_id, *key, start, start) for key in changed))
    db.executemany(f"""
        UPDATE {table}_history SET until = ?, recorded = (SELECT sequence FROM metadata)
        WHERE deployment = ? AND {key_match}
        AND (until IS NULL OR (length(until), until) > (length(?), ?))
    """, ((start, dep_id, *key, start, start) for key in changed))
    placeholders = ", ".join("?" for _ in range(key_width + 5))
    db.executemany(f"INSERT INTO {table}_history VALUES ({placeholders}, (SELECT sequence FROM metadata))",
                   (row for row in intervals if row[1:key_width + 1] in changed))


def rewrite_scan_history(db, deployment, start, migration_floor):
    # The suffix starts with the preceding day's actual projection, or with
    # import-time state when a new scan is on the imported service's last day.
    baseline = start - 1 if start > migration_floor else start
    cutoff = None if start > migration_floor else 0
    params = {"deployment": deployment, "day": str(baseline), "cutoff": cutoff}
    installed = {
        (ecosystem, package): (text, key)
        for ecosystem, package, text, key in db.execute(f"""
            SELECT ecosystem, package, version, version_key FROM {inventory_at(baseline, cutoff)}
            WHERE deployment = :deployment
        """, params)
    }
    open_exposures = {
        advisory: (opened, due)
        for advisory, opened, due in db.execute(f"""
            SELECT advisory, opened, fix_by FROM {exposures_at(baseline, cutoff)} WHERE deployment = :deployment
        """, params)
    }
    scans = []
    packages = set(installed)
    for day, seq, raw in db.execute("""
        SELECT day, seq, packages FROM scan_events WHERE deployment = :deployment
        AND (length(day), day) >= (length(:start), :start)
    """, {"deployment": deployment, "start": str(start)}):
        inventory = {
            (ecosystem, package): (text, encoded(version_key(ecosystem, text)))
            for ecosystem, package, text in json.loads(raw)
        }
        scans.append((int(day), seq, inventory))
        packages.update(inventory)
    published = defaultdict(dict)
    events = scans.copy()
    for identifier, ecosystem, package, day, seq, raw, severity, withdrawn in db.execute("""
        SELECT a.id, a.ecosystem, a.package, r.day, r.seq, r.ranges, r.severity, r.withdrawn
        FROM advisory_revisions r JOIN advisories a ON a.id = r.advisory
        WHERE (length(r.day), r.day) >= (length(:start), :start)
           OR r.seq = (
               SELECT max(previous.seq) FROM advisory_revisions previous
               WHERE previous.advisory = r.advisory
                 AND (length(previous.day), previous.day) < (length(:start), :start)
           )
        ORDER BY r.seq
    """, {"start": str(start)}):
        name = ecosystem, package
        if name not in packages:
            continue
        spec = None if withdrawn else (ranges(ecosystem, raw), severity)
        if int(day) < start or seq == 0:
            if spec is not None:
                published[name][identifier] = spec
        else:
            events.append((int(day), seq, (name, identifier, spec)))
    events.sort(key=lambda event: event[:2])
    inventory_rows = []
    exposure_rows = []
    inventory_since = {}
    exposure_since = {}
    before_inventory = {}
    before_exposures = {}

    def refresh(day, name, identifier, spec):
        text = installed.get(name)
        if text is not None and spec is not None and affected(version_key(name[0], text[0]), spec[0]):
            opened = open_exposures.get(identifier, (str(day), None))[0]
            open_exposures[identifier] = opened, str(fix_by(int(opened), spec[1]))
        else:
            open_exposures.pop(identifier, None)

    def advance(day, before, after, starts, output):
        for key in before.keys() | after.keys():
            if before.get(key) == after.get(key):
                continue
            parts = key if isinstance(key, tuple) else (key,)
            if key in before:
                output.append((deployment, *parts, starts.pop(key), day, *before[key]))
            if key in after:
                starts[key] = day

    for day, group in groupby(events, key=lambda event: event[0]):
        for _, _, change in group:
            if isinstance(change, dict):
                previous = installed
                installed = change
                for name in previous.keys() | installed.keys():
                    if previous.get(name) != installed.get(name):
                        for identifier, spec in published[name].items():
                            refresh(day, name, identifier, spec)
            else:
                name, identifier, spec = change
                if spec is None:
                    published[name].pop(identifier, None)
                else:
                    published[name][identifier] = spec
                refresh(day, name, identifier, spec)
        advance(str(day), before_inventory, installed, inventory_since, inventory_rows)
        advance(str(day), before_exposures, open_exposures, exposure_since, exposure_rows)
        before_inventory = installed
        before_exposures = open_exposures.copy()
    advance(None, before_inventory, {}, inventory_since, inventory_rows)
    advance(None, before_exposures, {}, exposure_since, exposure_rows)
    replace_suffix(db, "installed", deployment, str(start), inventory_rows, ("ecosystem", "package"))
    replace_suffix(db, "exposure", deployment, str(start), exposure_rows, ("advisory",))

    db.execute("UPDATE metadata SET rewriting = 1")
    db.execute("DELETE FROM installed WHERE deployment = ?", (deployment,))
    db.executemany("INSERT INTO installed VALUES (?, ?, ?, ?, ?)", (
        (deployment, *package, *value) for package, value in installed.items()
    ))
    db.execute("DELETE FROM exposures WHERE deployment = ?", (deployment,))
    db.executemany("INSERT INTO exposures VALUES (?, ?, ?, ?)", (
        (deployment, advisory, *value) for advisory, value in open_exposures.items()
    ))
    last_scan = max(day for day, _, _ in scans)
    db.execute("UPDATE deployments SET last_scan = ? WHERE id = ?", (str(last_scan), deployment))
    db.execute("UPDATE metadata SET rewriting = 0")
