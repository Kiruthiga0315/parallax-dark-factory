import json
from bisect import bisect_left, bisect_right

from contract import range_values


def ranges(raw):
    return tuple(
        tuple(range_values(value) if value is not None else None for value in (part["introduced"], part["fixed"]))
        for part in json.loads(raw)
    )


def affected(version, intervals):
    return any(
        (start is None or start <= version) and (end is None or version < end)
        for start, end in intervals
    )


def fix_by(day, severity):
    if severity >= 90:
        return day + 7
    if severity >= 70:
        return day + 30
    if severity >= 40:
        return day + 90
    return day + 180


def choose_version(versions, current, intervals):
    position = bisect_right(versions, current)
    while position < len(versions):
        version = versions[position]
        for start, end in intervals:
            if (start is None or start <= version) and (end is None or version < end):
                if end is None:
                    return None
                position = bisect_left(versions, end, lo=position + 1)
                break
        else:
            return ".".join(map(str, version))
    return None


def upgrades(db, day, slots):
    if not slots:
        return []
    eligible = {
        deployment: criticality
        for deployment, criticality, windows in db.execute("SELECT id, criticality, windows FROM deployments")
        if day % 7 in json.loads(windows)
    }
    if not eligible:
        return []
    versions = {}
    for package, version in db.execute("SELECT package, version FROM releases"):
        versions.setdefault(package, []).append(range_values(version))
    for choices in versions.values():
        choices.sort()
    advisories = {
        row["id"]: (row["package"], ranges(row["ranges"]), row["severity"], row["exploited"] is not None)
        for row in db.execute("SELECT * FROM advisories")
    }

    possible = {}
    by_package = {}
    positions = ",".join("?" for _ in eligible)
    deployment_ids = tuple(eligible)
    installed = {
        (deployment, package): version
        for deployment, package, version in db.execute(
            f"SELECT deployment, package, version FROM installed WHERE deployment IN ({positions})",
            deployment_ids,
        )
    }
    rows = db.execute(
        f"SELECT deployment, advisory, fix_by FROM exposures WHERE deployment IN ({positions})",
        deployment_ids,
    )
    for deployment, advisory, due in rows:
        package, intervals, severity, exploited = advisories[advisory]
        group = (deployment, package)
        current = installed[group]
        option = (advisory, current)
        if option not in possible:
            possible[option] = choose_version(versions[package], range_values(current), intervals)
        version = possible[option]
        if version is None:
            continue
        weight = eligible[deployment] * severity * (10 if exploited else 1) * (5 if day > int(due) else 1)
        rank = (-weight, deployment, advisory)
        if group not in by_package or rank < by_package[group][0]:
            by_package[group] = (rank, version)
    ranked = sorted(by_package.items(), key=lambda entry: entry[1][0])
    return [
        {"deployment_id": deployment, "package": package, "version": version}
        for (deployment, package), (_, version) in ranked[:slots]
    ]
