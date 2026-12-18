import json
from bisect import bisect_left, bisect_right
from collections import defaultdict
from functools import lru_cache

from versions import version_key


@lru_cache(maxsize=4096)
def ranges(ecosystem, raw):
    return tuple(
        tuple(version_key(ecosystem, value) if value is not None else None for value in (part["introduced"], part["fixed"]))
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


def oldest_fix(versions, current, intervals):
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
            return version
    return None


def eligible_deployments(db, day):
    frozen = {
        row[0] for row in db.execute("""
            SELECT DISTINCT deployment FROM freezes
            WHERE (length(first_day), first_day) <= (length(:day), :day)
              AND (length(last_day), last_day) >= (length(:day), :day)
        """, {"day": str(day)})
    }
    return {
        deployment: criticality
        for deployment, criticality, windows in db.execute("SELECT id, criticality, windows FROM deployments")
        if deployment not in frozen and day % 7 in json.loads(windows)
    }


def upgrades(db, day, slots):
    if not slots:
        return []
    eligible = eligible_deployments(db, day)
    if not eligible:
        return []
    releases = defaultdict(dict)
    for ecosystem, package, version in db.execute("SELECT ecosystem, package, version FROM releases WHERE yanked IS NULL"):
        releases[ecosystem, package][version_key(ecosystem, version)] = version
    choices = {package: sorted(versions) for package, versions in releases.items()}
    advisories = {
        row["id"]: ((row["ecosystem"], row["package"]), ranges(row["ecosystem"], row["ranges"]),
                    row["severity"], row["exploited"] is not None)
        for row in db.execute("SELECT * FROM advisories")
    }
    ids = tuple(eligible)
    positions = ",".join("?" for _ in ids)
    installed = {
        (deployment, (ecosystem, package)): version_key(ecosystem, version)
        for deployment, ecosystem, package, version in db.execute(
            f"SELECT deployment, ecosystem, package, version FROM installed WHERE deployment IN ({positions})",
            ids,
        )
    }
    rows = db.execute(
        f"SELECT deployment, advisory, fix_by FROM exposures WHERE deployment IN ({positions})", ids,
    )
    ranked = []
    plain = {}
    options = {}
    for deployment, advisory, due in rows:
        package, intervals, severity, exploited = advisories[advisory]
        group = (deployment, package)
        current = installed[group]
        option = (advisory, current)
        if option not in options:
            options[option] = oldest_fix(choices.get(package, ()), current, intervals)
        if options[option] is None:
            continue
        weight = eligible[deployment] * severity * (10 if exploited else 1) * (5 if day > int(due) else 1)
        entry = (-weight, deployment, advisory)
        if package[0] == "plain":
            # Plain packages can never reuse a slot, so later advisories for
            # this deployment and package cannot change its best choice.
            if group not in plain or entry < plain[group]:
                plain[group] = entry
        else:
            ranked.append(entry)
    ranked.extend(plain.values())
    ranked.sort()

    paid = defaultdict(set)
    upgraded = set()
    free_choices = {}
    free_options = {}
    result = []
    for _, deployment, advisory in ranked:
        package, intervals, _, _ = advisories[advisory]
        group = (deployment, package)
        if group in upgraded:
            continue
        current = installed[group]
        option = (advisory, current)
        if slots:
            target = options[option]
            if package[0] == "plain" or target not in paid[package]:
                slots -= 1
            if package[0] != "plain":
                paid[package].add(target)
        else:
            if package[0] == "plain" or package not in paid:
                continue
            if package not in free_choices:
                free_choices[package] = sorted(paid[package])
            if option not in free_options:
                free_options[option] = oldest_fix(free_choices[package], current, intervals)
            target = free_options[option]
            if target is None:
                continue
        upgraded.add(group)
        result.append({
            "deployment_id": deployment, "ecosystem": package[0], "package": package[1],
            "version": releases[package][target],
        })
    return result
