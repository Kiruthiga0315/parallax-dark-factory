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


def accepted_until_sql():
    return """
        SELECT last_day FROM acceptances
        WHERE deployment = e.deployment AND advisory = e.advisory
          AND (length(first_day), first_day) <= (length(:day), :day)
          AND (length(last_day), last_day) >= (length(:day), :day)
        ORDER BY length(last_day) DESC, last_day DESC LIMIT 1
    """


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


def upgrades_without_requirements(db, day, slots):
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
    scope = {f"dep{index}": deployment for index, deployment in enumerate(ids)}
    placeholders = ", ".join(f":{key}" for key in scope)
    rows = db.execute(f"""
        SELECT deployment, advisory, fix_by FROM exposures e
        WHERE deployment IN ({placeholders}) AND NOT EXISTS ({accepted_until_sql()})
    """, {**scope, "day": str(day)})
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


@lru_cache(maxsize=4096)
def requirements(ecosystem, raw):
    return tuple(
        ((ecosystem, item["package"]), ranges(ecosystem, json.dumps([item["range"]])))
        for item in json.loads(raw)
    )


class DeploymentPlan:
    def __init__(self, installed, catalog):
        self.installed = installed
        self.catalog = catalog
        self.planned = {}
        self.original_incoming = defaultdict(list)
        for source, version in installed.items():
            for target, interval in catalog.requirements.get((source, version), ()):
                self.original_incoming[target].append((source, interval))

    def repairs(self, added):
        upgrades = self.planned | added
        forced = set()
        required_ranges = defaultdict(list)
        for source, version in upgrades.items():
            for target, interval in self.catalog.requirements.get((source, version), ()):
                installed = upgrades.get(target, self.installed.get(target))
                if installed is None:
                    return None
                if not affected(installed, interval):
                    if target in upgrades:
                        return None
                    forced.add(target)
                if target not in upgrades:
                    required_ranges[target].append(interval)
            for dependent, interval in self.original_incoming[source]:
                if dependent not in upgrades and not affected(version, interval):
                    forced.add(dependent)
        return {target: required_ranges[target] for target in sorted(forced)}

    def find(self, package, targets, remaining, paid, maximum):
        if package in self.planned:
            return None, False
        added = {}
        needs_more_upgrades = False

        def search(next_package, candidates, slots):
            nonlocal needs_more_upgrades
            for version in candidates:
                cost = self.catalog.cost(next_package, version, paid)
                if cost > slots:
                    continue
                added[next_package] = version
                repairs = self.repairs(added)
                if repairs == {}:
                    return True
                if repairs is not None:
                    domains = []
                    available = slots - cost
                    for target, intervals in repairs.items():
                        choices = tuple(
                            candidate for candidate in self.catalog.newer(target, self.installed[target])
                            if self.catalog.cost(target, candidate, paid) <= available
                            and all(affected(candidate, interval) for interval in intervals)
                        )
                        if not choices:
                            break
                        domains.append((target, choices))
                    else:
                        minimum_slots = sum(
                            min(self.catalog.cost(target, candidate, paid) for candidate in choices)
                            for target, choices in domains
                        )
                        if minimum_slots <= available:
                            if len(added) + len(domains) > maximum:
                                needs_more_upgrades = True
                            else:
                                target, choices = min(domains, key=lambda domain: len(domain[1]))
                                if search(target, choices, available):
                                    return True
                del added[next_package]
            return False

        return (added if search(package, targets, remaining) else None), needs_more_upgrades


class ReleaseCatalog:
    def __init__(self, db):
        self.text = defaultdict(dict)
        self.requirements = {}
        for ecosystem, package, text, raw, yanked in db.execute(
            "SELECT ecosystem, package, version, requires, yanked FROM releases"
        ):
            name = ecosystem, package
            key = version_key(ecosystem, text)
            if yanked is None:
                self.text[name][key] = text
            if raw != "[]":
                self.requirements[name, key] = requirements(ecosystem, raw)
        self.choices = {name: sorted(options) for name, options in self.text.items()}
        self.newer = lru_cache(maxsize=4096)(self.newer)

    def newer(self, name, current):
        versions = self.choices.get(name, ())
        return tuple(versions[bisect_right(versions, current):])

    @staticmethod
    def cost(package, version, paid):
        return int(package[0] == "plain" or (package, version) not in paid)


def upgrades_with_requirements(db, day, slots):
    eligible = eligible_deployments(db, day)
    if not eligible:
        return []
    catalog = ReleaseCatalog(db)
    fleet = defaultdict(dict)
    for deployment, ecosystem, package, version in db.execute(
        "SELECT deployment, ecosystem, package, version FROM installed"
    ):
        if deployment in eligible:
            fleet[deployment][ecosystem, package] = version_key(ecosystem, version)

    @lru_cache(maxsize=4096)
    def closing(package, current, raw):
        intervals = ranges(package[0], raw)
        return tuple(version for version in catalog.newer(package, current) if not affected(version, intervals))

    ranked = []
    for deployment, advisory, due, ecosystem, name, raw, severity, exploited in db.execute(f"""
        SELECT e.deployment, e.advisory, e.fix_by, a.ecosystem, a.package, a.ranges, a.severity, a.exploited
        FROM exposures e JOIN advisories a ON a.id = e.advisory
        WHERE NOT EXISTS ({accepted_until_sql()})
    """, {"day": str(day)}):
        if deployment in eligible:
            package = ecosystem, name
            targets = closing(package, fleet[deployment][package], raw)
            if targets:
                weight = eligible[deployment] * severity * (10 if exploited is not None else 1)
                weight *= 5 if day > int(due) else 1
                ranked.append((-weight, deployment, advisory, package, targets))
    ranked.sort()

    plans = {deployment: DeploymentPlan(installed, catalog) for deployment, installed in fleet.items()}
    paid = set()
    result = []

    def add(deployment, added):
        nonlocal slots
        plans[deployment].planned.update(added)
        for package, version in added.items():
            slots -= catalog.cost(package, version, paid)
            if package[0] != "plain":
                paid.add((package, version))
            result.append({
                "deployment_id": deployment, "ecosystem": package[0], "package": package[1],
                "version": catalog.text[package][version],
            })

    while True:
        joint = []
        previous_count = len(result)
        for _, deployment, _, package, targets in ranked:
            added, needs_more = plans[deployment].find(package, targets, slots, paid, 1)
            if added:
                add(deployment, added)
            elif needs_more:
                joint.append((deployment, package, targets))
        if len(result) != previous_count:
            continue

        for deployment, package, targets in joint:
            plan = plans[deployment]
            # A required repair always changes the one still-unassigned end of
            # a violated edge. Branch only over that package's allowed versions.
            for maximum in range(2, len(plan.installed) - len(plan.planned) + 1):
                added, needs_more = plan.find(package, targets, slots, paid, maximum)
                if added or not needs_more:
                    break
            else:
                continue
            if added:
                add(deployment, added)
                break
        else:
            return result


def upgrades(db, day, slots):
    if not slots:
        return []
    if db.execute("SELECT 1 FROM releases WHERE requires <> '[]' LIMIT 1").fetchone():
        return upgrades_with_requirements(db, day, slots)
    return upgrades_without_requirements(db, day, slots)
