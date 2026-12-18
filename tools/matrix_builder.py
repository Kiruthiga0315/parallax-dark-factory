#!/usr/bin/env python3
"""Join stage clauses to checks, seeded faults, verdicts and immutable product commits."""

import argparse
import json
from pathlib import Path
import re

from seed_scoreboard import load_seeds


def index(rows, label):
    indexed = {}
    for row in rows:
        key = (row["stage"], row["id"])
        if type(key[0]) is not int or key[0] < 1 or not isinstance(key[1], str) or not key[1] or key in indexed:
            raise ValueError(f"Invalid or repeated {label} key {key}")
        indexed[key] = row
    return indexed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("matrix", help="JSON object with clauses, checks and verdicts arrays")
    parser.add_argument("--seed-file", action="append", required=True)
    args = parser.parse_args()
    try:
        source = json.loads(Path(args.matrix).read_text())
        clauses = index(source["clauses"], "clause")
        checks = index(source["checks"], "check")
        verdicts = index(source["verdicts"], "verdict")
        seeds = load_seeds(args.seed_file)
        problems, rows = [], []
        for key, clause in clauses.items():
            stage, clause_id = key
            attached = [row for (stage_number, _), row in checks.items() if stage_number == stage and row.get("clause") == clause_id]
            if not attached and not clause.get("uncovered_reason"):
                problems.append(f"Stage {stage} clause {clause_id} has no check or documented reason")
            rows.append({"stage": stage, "clause": clause, "checks": [row["id"] for row in attached],
                         "band_coverage": any(row.get("origin") == "band" for row in attached),
                         "shipped_coverage": any(row.get("origin") == "shipped" for row in attached)})
        for (stage, check_id), check in checks.items():
            verdict = verdicts.get((stage, check.get("verdict")))
            commit = check.get("product_sha")
            if (stage, check.get("clause")) not in clauses:
                problems.append(f"Stage {stage} check {check_id} has no matching clause")
            if check.get("origin") not in {"band", "shipped"} or not check.get("evidence"):
                problems.append(f"Stage {stage} check {check_id} is missing its origin or evidence link")
            if not verdict or not isinstance(commit, str) or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", commit) or verdict.get("product_sha") != commit or not verdict.get("evidence"):
                problems.append(f"Stage {stage} check {check_id} lacks a verdict bound to the same full product SHA")
        for (stage, seed_id), seed in seeds.items():
            linked = [checks.get((stage, check_id)) for check_id in seed.get("checks", [])]
            if (stage, seed.get("clause")) not in clauses or not linked or not seed.get("evidence") or any(
                not check or check.get("clause") != seed.get("clause") or check.get("product_sha") != seed.get("product_sha") for check in linked
            ):
                problems.append(f"Stage {stage} seed {seed_id} lacks a complete clause, check, product SHA and evidence join")
        print(json.dumps({"clauses": rows, "checks": list(checks.values()), "verdicts": list(verdicts.values()),
                          "seeds": list(seeds.values()), "missing_joins": problems}, indent=2))
    except (KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Matrix evidence error: {error}\n")
    return int(bool(problems))


if __name__ == "__main__":
    raise SystemExit(main())
