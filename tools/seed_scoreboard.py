#!/usr/bin/env python3
"""Aggregate explicitly evaluated seed results without double-counting detections."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path


def load_seeds(paths):
    seeds = {}
    for path in paths:
        result = json.loads(Path(path).read_text())
        if not isinstance(result, dict) or not isinstance(result.get("seeds"), list):
            raise ValueError(f"{path} must provide a seeds array")
        for item in result["seeds"]:
            seed = dict(item, source=str(path))
            key = (seed.get("stage"), seed.get("id"))
            if type(key[0]) is not int or key[0] < 1 or not isinstance(key[1], str) or not key[1] or key in seeds:
                raise ValueError(f"Invalid or repeated stage and seed ID in {path}: {key}")
            outcomes = seed.get("shipped"), seed.get("band")
            if any(value is not None and type(value) is not bool for value in outcomes):
                raise ValueError(f"Invalid detection outcomes for seed {key}")
            equivalent = seed.get("equivalent_reason")
            if equivalent is not None and (not isinstance(equivalent, str) or not equivalent.strip() or True in outcomes):
                raise ValueError(f"Equivalent seed {key} needs a rationale and no positive detection")
            seeds[key] = seed
    return seeds


def summarize(seeds):
    stages = defaultdict(Counter)
    for (stage, _), seed in seeds.items():
        counts = stages[stage]
        shipped, band = seed.get("shipped"), seed.get("band")
        counts["total"] += 1
        counts["caught_shipped"] += shipped is True
        counts["caught_band"] += band is True
        counts["caught_both"] += shipped is True and band is True
        counts["caught_unique"] += shipped is True or band is True
        if seed.get("equivalent_reason"):
            counts["equivalent"] += 1
        elif shipped is False and band is False:
            counts["uncaught"] += 1
        elif True not in (shipped, band):
            counts["not_evaluated"] += 1
        counts["shipped_evaluation_missing"] += shipped is None and not seed.get("equivalent_reason")
        counts["band_evaluation_missing"] += band is None and not seed.get("equivalent_reason")
    return dict(sorted(stages.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+")
    args = parser.parse_args()
    try:
        seeds = load_seeds(args.files)
        print(json.dumps({"stages": summarize(seeds), "trace": list(seeds.values())}, indent=2))
    except (OSError, ValueError, TypeError) as error:
        parser.exit(2, f"Seed evidence error: {error}\n")


if __name__ == "__main__":
    main()
