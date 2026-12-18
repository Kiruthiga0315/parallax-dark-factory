#!/usr/bin/env python3
"""Derive delivery time, message counts and available official token usage."""

import argparse
from decimal import Decimal
import json
from pathlib import Path

from room_evidence import load_room, sender_counts, timestamp


TOKEN_FIELDS = ("input", "output", "cache_read", "cache_write")


def usage_details(path, rates_path):
    if not path:
        return None
    usage = json.loads(Path(path).read_text())
    rates = json.loads(Path(rates_path).read_text(), parse_float=Decimal) if rates_path else {}
    rows = []
    for model, record in sorted(usage["models"].items()):
        tokens = {key: record.get(key) for key in TOKEN_FIELDS}
        if any(value is not None and (type(value) is not int or value < 0) for value in tokens.values()):
            raise ValueError(f"Invalid token totals for {model}")
        cost = None
        if model in rates and all(tokens[key] is not None and key in rates[model] for key in TOKEN_FIELDS):
            cost = str(sum(Decimal(tokens[key]) * Decimal(rates[model][key]) for key in TOKEN_FIELDS) / 1_000_000)
        rows.append({"model": model, "tokens": tokens, "session_count": record.get("sessions"),
                     "usage_source": str(path), "list_price_equivalent_usd": cost})
    return rows


def elapsed_seconds(start, finish):
    if not start or not finish:
        return None
    elapsed = (timestamp(finish["insertedAt"]) - timestamp(start["insertedAt"])).total_seconds()
    if elapsed < 0:
        raise ValueError("A finish event precedes its start event")
    return elapsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("room")
    parser.add_argument("--usage", help="Official harness usage.json")
    parser.add_argument("--rates", help="JSON with explicit per-model USD per million tokens; keyed by token field")
    parser.add_argument("--stages", help="JSON map of stage number to start and finish room event IDs")
    parser.add_argument("--delivery", help="JSON with the dispatch and verified completion message IDs as start and finish")
    args = parser.parse_args()
    try:
        room, events, identities, duplicates, sha = load_room(args.room)
        seat_messages = [row for row in events if row["messageType"] == "text" and identities.get(row.get("senderId"), {}).get("kind") == "Agent"]
        stages, events_by_id = {}, {row["id"]: row for row in events}
        delivery_start = delivery_finish = delivery = None
        if args.delivery:
            boundaries = json.loads(Path(args.delivery).read_text())
            if not isinstance(boundaries, dict):
                raise ValueError("Delivery evidence must be an object with start and finish message IDs")
            delivery_start, delivery_finish = (events_by_id.get(boundaries.get(key)) for key in ("start", "finish"))
            for event, kind in ((delivery_start, "User"), (delivery_finish, "Agent")):
                if (not event or event["messageType"] != "text"
                        or identities.get(event.get("senderId"), {}).get("kind") != kind):
                    raise ValueError("Delivery requires a human dispatch and a seat completion message")
            delivery = elapsed_seconds(delivery_start, delivery_finish)
        if args.stages:
            for stage, boundaries in json.loads(Path(args.stages).read_text()).items():
                start, finish = (events_by_id.get(boundaries.get(key)) for key in ("start", "finish"))
                stages[stage] = {"seconds": elapsed_seconds(start, finish), "event_ids": boundaries}
        print(json.dumps({"room_id": room["id"], "export_sha256": sha, "delivery_seconds": delivery,
                          "delivery_start": delivery_start["id"] if delivery_start else None,
                          "delivery_finish": delivery_finish["id"] if delivery_finish else None,
                          "seat_activity_seconds": elapsed_seconds(seat_messages[0], seat_messages[-1]) if seat_messages else None,
                          "duplicate_event_ids": duplicates, "stage_times": stages or None,
                          "senders": sender_counts(events, identities), "usage": usage_details(args.usage, args.rates),
                          "actual_cash_spend_usd": None,
                          "note": "null is UNKNOWN. Official usage may omit runtimes and does not establish cash spend."}, indent=2))
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(2, f"Evidence error: {error}\n")


if __name__ == "__main__":
    main()
