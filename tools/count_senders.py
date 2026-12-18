#!/usr/bin/env python3
"""Count unique BAND messages using sender identity from the full export."""

import argparse
import json

from room_evidence import load_room, sender_counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("room")
    parser.add_argument("--expected-human", type=int)
    parser.add_argument("--strict", action="store_true", help="Fail on repeated IDs even if they are identical")
    args = parser.parse_args()
    try:
        room, events, identities, duplicates, sha = load_room(args.room)
        rows = sender_counts(events, identities)
        human_ids = [event["id"] for event in events if event["messageType"] == "text" and identities.get(event.get("senderId"), {}).get("kind") == "User"]
        unknown_ids = [event["id"] for event in events if event["messageType"] == "text" and event.get("senderId") not in identities]
        print(json.dumps({"room_id": room["id"], "export_sha256": sha, "human_messages": len(human_ids),
                          "human_event_ids": human_ids, "unknown_sender_event_ids": unknown_ids,
                          "duplicate_event_ids": duplicates, "senders": rows}, indent=2))
        return int(bool(unknown_ids or (args.strict and duplicates) or
                        (args.expected_human is not None and len(human_ids) != args.expected_human)))
    except (OSError, ValueError) as error:
        parser.exit(2, f"BAND export error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
