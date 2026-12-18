"""Read the official full BAND console export without changing it."""

from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Expected an ISO 8601 room timestamp")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.utcoffset() is None:
        raise ValueError(f"Timestamp is missing its timezone: {value}")
    return result


def load_room(path):
    data = Path(path).read_bytes()
    export = json.loads(data)
    if not isinstance(export, dict) or export.get("scope") != "full" or not isinstance(export.get("messages"), list):
        raise ValueError("Expected a full BAND export with a messages array")
    if not isinstance(export.get("room"), dict) or not export["room"].get("id"):
        raise ValueError("BAND export is missing its room identity")

    events, identities, duplicates = {}, {}, []
    for event in export["messages"]:
        if not isinstance(event, dict):
            raise ValueError("Every event must be an object")
        event_id = event.get("id")
        if not isinstance(event_id, str) or not event_id or not isinstance(event.get("messageType"), str):
            raise ValueError("Event is missing an ID or message type")
        timestamp(event.get("insertedAt"))
        if event_id in events:
            if events[event_id] != event:
                raise ValueError(f"Conflicting records for event {event_id}")
            duplicates.append(event_id)
            continue
        events[event_id] = event
        sender_id = event.get("senderId")
        sender_type = event.get("senderType")
        if isinstance(sender_id, str) and sender_id and sender_type in {"User", "Agent"}:
            if sender_id in identities and identities[sender_id]["kind"] != sender_type:
                raise ValueError(f"Conflicting sender classifications for identity {sender_id}")
            identities[sender_id] = {"name": event.get("senderName") or sender_id, "kind": sender_type}

    ordered = sorted(events.values(), key=lambda event: timestamp(event["insertedAt"]))
    return export["room"], ordered, identities, duplicates, hashlib.sha256(data).hexdigest()


def sender_counts(events, identities):
    counts = Counter((event.get("senderId"), event["messageType"]) for event in events)
    return [dict(identity, id=sender_id, text_messages=counts[sender_id, "text"], tool_calls=counts[sender_id, "tool_call"])
            for sender_id, identity in sorted(identities.items())]
