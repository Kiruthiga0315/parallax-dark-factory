#!/usr/bin/env python3
"""Render an offline, single-file replay from a full BAND room export."""

import argparse
import json
import os
from pathlib import Path
import re
from urllib.parse import quote

from room_evidence import load_room


PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BAND room replay</title>
<style>
  :root { color-scheme: light dark; --ink:#111827; --muted:#404b60; --bg:#f4f5f8; --panel:#ffffff; --rule:#cbd3df; --accent:#174cc2; --accept:#18633f; --reject:#a12039; }
  @media (prefers-color-scheme: dark) { :root { --ink:#f0f3fa; --muted:#b7c2d5; --bg:#101522; --panel:#182032; --rule:#41506c; --accent:#98b6ff; --accept:#91e7b6; --reject:#ff9caf; } }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--ink); font:1rem/1.5 system-ui,sans-serif; }
  header, main { max-width:72rem; margin:auto; padding:clamp(1rem,3vw,2rem); }
  header { padding-bottom:.5rem; }
  h1 { margin:0; font-size:clamp(1.6rem,4vw,2.65rem); line-height:1.2; overflow-wrap:anywhere; }
  p { margin:.55rem 0; }
  .muted { color:var(--muted); }
  a { color:var(--accent); }
  :focus-visible { outline:3px solid var(--accent); outline-offset:3px; }
  .grid { display:grid; grid-template-columns:minmax(12rem,1fr) minmax(0,3fr); gap:1rem; align-items:start; }
  section { background:var(--panel); border:1px solid var(--rule); border-radius:.65rem; padding:1rem; min-width:0; }
  h2 { font-size:1.05rem; margin:0 0 .65rem; }
  button, select { background:var(--panel); color:var(--ink); border:1px solid var(--rule); border-radius:.35rem; min-height:44px; padding:.4rem .7rem; font:inherit; }
  button:disabled { opacity:.56; }
  .controls { display:flex; flex-wrap:wrap; align-items:center; gap:.55rem; }
  input[type=range] { min-height:44px; display:block; width:100%; accent-color:var(--accent); margin:.2rem 0; }
  .lanes { display:grid; gap:.15rem; margin:.7rem 0 1rem; }
  .lane { display:grid; grid-template-columns:minmax(6rem,10rem) minmax(0,1fr); align-items:center; gap:.65rem; }
  .lane button { width:100%; text-align:left; overflow-wrap:anywhere; }
  .track { display:block; position:relative; height:1.75rem; border-bottom:1px solid var(--rule); }
  .tick { position:absolute; width:3px; height:.55rem; bottom:.55rem; background:var(--muted); transform:translateX(-50%); }
  .tick.handoff { background:var(--accent); height:.8rem; }
  .tick.accept { background:var(--accept); height:.9rem; }
  .tick.reject { background:var(--reject); height:.9rem; }
  .tick.current { width:5px; height:1.25rem; bottom:.2rem; outline:1px solid var(--ink); z-index:1; }
  .jump { width:100%; text-align:left; }
  ul { margin:0; padding:0; list-style:none; }
  li { padding:.45rem 0; border-bottom:1px solid var(--rule); overflow-wrap:anywhere; }
  li:last-child { border-bottom:0; }
  article { border-top:1px solid var(--rule); margin-top:.7rem; padding-top:1rem; }
  .kind { font-weight:650; }
  .kind.accept { color:var(--accept); }
  .kind.reject { color:var(--reject); }
  pre { white-space:pre-wrap; overflow-wrap:anywhere; font:inherit; margin:.75rem 0; }
  @media(max-width:760px) { .grid { grid-template-columns:minmax(0,1fr); } }
</style>
</head>
<body>
<header><h1 id="title">BAND room replay</h1><p class="muted" id="summary"></p><p><a id="source">Full room export</a></p></header>
<main><div class="grid">
  <section aria-labelledby="seats-title"><h2 id="seats-title">Seats</h2><ul id="seats"></ul>
    <h2 id="stages-title" hidden>Stage outcomes</h2><ul id="stages" aria-labelledby="stages-title" hidden></ul></section>
  <section aria-labelledby="timeline-title">
    <h2 id="timeline-title">Timeline</h2>
    <div class="lanes" id="lanes" aria-label="Participant message lanes"></div>
    <div class="controls"><label for="filter">Sender</label><select id="filter"><option value="">All participants</option></select>
      <button type="button" id="back">Previous</button><button type="button" id="forward">Next</button></div>
    <label for="position">Message position</label><input type="range" id="position" min="1" value="1" disabled>
    <div id="cursor" class="muted" role="status"></div>
    <article id="event"><div><span id="sender"></span> · <time id="when"></time> · <span id="kind" class="kind"></span></div>
      <pre id="body"></pre><p><a id="event-id">Link to this message</a></p></article>
  </section>
</div></main>
<script id="room-data" type="application/json">__DATA__</script>
<script>
  const data = JSON.parse(document.getElementById('room-data').textContent);
  const el = id => document.getElementById(id);
  const show = (id, text) => { el(id).textContent = text; };
  show('title', data.title);
  show('summary', `${data.events.length} messages · ${data.seats.length} participants`);
  el('source').href = data.source;
  const tracks = new Map();
  const ticks = new Map();
  for (const seat of data.seats) {
    const entry = document.createElement('li');
    entry.textContent = `${seat.name} · ${seat.text_messages}`;
    el('seats').append(entry);
    el('filter').append(new Option(seat.name, seat.id));
    const lane = document.createElement('div');
    lane.className = 'lane';
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = seat.name;
    button.disabled = !seat.text_messages;
    button.addEventListener('click', () => {
      el('filter').value = el('filter').value === seat.id ? '' : seat.id;
      filter();
    });
    const track = document.createElement('span');
    track.className = 'track';
    track.setAttribute('aria-hidden', 'true');
    lane.append(button, track);
    el('lanes').append(lane);
    tracks.set(seat.id, track);
  }
  for (const [index, event] of data.events.entries()) {
    const track = tracks.get(event.senderId);
    if (!track) continue;
    const tick = document.createElement('i');
    tick.className = `tick ${event.kind.toLowerCase()}`;
    tick.style.left = `${100 * index / Math.max(1, data.events.length - 1)}%`;
    track.append(tick);
    ticks.set(event.id, tick);
  }
  for (const [stage, values] of Object.entries(data.stages)) {
    const entry = document.createElement('li');
    const label = `Stage ${stage} · ${values.seconds == null ? 'elapsed time unavailable' : `${values.seconds.toFixed(1)} s`}`;
    const finish = values.event_ids?.finish;
    if (data.events.some(event => event.id === finish)) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'jump';
      button.textContent = label;
      button.addEventListener('click', () => follow(finish));
      entry.append(button);
    } else {
      entry.textContent = label;
    }
    el('stages').append(entry);
    el('stages').hidden = false;
    el('stages-title').hidden = false;
  }
  let events = data.events;
  let currentTick;
  function update() {
    const index = Number(el('position').value) - 1;
    const event = events[index];
    el('event').hidden = !event;
    el('back').disabled = !event || index === 0;
    el('forward').disabled = !event || index === events.length - 1;
    show('cursor', event ? `${index + 1} of ${events.length}` : 'No messages match this sender.');
    currentTick?.classList.remove('current');
    currentTick = ticks.get(event?.id);
    currentTick?.classList.add('current');
    if (!event) return;
    show('sender', event.sender);
    el('when').dateTime = event.when;
    show('when', new Intl.DateTimeFormat('en-IN', {timeZone:'Asia/Kolkata', dateStyle:'medium', timeStyle:'medium'}).format(new Date(event.when)) + ' IST');
    el('kind').className = `kind ${event.kind.toLowerCase()}`;
    show('kind', event.kind);
    show('body', event.body);
    show('event-id', event.id);
    el('event-id').href = `#${encodeURIComponent(event.id)}`;
  }
  function filter() {
    events = data.events.filter(event => !el('filter').value || event.senderId === el('filter').value);
    el('position').max = Math.max(1, events.length);
    el('position').value = 1;
    el('position').disabled = events.length < 2;
    update();
  }
  function follow(id) {
    const index = data.events.findIndex(event => event.id === id);
    if (index === -1) return;
    el('filter').value = '';
    filter();
    el('position').value = index + 1;
    update();
  }
  function followHash() {
    follow(new URLSearchParams(`message=${window.location.hash.slice(1)}`).get('message'));
  }
  el('filter').addEventListener('change', filter);
  el('position').addEventListener('input', update);
  el('back').addEventListener('click', () => { el('position').stepDown(); update(); });
  el('forward').addEventListener('click', () => { el('position').stepUp(); update(); });
  window.addEventListener('hashchange', followHash);
  filter();
  followHash();
</script>
</body>
</html>
"""


def kind_of(body):
    decision = re.search(r"^(?:VERDICT|CHANGED):\s*(ACCEPT|REJECT)\b", body, re.IGNORECASE | re.MULTILINE)
    if decision:
        return decision.group(1).title()
    first_line = body.lstrip().split("\n", 1)[0].upper()
    for marker, label in (("VERDICT: ACCEPT", "Accept"), ("VERDICT: REJECT", "Reject"), ("HANDOFF ID=", "Handoff"), ("ACK ", "Acknowledgment")):
        if marker in first_line:
            return label
    return "Message"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("room", type=Path)
    parser.add_argument("-o", "--output", type=Path, required=True)
    parser.add_argument("--numbers", type=Path)
    args = parser.parse_args()
    try:
        room, events, identities, _, sha = load_room(args.room)
        numbers = json.loads(args.numbers.read_text()) if args.numbers else {}
        if numbers and numbers.get("export_sha256") != sha:
            raise ValueError("Numbers come from a different room export")
        text_events = []
        counts = {}
        for event in events:
            if event["messageType"] != "text":
                continue
            sender_id = event.get("senderId")
            identity = identities.get(sender_id, {})
            body = str(event.get("content") or "")
            for participant, details in identities.items():
                body = body.replace(f"@[[{participant}]]", "@" + details["name"])
            text_events.append({"id": event["id"], "when": event["insertedAt"], "senderId": sender_id,
                                "sender": identity.get("name", "Unknown sender"), "kind": kind_of(body), "body": body})
            counts[sender_id] = counts.get(sender_id, 0) + 1
        payload = {"title": room.get("title") or "BAND room replay", "events": text_events,
                   "seats": [dict(identity, id=sender, text_messages=counts.get(sender, 0)) for sender, identity in identities.items()],
                   "source": quote(os.path.relpath(args.room.resolve(), args.output.resolve().parent), safe="/."),
                   "stages": numbers.get("stage_times") or {}}
        data = json.dumps(payload, ensure_ascii=True).replace("<", "\\u003c")
        with args.output.open("x", encoding="utf-8") as handle:
            handle.write(PAGE.replace("__DATA__", data))
    except (OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Replay error: {error}\n")


if __name__ == "__main__":
    main()
