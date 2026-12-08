from __future__ import annotations

import copy
import json
from pathlib import Path

from szejo.audit import event_hash

OUT = Path(__file__).with_name("audit-chain.v1.json")

SPEC = [
    ("mainframe", "mainframe.key.generated", {"key_id": "key-1"}),
    ("vault", "vault.secret.stored", {"service": "example", "version": 1}),
    ("bot", "bot.audit.appended", {"note": "unicode é中"}),
    ("build", "build.sandbox.created", {"sandbox_id": "sb-1", "limits": {"pids": 64}}),
]


def chain() -> list[dict]:
    events: list[dict] = []
    previous = None
    for index, (source, action, data) in enumerate(SPEC, start=1):
        body = {
            "sequence": index,
            "event_id": f"00000000-0000-4000-8000-{index:012d}",
            "recorded_at": f"2026-01-01T00:00:0{index}+00:00",
            "source": source,
            "action": action,
            "data": data,
            "previous_hash": previous,
        }
        event = {**body, "hash": event_hash(body)}
        events.append(event)
        previous = event["hash"]
    return events


def rehash(events: list[dict], start: int) -> None:
    previous = events[start - 2]["hash"] if start > 1 else None
    for event in events[start - 1 :]:
        event["previous_hash"] = previous
        body = {key: value for key, value in event.items() if key != "hash"}
        event["hash"] = event_hash(body)
        previous = event["hash"]


def vector(name: str, events: list[dict], ok: bool, first_break: int | None = None) -> dict:
    return {
        "name": name,
        "log": {"version": 1, "events": events},
        "ok": ok,
        "first_break": first_break,
    }


def build() -> list[dict]:
    good = chain()
    out = [vector("valid chain", good, True), vector("empty chain", [], True)]

    edited = copy.deepcopy(good)
    edited[1]["data"]["version"] = 2
    out.append(vector("edited data keeps the old hash", edited, False, 2))

    deleted = copy.deepcopy(good)
    del deleted[1]
    out.append(vector("deleted middle event", deleted, False, 2))

    reordered = copy.deepcopy(good)
    reordered[1], reordered[2] = reordered[2], reordered[1]
    out.append(vector("reordered events", reordered, False, 2))

    genesis = copy.deepcopy(good)
    genesis[0]["previous_hash"] = "0" * 64
    out.append(vector("genesis with a previous hash", genesis, False, 1))

    wrong_prev = copy.deepcopy(good)
    wrong_prev[2]["previous_hash"] = "f" * 64
    out.append(vector("wrong previous hash", wrong_prev, False, 3))

    resealed = copy.deepcopy(good)
    resealed[1]["data"]["version"] = 2
    rehash(resealed, 2)
    broken = copy.deepcopy(resealed)
    broken[3]["previous_hash"] = good[3]["previous_hash"]
    out.append(vector("rewritten history that is fully rehashed still verifies", resealed, True))
    out.append(vector("rewritten history leaves a later link stale", broken, False, 4))

    unknown = copy.deepcopy(good)
    unknown[1]["source"] = "stranger"
    rehash(unknown, 2)
    out.append(vector("unknown source", unknown, False, 2))

    secret = copy.deepcopy(good)
    secret[1]["data"]["token"] = "dummy-value"
    rehash(secret, 2)
    out.append(vector("secret field in data", secret, False, 2))

    extra = copy.deepcopy(good)
    extra[0]["extra"] = 1
    out.append(vector("extra field", extra, False, 1))

    missing = copy.deepcopy(good)
    del missing[2]["action"]
    out.append(vector("missing field", missing, False, 3))

    seq = copy.deepcopy(good)
    seq[2]["sequence"] = 9
    rehash(seq, 3)
    out.append(vector("sequence gap", seq, False, 3))
    return out


def main() -> None:
    document = {"schema": "szejo.audit-chain-vectors/v1", "vectors": build()}
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
