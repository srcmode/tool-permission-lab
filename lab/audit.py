"""Tamper evident export of guard decisions.

Each record carries the previous record hash. Editing, deleting, or
reordering a record breaks verification from that point onward. Argument
values are represented by fingerprint only, so the export does not copy
secrets or personal data into a second store.

Limits. A hash chain proves internal consistency, not truth. Anyone who
can rewrite the whole export can rebuild a valid chain. Anchor the final
hash somewhere independent for stronger evidence.
"""

from __future__ import annotations

import hashlib
import json

GENESIS = "0" * 64


def _record_hash(record):
    payload = {key: value for key, value in record.items() if key != "hash"}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode()).hexdigest()


def build_chain(entries):
    chain = []
    previous = GENESIS
    for index, entry in enumerate(entries):
        record = {
            "index": index,
            "tool": entry.get("tool"),
            "decision": entry.get("decision"),
            "reason": entry.get("reason"),
            "args_fingerprint": entry.get("args_fingerprint"),
            "approval_id": entry.get("approval_id"),
            "previous_hash": previous,
        }
        record["hash"] = _record_hash(record)
        previous = record["hash"]
        chain.append(record)
    return chain


def verify_chain(chain):
    previous = GENESIS
    for index, record in enumerate(chain):
        if record.get("index") != index:
            return False, index
        if record.get("previous_hash") != previous:
            return False, index
        if record.get("hash") != _record_hash(record):
            return False, index
        previous = record["hash"]
    return True, None


def export_chain(entries):
    chain = build_chain(entries)
    return json.dumps(
        {
            "schema_version": 1,
            "records": chain,
            "final_hash": chain[-1]["hash"] if chain else GENESIS,
        },
        indent=2,
        sort_keys=True,
    )
