#!/usr/bin/env python3
"""Check the firewall vector against the documented signed integer encoding."""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
contract = (ROOT / "docs/control-center.md").read_text()
assert "| `priority` | int | required |" in contract
fixture = json.loads(
    (ROOT / "docs/control-center/fixtures/hash-firewall.json").read_text()
)
assert fixture["message"] == "hash_firewall" and fixture["valid"] is True


def size(n):
    return n.to_bytes(8, "big")


def encode(value, field=None):
    if value is None:
        return b"n"
    if isinstance(value, bool):
        return b"t" if value else b"f"
    if isinstance(value, int):
        if field == "priority":
            return b"i" + value.to_bytes(8, "big", signed=True)
        return b"u" + value.to_bytes(8, "big")
    if isinstance(value, str):
        data = value.encode("utf-8")
        return b"s" + size(len(data)) + data
    if isinstance(value, list):
        return b"a" + size(len(value)) + b"".join(encode(item) for item in value)
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda pair: pair[0].encode("utf-8"))
        return b"o" + size(len(items)) + b"".join(
            encode(key) + encode(item, key) for key, item in items
        )
    raise TypeError(type(value))


rules = sorted(fixture["body"], key=lambda rule: rule["id"].encode("utf-8"))
actual = hashlib.sha256(encode("firewall") + encode(rules)).hexdigest()
assert actual == fixture["expected_digest"], (
    f"signed priority digest {actual} differs from fixture "
    f"{fixture['expected_digest']}"
)
