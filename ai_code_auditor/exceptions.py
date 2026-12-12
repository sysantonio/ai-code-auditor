"""Explicit, expiring operator-approved exceptions; no AI waiver authority."""
from collections import Counter
from datetime import date, datetime, timezone
from hashlib import sha256
import json
import re
import unicodedata

ID = re.compile(r"[a-z][a-z0-9_-]{0,47}\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def safe_text(value, maximum):
    return isinstance(value, str) and 1 <= len(value) <= maximum and value == value.strip() and not any(
        unicodedata.category(c) in {"Cc", "Cf", "Cs"} for c in value)


def policy(raw):
    require(isinstance(raw, dict) and set(raw) == {"version", "exceptions"}
            and type(raw["version"]) is int and raw["version"] == 1, "invalid exception policy")
    rows = raw["exceptions"]
    require(isinstance(rows, list) and len(rows) <= 500, "expected at most 500 exceptions")
    seen_ids, seen_keys = set(), set()
    for row in rows:
        require(isinstance(row, dict) and set(row) == {"id", "fingerprint", "owner", "reason", "expires"},
                "invalid exception fields")
        key, fingerprint = row["id"], row["fingerprint"]
        require(isinstance(key, str) and ID.fullmatch(key) and key not in seen_ids
                and isinstance(fingerprint, str) and HASH.fullmatch(fingerprint) and fingerprint not in seen_keys,
                "invalid or duplicate exception ID/fingerprint")
        require(safe_text(row["owner"], 120) and safe_text(row["reason"], 500),
                "exception requires a responsible owner and reason")
        expires = row["expires"]
        require(isinstance(expires, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", expires), "invalid expiry date")
        date.fromisoformat(expires)
        seen_ids.add(key)
        seen_keys.add(fingerprint)
    return sorted(rows, key=lambda r: r["id"])


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


def apply(findings, new, rows, today=None):
    """Only unique exact fingerprints can be waived. Existing expired debt blocks too."""
    today = today or datetime.now(timezone.utc).date()
    counts = Counter(f.fingerprint for f in findings)
    active, status = {}, []
    for row in rows:
        key = row["fingerprint"]
        count = counts[key]
        if count == 0:
            state = "unused"
        elif count != 1:
            state = "ambiguous"
        elif date.fromisoformat(row["expires"]) < today:
            state = "expired"
        else:
            state = "active"
            active[key] = row["id"]
        status.append({"id": row["id"], "fingerprint": key, "expires": row["expires"],
                       "state": state, "occurrences": count})
    for f in new:
        if f["fingerprint"] in active:
            f["exception"] = active[f["fingerprint"]]
            f["blocking"] = False
    return status
