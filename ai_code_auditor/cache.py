"""Opt-in, private incremental Python analysis cache.

Store per-file summaries, not AST objects, raw code or source literal anchors.
Always reassemble cross-file analysis. Never cache gate decisions or exceptions.
"""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys
import platform

from . import __version__
from .checks import Finding, RULES

MAX_ROWS = 20_000
MAX_ROW = 2 * 1024 * 1024
MAX_BYTES = 64 * 1024 * 1024


def engine_id():
    digest = sha256()
    for module in ("checks.py", "scan.py", "architecture.py", "cache.py", "flow.py"):
        digest.update((Path(__file__).parent / module).read_bytes())
    return [__version__, platform.python_implementation(), sys.version, digest.hexdigest()]


def key_for(raw, path, package, boundaries, engine):
    identity = [engine, sha256(raw).hexdigest(), path, package, boundaries]
    return sha256(json.dumps(identity, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def compact(f):
    return [f.rule, f.path, f.line, f.scope, f.detail, f.fingerprint]


def expand(row, path):
    if (not isinstance(row, list) or len(row) != 6 or not isinstance(row[0], str)
            or row[0] not in RULES or row[1] != path or type(row[2]) is not int or row[2] <= 0
            or not all(isinstance(s, str) and len(s) <= 8192 for s in row[3:])
            or len(row[5]) != 64 or any(c not in "0123456789abcdef" for c in row[5])):
        raise ValueError("invalid cached finding")
    return Finding(*row[:5], "", cached_fingerprint=row[5])


class Cache:
    def __init__(self, path):
        # The operator owns this DB, as for the local workspace. No cache from
        # target code or public CI artifacts should ever be restored blindly.
        from .workspace import private_path
        self.db = sqlite3.connect(private_path(path), timeout=5)
        self.engine = engine_id()
        self.hits = self.misses = self.skipped = 0
        try:
            self.db.execute("PRAGMA busy_timeout=5000")
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("CREATE TABLE IF NOT EXISTS cache_v1 (k TEXT PRIMARY KEY, payload BLOB NOT NULL, digest TEXT NOT NULL)")
            self.db.commit()
        except Exception:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def get(self, key, path):
        row = self.db.execute("SELECT payload,digest FROM cache_v1 WHERE k=? AND length(payload)<=?", (key, MAX_ROW)).fetchone()
        if row is not None:
            payload, expected = row
            try:
                if sha256(payload).hexdigest() != expected:
                    raise ValueError("cache checksum mismatch")
                d = json.loads(payload)
                if (set(d) != {"nodes", "findings", "duplicates", "imports", "metrics"}
                        or type(d["nodes"]) is not int or not 1 <= d["nodes"] <= 100_000
                        or len(d["findings"]) > 1000 or len(d["duplicates"]) > 100_000
                        or len(d["imports"]) > 100_000 or set(d["metrics"]) != {"functions", "branches", "maxBranches"}
                        or not all(type(v) is int and 0 <= v <= 100_000 for v in d["metrics"].values())):
                    raise ValueError("invalid cached summary")
                found = [expand(f, path) for f in d["findings"]]
                duplicates = []
                for item in d["duplicates"]:
                    if not isinstance(item, list) or len(item) != 2 or not isinstance(item[0], str) or len(item[0]) != 64:
                        raise ValueError("invalid duplicate summary")
                    duplicates.append((item[0], expand(item[1], path)))
                imports = []
                for item in d["imports"]:
                    if not isinstance(item, list) or len(item) != 3 or not all(isinstance(v, str) and len(v) <= 8192 for v in item[:2]) or type(item[2]) is not int or item[2] < 1:
                        raise ValueError("invalid cached import")
                    imports.append(tuple(item))
                self.hits += 1
                return d["nodes"], found, duplicates, imports, d["metrics"]
            except (ValueError, KeyError, TypeError, RecursionError, AttributeError):
                # Corrupt or obsolete entries must be recomputed.
                pass
        self.misses += 1
        return None

    def put(self, key, result):
        nodes, found, duplicates, imports, metrics = result
        data = {"nodes": nodes, "findings": [compact(f) for f in found],
                "duplicates": [[k, compact(f)] for k, f in duplicates],
                "imports": imports, "metrics": metrics}
        payload = json.dumps(data, separators=(",", ":"), ensure_ascii=True).encode()
        if len(payload) > MAX_ROW:
            self.skipped += 1
            return
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            rows, size = self.db.execute("SELECT count(*),coalesce(sum(length(payload)),0) FROM cache_v1").fetchone()
            if rows >= MAX_ROWS or size + len(payload) > MAX_BYTES:
                self.db.execute("DELETE FROM cache_v1")
            self.db.execute("INSERT OR REPLACE INTO cache_v1 VALUES (?,?,?)", (key, payload, sha256(payload).hexdigest()))

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "uncachedFiles": self.skipped, "scope": "python-per-file"}
