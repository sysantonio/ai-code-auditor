"""Offline comparison of operator-attested benchmark snapshots.

Never runs the target, interprets commands, or claims provenance verification.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from .io import decode_json
from .scan import read_regular

COMMIT = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
HASH = re.compile(r"[a-f0-9]{64}\Z")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}\Z")
MAX_BYTES = 2 * 1024 * 1024
MAX_WORKLOADS = 100
MAX_SAMPLES = 1000
MAX_TOTAL_SAMPLES = 10000
MIN_SAMPLES = 5


def require(ok, message):
    if not ok:
        raise ValueError(message)


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def snapshot(doc, expected):
    require(isinstance(doc, dict) and set(doc) == {
        "schemaVersion", "kind", "commit", "environmentSha256", "workloads"
    } and type(doc["schemaVersion"]) is int and doc["schemaVersion"] == 1
        and doc["kind"] == "aca-benchmark-snapshot", "invalid snapshot schema")
    require(matches(COMMIT, expected) and doc["commit"] == expected
            and matches(HASH, doc["environmentSha256"]), "snapshot identity mismatch")
    workloads = doc["workloads"]
    require(isinstance(workloads, list) and 1 <= len(workloads) <= MAX_WORKLOADS,
            "invalid workload list")
    result = {}
    total = 0
    for workload in workloads:
        require(isinstance(workload, dict) and set(workload) == {
            "id", "definitionSha256", "elapsedNs", "queries"
        }, "invalid workload schema")
        key = workload["id"]
        require(matches(IDENTIFIER, key) and key not in result
                and matches(HASH, workload["definitionSha256"]),
                "invalid or duplicate workload identity")
        elapsed, queries = workload["elapsedNs"], workload["queries"]
        require(isinstance(elapsed, list) and 1 <= len(elapsed) <= MAX_SAMPLES
                and all(integer(x, 1, 10**15) for x in elapsed),
                "invalid elapsed nanoseconds")
        require(queries is None or (isinstance(queries, list)
                and len(queries) == len(elapsed)
                and all(integer(x, 0, 10**9) for x in queries)),
                "invalid query samples")
        total += len(elapsed)
        require(total <= MAX_TOTAL_SAMPLES, "too many samples")
        result[key] = workload
    return result


def median_twice(samples):
    ordered = sorted(samples)
    n = len(ordered)
    return ordered[(n-1)//2] + ordered[n//2]


def duration_stats(samples):
    ordered = sorted(samples)
    n = len(ordered)
    return {
        "samples": n, "medianNs": median_twice(ordered)/2,
        "minNs": ordered[0], "maxNs": ordered[-1],
        "p95NearestRankNs": ordered[(95*n+99)//100-1] if n >= 20 else None,
    }


def query_stats(samples):
    if samples is None:
        return None
    return {"median": median_twice(samples)/2, "max": max(samples)}


def compare_workload(old, new, budget, require_queries):
    require(old["definitionSha256"] == new["definitionSha256"],
            "workload definition mismatch")
    a, b = old["elapsedNs"], new["elapsedNs"]
    aq, bq = old["queries"], new["queries"]
    incomplete, blocking = [], []
    if min(len(a), len(b)) < MIN_SAMPLES:
        incomplete.append("insufficient-samples")
    if len(a) != len(b):
        incomplete.append("sample-count-mismatch")
    comparable = not incomplete
    if (aq is None) != (bq is None):
        incomplete.append("query-coverage-mismatch")
    elif require_queries and aq is None:
        incomplete.append("required-query-evidence-missing")
    change = None
    if comparable:
        before, after = median_twice(a), median_twice(b)
        # Exact integer comparison; rounded display never controls the gate.
        if after * 10000 > before * (10000 + budget):
            blocking.append("median-duration-regression")
        change = round((after-before)*100/before, 3)
        if aq is not None and bq is not None and max(bq) > max(aq):
            blocking.append("max-query-count-regression")
    return {
        "id": old["id"], "definitionSha256": old["definitionSha256"],
        "before": duration_stats(a), "after": duration_stats(b),
        "queriesBefore": query_stats(aq), "queriesAfter": query_stats(bq),
        "medianChangePercent": change,
        "blockingReasons": blocking, "incompleteReasons": incomplete,
        "verdict": "BLOCK" if blocking else "INCOMPLETE" if incomplete else "REVIEW",
    }


def compare(base_raw, head_raw, base, head, *, max_regression_bps=1000,
            require_queries=False):
    require(matches(COMMIT, base) and matches(COMMIT, head)
            and len(base) == len(head) and base != head, "distinct exact revisions required")
    require(integer(max_regression_bps, 0, 10000)
            and type(require_queries) is bool, "invalid comparison policy")
    require(isinstance(base_raw, bytes) and isinstance(head_raw, bytes)
            and len(base_raw) <= MAX_BYTES and len(head_raw) <= MAX_BYTES,
            "snapshot exceeds size limit")
    old, new = decode_json(base_raw), decode_json(head_raw)
    a, b = snapshot(old, base), snapshot(new, head)
    require(old["environmentSha256"] == new["environmentSha256"],
            "benchmark environment mismatch")
    require(set(a) == set(b), "benchmark workload set mismatch")
    rows = [compare_workload(a[k], b[k], max_regression_bps, require_queries)
            for k in sorted(a)]
    blocked = [row["id"] for row in rows if row["blockingReasons"]]
    incomplete = [row["id"] for row in rows if row["incompleteReasons"]]
    return {
        "schemaVersion": 1, "kind": "aca-benchmark-comparison",
        "base": base, "head": head, "environmentSha256": old["environmentSha256"],
        "baseReportSha256": sha256(base_raw).hexdigest(),
        "headReportSha256": sha256(head_raw).hexdigest(),
        "policy": {"maxRegressionBps": max_regression_bps,
                   "requireQueries": require_queries, "minSamples": MIN_SAMPLES},
        "workloads": rows, "blockingWorkloads": blocked, "incompleteWorkloads": incomplete,
        "verdict": "BLOCK" if blocked else "INCOMPLETE" if incomplete else "REVIEW",
        "provenanceVerified": False,
    }


def main(argv=None):
    cli = argparse.ArgumentParser(description="Compare two reviewed local benchmark snapshots")
    cli.add_argument("baseline", type=Path)
    cli.add_argument("candidate", type=Path)
    cli.add_argument("--base-commit", required=True)
    cli.add_argument("--head-commit", required=True)
    cli.add_argument("--max-regression-bps", type=int, default=1000)
    cli.add_argument("--require-queries", action="store_true")
    args = cli.parse_args(argv)
    try:
        report = compare(read_regular(args.baseline, MAX_BYTES),
                         read_regular(args.candidate, MAX_BYTES),
                         args.base_commit, args.head_commit,
                         max_regression_bps=args.max_regression_bps,
                         require_queries=args.require_queries)
        print(json.dumps(report, indent=2))
        return {"REVIEW": 0, "BLOCK": 1, "INCOMPLETE": 2}[report["verdict"]]
    except (ValueError, OSError, TypeError, RecursionError):
        print("Benchmark comparison incomplete: verify revisions, environment, workload and input schema.",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
