"""Compare static signals and import test evidence for an explicitly reviewed revision."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

from .__main__ import language_selection
from .git_source import audit_git
from .scan import read_regular
from .plan import validate_plan
from .io import decode_json


def junit(raw):
    if len(raw) > 2 * 1024 * 1024 or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper() or b"\0" in raw:
        raise ValueError("unsupported JUnit XML")
    # UTF-8 only; reject other encodings before parsing.
    text = raw.decode("utf-8")
    root = ET.fromstring(text)
    if root.tag not in ("testsuite", "testsuites"):
        raise ValueError("JUnit testsuite(s) required")
    # Compute counters once per node; reject malformed hierarchy and deep XML.
    stack = [(root, None, 0, False)]
    counters = {}
    visited = 0
    while stack:
        node, parent, depth, closing = stack.pop()
        if closing:
            totals = [0, 0, 0, 0]  # tests, failures, errors, skipped
            if node.tag == "testcase":
                state = [sum(c.tag == tag for c in node) for tag in ("failure", "error", "skipped")]
                if sum(state) > 1:
                    raise ValueError("conflicting testcase outcome")
                totals = [1, *state]
            else:
                for child in node:
                    t = counters.pop(child)
                    totals = [a + b for a, b in zip(totals, t)]
                if node.tag in ("testsuite", "testsuites"):
                    for key, count in zip(("tests", "failures", "errors", "skipped"), totals):
                        value = node.get(key)
                        if value is not None and (not value.isascii() or not value.isdigit() or len(value) > 8 or int(value) != count):
                            raise ValueError("JUnit suite count disagrees with testcase records")
            # Consume children of a testcase too (bounded metadata).
            if node.tag == "testcase":
                for child in node:
                    counters.pop(child)
            counters[node] = totals
        else:
            visited += 1
            if depth > 64 or visited > 100_000:
                raise ValueError("JUnit structure exceeds limits")
            if node.tag == "testcase" and (parent is None or parent.tag != "testsuite"):
                raise ValueError("testcase outside testsuite")
            if node.tag in ("testsuite", "testsuites") and parent is not None and parent.tag not in ("testsuite", "testsuites"):
                raise ValueError("invalid JUnit suite hierarchy")
            stack.append((node, parent, depth, True))
            stack.extend((child, node, depth + 1, False) for child in reversed(list(node)))
    tests, failures, errors, skipped = counters[root]
    if not 1 <= tests <= 20_000:
        raise ValueError("JUnit must contain 1–20,000 testcase records")
    return {"tests": tests, "failed": failures + errors, "skipped": skipped}


def main(argv=None):
    cli = argparse.ArgumentParser(description="Compare a proposed fix and import operator-supplied JUnit evidence")
    cli.add_argument("root", type=Path)
    cli.add_argument("--base", required=True)
    cli.add_argument("--head", required=True)
    cli.add_argument("--test-head", required=True, help="operator-attested commit used for the tests")
    cli.add_argument("--junit", type=Path, required=True)
    cli.add_argument("--languages", default="python")
    cli.add_argument("--plan", type=Path, help="reviewed correction plan for exact target checks")
    args = cli.parse_args(argv)
    try:
        if args.test_head != args.head or args.base == args.head:
            raise ValueError("test evidence must reference a distinct candidate revision")
        languages = language_selection(args.languages)
        old = audit_git(args.root, args.base, languages)
        new = audit_git(args.root, args.head, languages)
        a = Counter(f.fingerprint for f in old.findings)
        b = Counter(f.fingerprint for f in new.findings)
        removed, added = sum((a-b).values()), sum((b-a).values())
        plan_binding = {}
        targets = set()
        if args.plan:
            plan_raw = read_regular(args.plan, 2 * 1024 * 1024)
            plan = decode_json(plan_raw)
            targets = validate_plan(plan, args.base, languages, a, root=args.root)
            plan_binding["planSha256"] = sha256(plan_raw).hexdigest()
            if "inventoryId" in plan:
                plan_binding.update(inventoryId=plan["inventoryId"], decisionSha256=plan["decisionSha256"])
        unresolved = sum(b[k] > 0 for k in targets)
        raw = read_regular(args.junit, 2 * 1024 * 1024)
        counts = junit(raw)
        blocked = added > 0 or counts["failed"] > 0 or unresolved > 0
        incomplete = removed == 0 or counts["skipped"] > 0
        verdict = "BLOCK" if blocked else "INCOMPLETE" if incomplete else "REVIEW"
        print(json.dumps({"schemaVersion": 1, "verdict": verdict, "base": args.base, "head": args.head,
                          "removedSignals": removed, "addedSignals": added, "existingSignals": sum((a&b).values()),
                          "targetedSignals": len(targets), "unresolvedTargets": unresolved,
                          "testEvidence": counts, "testReportSha256": sha256(raw).hexdigest(),
                          "testRevisionAttestedByOperator": args.test_head, "provenanceVerified": False,
                          **plan_binding}, indent=2))
        return 1 if blocked else 2 if incomplete else 0
    except (ValueError, OSError, ET.ParseError, RecursionError) as exc:
        print("Fix review incomplete: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
