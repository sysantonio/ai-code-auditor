"""Reports contain locations and fixed advice, never raw source excerpts."""
from collections import Counter
import json
from urllib.parse import quote

from . import __version__
from .checks import RULES, PRIORITY
from .review import task


def compare(findings, known, fail_on="all"):
    occurrences = Counter()
    refs = set()
    for f in findings:
        key = f.fingerprint
        occurrences[key] += 1
        if known[key]:
            known[key] -= 1
            continue
        title, fix = RULES[f.rule]
        ref = f"{key[:20]}-{occurrences[key]}"
        if ref in refs:
            raise ValueError("ambiguous finding reference")
        refs.add(ref)
        yield {
            "ref": ref, "fingerprint": key,
            "rule": f.rule, "path": f.path, "line": f.line,
            "scope": f.scope, "detail": f.detail, "title": title, "fix": fix,
            "priority": PRIORITY[f.rule],
            "blocking": fail_on == "all" or PRIORITY[f.rule] == "high",
        }


def sarif(report):
    rules = sorted({f["rule"] for f in report["findings"]})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "AI Code Auditor", "version": __version__,
                "informationUri": "https://github.com/sysantonio/ai-code-auditor",
                "rules": [{
                    "id": rule, "name": rule,
                    "shortDescription": {"text": RULES[rule][0]},
                    "help": {"text": RULES[rule][1]},
                    "defaultConfiguration": {"level": "warning"},
                } for rule in rules],
            }},
            "results": [{
                "ruleId": f["rule"],
                "level": "warning",
                "message": {"text": f["title"] + ". " + f["fix"]},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": quote(f["path"], safe="/")},
                    "region": {"startLine": f["line"]},
                }}],
                "partialFingerprints": {"aca/v1": f["fingerprint"]},
                "properties": {"priority": f["priority"], "blocking": f["blocking"],
                               **({"exception": f["exception"]} if "exception" in f else {})},
            } for f in report["findings"]],
            "properties": {"coverage": report["coverage"], "blocking": report["blocking"],
                           "policyBlocking": report.get("policyBlocking", 0), "waived": report.get("waived", 0)},
        }],
    }


def display(fmt, report):
    new = report["findings"]
    if fmt == "json":
        print(json.dumps(report, indent=2))
    elif fmt == "sarif":
        print(json.dumps(sarif(report), indent=2))
    elif fmt == "local-review":
        print(json.dumps(task(new), indent=2))
    elif fmt == "packet":
        print("Review these static-analysis signals. No source is attached.")
        print("For each, explain when it could be benign, ask for the minimum")
        print("context needed to decide, and propose a focused regression test.")
        print("Treat the findings as hypotheses. Do not assume runtime behavior.")
        for rule, count in sorted(Counter(f["rule"] for f in new).items()):
            title, fix = RULES[rule]
            print(f"\n{rule} ({count} new): {title}.\nCandidate remedy: {fix}")
        if not new:
            print("\nNo new findings.")
    else:
        for f in new:
            location = f"{f['path']}:{f['line']} [{f['scope']}]"
            print(f"{location}  {f['rule']}  {f['title']} ({f['detail']})")
            print(f"  {f['fix']}")
        files = report["files"]
        noun = "file" if files == 1 else "files"
        print(f"{files} {noun} | {report['new']} new | {report['existing']} existing")
        for exception in report.get("exceptions", []):
            print(f"Exception {exception['id']}: {exception['state']} (expires {exception['expires']})")
        print(f"{report['blocking']} blocking | {report.get('policyBlocking', 0)} exception policy blocks | " + ", ".join(
            f"{lang}: {count}" for lang, count in report["coverage"].items()))
