"""Review command and output formats."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

from .checks import RULES
from .review import task, validate
from .scan import scan


def baseline(path):
    if path is None:
        return Counter()
    if path.is_symlink() or not path.is_file():
        raise ValueError("baseline must be a regular JSON file")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValueError("expected a version 1 baseline")
    hashes = data.get("fingerprints")
    if not isinstance(hashes, list) or not all(
        isinstance(key, str) and re.fullmatch("[0-9a-f]{64}", key) for key in hashes
    ):
        raise ValueError("invalid baseline fingerprints")
    return Counter(hashes)


def compare(findings, known):
    occurrences = Counter()
    for f in findings:
        key = f.fingerprint
        occurrences[key] += 1
        # Consume one occurrence. A second identical call must still be caught.
        if known[key]:
            known[key] -= 1
            continue
        title, fix = RULES[f.rule]
        yield {
            "ref": f"{key[:20]}-{occurrences[key]}",
            "rule": f.rule, "path": f.path, "line": f.line,
            "scope": f.scope, "detail": f.detail, "title": title, "fix": fix,
        }


def display(fmt, files, total, new):
    if fmt == "json":
        print(json.dumps({
            "files": files, "total": total, "existing": total - len(new),
            "new": len(new), "findings": new,
        }, indent=2))
    elif fmt == "local-review":
        print(json.dumps(task(new), indent=2))
    elif fmt == "packet":
        # Keep untrusted repository text and identifiers out of the handoff.
        print("Review these Python static-analysis signals. No source is attached.")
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
        noun = "file" if files == 1 else "files"
        print(f"{files} {noun} | {len(new)} new | {total - len(new)} existing")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Review a local Python import root.")
    parser.add_argument("root", type=Path)
    parser.add_argument("--format", choices=("text", "json", "packet", "local-review"), default="text")
    parser.add_argument("--validate-review", type=Path, help="check a local review without waiving findings")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--baseline", type=Path, help="report only additional findings")
    mode.add_argument("--write-baseline", type=Path, help="create a new local baseline and exit")
    args = parser.parse_args(argv)
    if args.validate_review and args.write_baseline:
        parser.error("--validate-review cannot create a baseline")
    try:
        known = baseline(args.baseline)
        files, findings = scan(args.root)
        if args.write_baseline:
            hashes = sorted(f.fingerprint for f in findings)
            with args.write_baseline.open("x", encoding="utf-8") as out:
                json.dump({"version": 1, "fingerprints": hashes}, out, indent=2)
                out.write("\n")
            print(f"Baseline created for {len(hashes)} findings in {files} files.")
            return 0
        new = list(compare(findings, known))
        if args.validate_review:
            validate(args.validate_review, new)
            print(f"Review structure valid for {len(new)} findings. Gate unchanged.", file=sys.stderr)
        display(args.format, files, len(findings), new)
        return int(bool(new))
    except (ValueError, OSError, RecursionError) as exc:
        print(f"Cannot complete review: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
