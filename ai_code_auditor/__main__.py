"""CLI: local scans, immutable Git comparisons and reviewer handoffs."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

from . import __version__
from .architecture import policy
from .git_source import audit_git, read_architecture_policy
from .io import read_json
from .native import LANGUAGES
from .report import compare, display
from .review import agreement, validate
from .scan import audit_local, MAX_FINDINGS


def language_selection(value):
    languages = LANGUAGES if value == "all" else tuple(value.split(","))
    if not languages or len(set(languages)) != len(languages) or any(
        item not in LANGUAGES for item in languages
    ):
        raise ValueError("choose all or comma-separated: " + ", ".join(LANGUAGES))
    return tuple(sorted(languages))


def baseline(path, languages=("python",)):
    if path is None:
        return Counter()
    data = read_json(path)
    if not isinstance(data, dict):
        raise ValueError("expected baseline object")
    if type(data.get("version")) is not int:
        raise ValueError("invalid baseline version")
    if data["version"] == 1:
        if set(data) != {"version", "fingerprints"} or languages != ("python",):
            raise ValueError("legacy baseline supports Python-only scans")
    elif data["version"] == 2:
        if (set(data) != {"version", "languages", "toolVersion", "fingerprints"}
            or data["languages"] != list(languages) or data["toolVersion"] != __version__):
            raise ValueError("baseline selection or tool version changed; review and regenerate")
    else:
        raise ValueError("unsupported baseline version")
    hashes = data.get("fingerprints")
    if not isinstance(hashes, list) or len(hashes) > MAX_FINDINGS or not all(
        isinstance(key, str) and re.fullmatch("[0-9a-f]{64}", key) for key in hashes
    ):
        raise ValueError("invalid baseline fingerprints")
    return Counter(hashes)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Review local source without executing it.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--languages", default="python", help="python (default), all, or comma-separated language IDs")
    parser.add_argument("--format", choices=("text", "json", "sarif", "packet", "local-review"), default="text")
    parser.add_argument("--fail-on", choices=("all", "high"), default="all",
                        help="block all new signals (default), or only high investigation priority")
    architecture = parser.add_mutually_exclusive_group()
    architecture.add_argument("--architecture", type=Path, help="trusted operator-owned layer policy (local file)")
    architecture.add_argument("--architecture-base", help="repository-relative architecture policy from exact trusted base commit")
    parser.add_argument("--validate-review", action="append", type=Path, help="validate 1–8 responses without waiving findings")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--baseline", type=Path, help="report additional findings")
    mode.add_argument("--write-baseline", type=Path, help="create a new local baseline and exit")
    mode.add_argument("--git-base", help="full base commit SHA (compare committed blobs)")
    parser.add_argument("--git-head", help="full candidate commit SHA")
    args = parser.parse_args(argv)
    if bool(args.git_base) != bool(args.git_head):
        parser.error("--git-base and --git-head must be supplied together")
    if args.validate_review and args.write_baseline:
        parser.error("--validate-review cannot create a baseline")
    try:
        languages = language_selection(args.languages)
        if args.architecture_base and not args.git_base:
            raise ValueError("--architecture-base requires both Git revisions")
        boundaries = (read_architecture_policy(args.root, args.git_base, args.architecture_base)
                      if args.architecture_base else policy(read_json(args.architecture, 64 * 1024))
                      if args.architecture else ())
        if any(row["language"] not in languages for row in boundaries):
            raise ValueError("architecture policy requires its selected languages")
        if boundaries and (args.baseline or args.write_baseline):
            raise ValueError("use exact Git comparison or a full scan with architecture policies")
        base_report = None
        if args.git_base:
            base_report = audit_git(args.root, args.git_base, languages, allow_empty=True, boundaries=boundaries)
            result = audit_git(args.root, args.git_head, languages, boundaries=boundaries)
            known = Counter(f.fingerprint for f in base_report.findings)
        else:
            known = baseline(args.baseline, languages)
            result = audit_local(args.root, languages, boundaries=boundaries)
        findings = result.findings
        if args.write_baseline:
            hashes = sorted(f.fingerprint for f in findings)
            with args.write_baseline.open("x", encoding="utf-8") as out:
                json.dump({"version": 2, "toolVersion": __version__,
                           "languages": list(languages), "fingerprints": hashes}, out, indent=2)
                out.write("\n")
            print(f"Baseline created for {len(hashes)} findings in {result.files} files.")
            return 0
        new = list(compare(findings, known, args.fail_on))
        blocking = sum(f["blocking"] for f in new)
        report = {
            "schemaVersion": 1, "toolVersion": __version__,
            "base": args.git_base, "head": args.git_head,
            "files": result.files, "coverage": result.coverage,
            "bytes": result.bytes, "nodes": result.nodes,
            "architectureBoundaries": len(boundaries),
            "total": len(findings), "existing": len(findings) - len(new),
            "new": len(new), "blocking": blocking, "failOn": args.fail_on,
            "verdict": "BLOCK" if blocking else "PASS",
            "findings": new,
        }
        if base_report is not None:
            report["baseCoverage"] = base_report.coverage
        if args.validate_review:
            if len(args.validate_review) > 8:
                raise ValueError("at most eight reviewer responses")
            responses = [validate(path, new) for path in args.validate_review]
            report["reviewAgreement"] = agreement(responses)
            print(f"Review structure valid for {len(new)} findings. Gate unchanged.", file=sys.stderr)
        display(args.format, report)
        return int(bool(blocking))
    except (ValueError, OSError, RecursionError) as exc:
        # Keep JSON/SARIF stdout empty on incomplete analysis.
        print(f"Cannot complete review: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
