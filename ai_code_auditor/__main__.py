"""CLI: local scans, immutable Git comparisons and reviewer handoffs."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys
import sqlite3

from . import __version__
from .architecture import policy
from .git_source import audit_git, read_architecture_policy, read_policy_blob
from .exceptions import policy as exception_policy, apply as apply_exceptions, digest, ID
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
    parser.add_argument("--cache", type=Path, help="optional private Python incremental cache DB")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--languages", default="python", help="python (default), all, or comma-separated language IDs")
    parser.add_argument("--format", choices=("text", "json", "sarif", "packet", "local-review"), default="text")
    parser.add_argument("--fail-on", choices=("all", "high"), default="all",
                        help="block all new signals (default), or only high investigation priority")
    architecture = parser.add_mutually_exclusive_group()
    architecture.add_argument("--architecture", type=Path, help="trusted operator-owned layer policy (local file)")
    architecture.add_argument("--architecture-base", help="repository-relative architecture policy from exact trusted base commit")
    exceptions = parser.add_mutually_exclusive_group()
    exceptions.add_argument("--exceptions", type=Path, help="operator-owned exceptions file")
    exceptions.add_argument("--exceptions-base", help="repository-relative exceptions file in trusted base")
    reviewers = parser.add_mutually_exclusive_group()
    reviewers.add_argument("--validate-review", action="append", type=Path, help="validate 1–8 responses without waiving findings")
    reviewers.add_argument("--reviewer", action="append", help="label=answers.json (operator-attested identity)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--baseline", type=Path, help="report additional findings")
    mode.add_argument("--write-baseline", type=Path, help="create a new local baseline and exit")
    mode.add_argument("--git-base", help="full base commit SHA (compare committed blobs)")
    parser.add_argument("--git-head", help="full candidate commit SHA")
    args = parser.parse_args(argv)
    if bool(args.git_base) != bool(args.git_head):
        parser.error("--git-base and --git-head must be supplied together")
    if (args.validate_review or args.reviewer) and args.write_baseline:
        parser.error("--validate-review cannot create a baseline")
    cache = None
    try:
        languages = language_selection(args.languages)
        if args.cache:
            from .cache import Cache
            cache = Cache(args.cache)
        if args.exceptions_base and not args.git_base:
            raise ValueError("--exceptions-base requires both Git revisions")
        if (args.exceptions or args.exceptions_base) and args.write_baseline:
            raise ValueError("exceptions cannot create a baseline")
        waivers = (exception_policy(read_policy_blob(args.root, args.git_base, args.exceptions_base))
                   if args.exceptions_base else exception_policy(read_json(args.exceptions, 512 * 1024))
                   if args.exceptions else [])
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
            base_report = audit_git(args.root, args.git_base, languages, allow_empty=True, boundaries=boundaries, cache=cache)
            result = audit_git(args.root, args.git_head, languages, boundaries=boundaries, cache=cache)
            known = Counter(f.fingerprint for f in base_report.findings)
        else:
            known = baseline(args.baseline, languages)
            result = audit_local(args.root, languages, boundaries=boundaries, cache=cache)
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
        exception_status = apply_exceptions(findings, new, waivers)
        policy_blocking = sum(r["state"] in {"expired", "ambiguous"} for r in exception_status)
        blocking = sum(f["blocking"] for f in new)
        report = {
            "schemaVersion": 1, "toolVersion": __version__,
            "base": args.git_base, "head": args.git_head,
            "files": result.files, "coverage": result.coverage,
            "bytes": result.bytes, "nodes": result.nodes,
            "metrics": result.metrics,
            "cache": cache.stats() if cache is not None else None,
            "architectureBoundaries": len(boundaries),
            "total": len(findings), "existing": len(findings) - len(new),
            "new": len(new), "blocking": blocking, "failOn": args.fail_on,
            "verdict": "BLOCK" if blocking or policy_blocking else "PASS",
            "scanMode": "git" if args.git_base else "baseline" if args.baseline else "full",
            "ruleTotals": dict(sorted(Counter(f.rule for f in findings).items())),
            "policyDigest": digest({"architecture": boundaries, "exceptions": waivers, "failOn": args.fail_on}),
            "exceptions": exception_status,
            "policyBlocking": policy_blocking,
            "waived": sum("exception" in f for f in new),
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
        if args.reviewer:
            if len(args.reviewer) > 8:
                raise ValueError("at most eight reviewer responses")
            decisions = {}
            for entry in args.reviewer:
                label, sep, path = entry.partition("=")
                if not sep or not ID.fullmatch(label) or label in decisions or not path:
                    raise ValueError("use unique reviewer labels: label=answers.json")
                decisions[label] = validate(Path(path), new)
            report["reviewAgreement"] = agreement(list(decisions.values()))
            report["reviewMatrix"] = {
                "identityVerified": False,
                "reviewers": [{"label": label, "verdicts": dict(sorted(Counter(v[0] for v in rows.values()).items()))}
                              for label, rows in sorted(decisions.items())],
                "disagreements": [{"ref": ref, "decisions": {label: list(rows[ref])
                                   for label, rows in sorted(decisions.items())}}
                                  for ref in report["reviewAgreement"]["disagreements"]],
            }
        display(args.format, report)
        return int(bool(blocking or policy_blocking))
    except (ValueError, OSError, RecursionError, sqlite3.Error) as exc:
        # Keep JSON/SARIF stdout empty on incomplete analysis.
        print(f"Cannot complete review: {exc}", file=sys.stderr)
        return 2
    finally:
        if cache is not None:
            cache.close()


if __name__ == "__main__":
    sys.exit(main())
