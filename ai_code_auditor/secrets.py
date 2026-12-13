"""Opt-in Gitleaks review on bounded, exact committed text.

The supplied local executable is trusted by the operator and pinned by SHA256.
Staging ignores repository scanner config and suppressions. Raw reports are
temporary private data: never printed, persisted as artifacts, or returned.
"""
import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile

from .git_source import committed_sources, SHA
from .io import decode_json
from .scan import read_regular
from .security import selected

HASH = re.compile(r"[a-f0-9]{64}\Z")
RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
MAX_REPORT = 16 * 1024 * 1024
MAX_BINARY = 128 * 1024 * 1024
LEAK_EXIT = 23


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify_binary(path, expected):
    require(isinstance(expected, str) and HASH.fullmatch(expected), "exact binary SHA256 required")
    require(path.is_absolute() and not path.is_symlink() and path.is_file(), "absolute regular executable required")
    require(path.stat().st_size <= MAX_BINARY, "binary exceeds limit")
    digest = sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    require(digest.hexdigest() == expected, "executable digest mismatch")


def stage(root, commit, dest):
    _, _, sources = committed_sources(root, commit, (), selector=selected)
    files = set()
    total = 0
    for name, raw in sources:
        rel = PurePosixPath(name)
        # Do not let target-controlled allowlists/configuration enter the scanner.
        if any(part.lower() in {".gitleaks.toml", ".gitleaksignore", "gitleaks.toml"} for part in rel.parts):
            continue
        require("\\" not in name and ":" not in name and all(
            part not in ("", ".", "..") and not part.endswith((".", " "))
            and not re.fullmatch(r"(?i)(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", part)
            for part in rel.parts), "unsafe staging path")
        try:
            decoded = raw.decode("utf-8-sig")
            require("\0" not in decoded, "selected binary text unsupported")
        except UnicodeError as exc:
            raise ValueError("unreadable selected text") from exc
        target = dest.joinpath(*rel.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        files.add(name)
        total += len(raw)
    require(files, "no selected committed text")
    return files, total


def project(doc, source, files, status, commit, expected):
    require(isinstance(doc, list) and len(doc) <= 20_000, "invalid Gitleaks report")
    require((status == LEAK_EXIT and bool(doc)) or (status == 0 and not doc), "scanner status disagrees")
    rows = []
    for row in doc:
        require(isinstance(row, dict), "invalid finding")
        rule, file, line = row.get("RuleID"), row.get("File"), row.get("StartLine")
        require(isinstance(rule, str) and RULE.fullmatch(rule) and isinstance(file, str)
                and type(line) is int and 1 <= line <= 10_000_000, "invalid finding location")
        path = Path(file)
        if not path.is_absolute():
            path = source / path
        require(path.resolve().is_relative_to(source.resolve()), "unexpected finding path")
        name = path.resolve().relative_to(source.resolve()).as_posix()
        require(name in files, "finding outside selected scope")
        rows.append({"rule": rule, "fileRef": sha256(name.encode("utf-8")).hexdigest(), "line": line})
    return {"schemaVersion": 1, "kind": "aca-gitleaks", "commit": commit,
            "binarySha256": expected, "selectedFiles": len(files), "signals": len(rows),
            "ruleTotals": dict(sorted(Counter(f["rule"] for f in rows).items())),
            "findings": rows, "verdict": "BLOCK" if rows else "REVIEW",
            "provenanceVerified": False, "scope": "selected committed text; scanner coverage not independently attested"}


def execute(root, commit, executable, expected):
    require(isinstance(commit, str) and SHA.fullmatch(commit), "exact revision required")
    verify_binary(executable, expected)
    with tempfile.TemporaryDirectory(prefix="aca-secrets-") as tmp:
        base = Path(tmp).resolve()
        source = base / "source"
        source.mkdir(mode=0o700)
        files, total = stage(root, commit, source)
        config = base / "review.toml"
        config.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
        ignore = base / "review.ignore"
        ignore.write_text("", encoding="utf-8")
        report = base / "private-report.json"
        # stdout/stderr can contain tool errors or paths even with redaction.
        # Discard both. Do not copy environment-provided Gitleaks configuration.
        # No inherited credentials, tokens, proxy or provider configuration.
        env = {k: os.environ[k] for k in ("PATH","SYSTEMROOT","WINDIR","LANG","LC_ALL") if k in os.environ}
        env.update(HOME=str(base), XDG_CONFIG_HOME=str(base), TMPDIR=str(base), TEMP=str(base), TMP=str(base))
        command = [str(executable), "dir", str(source), "--config", str(config),
                   "--gitleaks-ignore-path", str(ignore), "--ignore-gitleaks-allow",
                   "--redact=100", "--no-banner", "--no-color", "--exit-code", str(LEAK_EXIT),
                   "--timeout", "60", "--max-archive-depth", "0",
                   "--report-format", "json", "--report-path", str(report)]
        proc = subprocess.run(command, cwd=base, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=75, check=False)
        require(proc.returncode in (0, LEAK_EXIT), "scanner did not complete")
        raw = read_regular(report, MAX_REPORT)
        result = project(decode_json(raw), source, files, proc.returncode, commit, expected)
        result["stagedBytes"] = total
        return result


def main(argv=None):
    cli = argparse.ArgumentParser(description="Review selected committed text with an approved local Gitleaks executable")
    cli.add_argument("root", type=Path)
    cli.add_argument("--commit", required=True)
    cli.add_argument("--gitleaks", type=Path, required=True)
    cli.add_argument("--binary-sha256", required=True)
    args = cli.parse_args(argv)
    try:
        report = execute(args.root, args.commit, args.gitleaks, args.binary_sha256)
        print(json.dumps(report, indent=2))
        return 1 if report["verdict"] == "BLOCK" else 0
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError, TypeError):
        print("Secret review incomplete; verify binary, revision, scanner compatibility and bounds.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
