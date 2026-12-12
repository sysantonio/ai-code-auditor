"""Offline adapters for operator-supplied OSV and Semgrep JSON evidence.

Importing a report is not equivalent to running or independently verifying its scanner.
No external process, network request, plugin or target code is invoked here.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import tomllib

from .io import decode_json
from .analyzers import PROVIDERS, import_report
from .scan import read_regular

LIMIT = 8 * 1024 * 1024
MAX_PACKAGES = 20_000
MAX_SIGNALS = 20_000
IDENT = re.compile(r"[A-Za-z0-9@][A-Za-z0-9._:/+@-]{0,255}\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+~-]{0,255}\Z")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def string(value, pattern, message):
    require(isinstance(value, str) and pattern.fullmatch(value), message)
    return value


def package(ecosystem, name, version):
    require(ecosystem in ("Packagist", "crates.io", "npm"), "unsupported package ecosystem")
    return (ecosystem, string(name, IDENT, "invalid package name"),
            string(version, VERSION, "invalid or nonexact package version"))


def inventory(path):
    raw = read_regular(path, LIMIT)
    name = path.name
    packages = set()
    if name == "composer.lock":
        doc = decode_json(raw)
        require(isinstance(doc, dict) and isinstance(doc.get("packages"), list), "invalid Composer lockfile")
        for key in ("packages", "packages-dev"):
            rows = doc.get(key, [])
            require(isinstance(rows, list) and len(rows) <= MAX_PACKAGES, "invalid Composer packages")
            for row in rows:
                require(isinstance(row, dict), "invalid Composer package")
                v = row.get("version")
                require(isinstance(v, str) and re.fullmatch(r"v?\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9.-]+)?", v),
                        "Composer development or nonexact version is not supported")
                packages.add(package("Packagist", row.get("name"), v.removeprefix("v")))
    elif name == "Cargo.lock":
        doc = tomllib.loads(raw.decode("utf-8"))
        rows = doc.get("package")
        require(isinstance(rows, list) and len(rows) <= MAX_PACKAGES, "invalid Cargo lockfile")
        for row in rows:
            require(isinstance(row, dict), "invalid Cargo package")
            source = row.get("source")
            if source is None:
                continue  # Local workspace packages are not registry dependencies.
            require(source in ("registry+https://github.com/rust-lang/crates.io-index",
                               "sparse+https://index.crates.io/"),
                    "non-crates.io Cargo source requires separate review")
            packages.add(package("crates.io", row.get("name"), row.get("version")))
    elif name == "package-lock.json":
        doc = decode_json(raw)
        require(isinstance(doc, dict) and doc.get("lockfileVersion") in (2, 3)
                and isinstance(doc.get("packages"), dict), "npm lockfile v2/v3 packages required")
        require(len(doc["packages"]) <= MAX_PACKAGES + 1, "too many npm packages")
        for location, row in doc["packages"].items():
            if location == "":
                continue
            require(isinstance(row, dict) and not row.get("link") and "node_modules/" in location,
                    "npm workspaces/links require separate inventory")
            key = location.rsplit("node_modules/", 1)[-1]
            require(not row.get("name") or row["name"] == key, "npm aliases require separate inventory")
            version = row.get("version")
            require(isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?", version),
                    "npm dependency has a nonexact version")
            packages.add(package("npm", key, version))
    else:
        raise ValueError("supported lockfiles: composer.lock, Cargo.lock, package-lock.json")
    require(len(packages) <= MAX_PACKAGES, "too many unique packages")
    return {"lockfile": name, "sha256": sha256(raw).hexdigest(),
            "packages": packages}


def osv(report, expected):
    require(isinstance(report, dict) and isinstance(report.get("results"), list)
            and isinstance(report.get("errors", []), list) and not report.get("errors"),
            "invalid or incomplete OSV report")
    sources = report["results"]
    require(len(sources) == 1, "provide one OSV lockfile report with all packages")
    source = sources[0]
    require(isinstance(source, dict) and isinstance(source.get("source"), dict)
            and source["source"].get("type") == "lockfile", "OSV lockfile source required")
    source_path = source["source"].get("path")
    require(isinstance(source_path, str) and source_path.replace("\\", "/").rsplit("/", 1)[-1] == expected["lockfile"],
            "OSV lockfile name does not match")
    rows = source.get("packages")
    require(isinstance(rows, list) and len(rows) <= MAX_PACKAGES, "invalid OSV package list")
    observed, signals = set(), set()
    for row in rows:
        require(isinstance(row, dict) and isinstance(row.get("package"), dict), "invalid OSV package")
        p = row["package"]
        version = p.get("version")
        if p.get("ecosystem") == "Packagist" and isinstance(version, str):
            version = version.removeprefix("v")
        key = package(p.get("ecosystem"), p.get("name"), version)
        require(key in expected["packages"], "OSV report contains a package absent from the lockfile")
        observed.add(key)
        vulns = row.get("vulnerabilities", [])
        require(isinstance(vulns, list) and len(vulns) <= MAX_SIGNALS, "invalid OSV advisory list")
        for v in vulns:
            require(isinstance(v, dict), "invalid OSV advisory")
            advisory = string(v.get("id"), IDENT, "invalid advisory identifier")
            signals.add((*key, advisory))
            require(len(signals) <= MAX_SIGNALS, "too many OSV advisory records")
    missing = expected["packages"] - observed
    return {"provider": "osv", "lockfile": expected["lockfile"], "lockSha256": expected["sha256"],
            "expectedPackages": len(expected["packages"]), "reportedPackages": len(observed),
            "missingPackages": len(missing), "status": "INCOMPLETE" if missing else
            "FINDINGS" if signals else "NO_REPORTED_FINDINGS",
            "signals": [{"ecosystem": e, "package": n, "version": v, "advisory": a}
                        for e, n, v, a in sorted(signals)]}


def semgrep(report):
    require(isinstance(report, dict) and isinstance(report.get("results"), list)
            and isinstance(report.get("errors"), list) and isinstance(report.get("paths"), dict),
            "invalid Semgrep report")
    paths = report["paths"]
    scanned = paths.get("scanned")
    require(isinstance(scanned, list) and len(scanned) <= MAX_PACKAGES
            and all(isinstance(p, str) for p in scanned), "Semgrep coverage list required")
    skipped = paths.get("skipped", [])
    require(isinstance(skipped, list), "invalid Semgrep skipped coverage")
    rows = report["results"]
    require(len(rows) <= MAX_SIGNALS, "too many Semgrep signals")
    scanned_set = set(scanned)
    signals = []
    for row in rows:
        require(isinstance(row, dict) and isinstance(row.get("extra"), dict)
                and isinstance(row.get("start"), dict), "invalid Semgrep signal")
        check = string(row.get("check_id"), IDENT, "invalid Semgrep rule")
        level = row["extra"].get("severity")
        require(level in ("INFO", "WARNING", "ERROR", "LOW", "MEDIUM", "HIGH", "CRITICAL"),
                "unknown Semgrep severity")
        line = row["start"].get("line")
        require(type(line) is int and line > 0, "invalid Semgrep location")
        path = row.get("path")
        require(isinstance(path, str) and path in scanned_set, "Semgrep result outside reported scan coverage")
        # No source paths, messages, metavariables or scanner-supplied fixes are copied.
        signals.append({"rule": check, "severity": level, "line": line,
                        "fileRef": sha256(path.encode("utf-8")).hexdigest()})
    incomplete = bool(report["errors"] or skipped or not scanned)
    return {"provider": "semgrep", "scannedFiles": len(set(scanned)), "errors": len(report["errors"]),
            "reportedSkipped": len(skipped), "status": "INCOMPLETE" if incomplete else
            "FINDINGS" if signals else "NO_REPORTED_FINDINGS", "signals": signals}


def main(argv=None):
    cli = argparse.ArgumentParser(description="Import local scanner evidence without running scanners.")
    cli.add_argument("--lock", type=Path)
    cli.add_argument("--osv", type=Path)
    cli.add_argument("--semgrep", type=Path)
    for provider in PROVIDERS:
        cli.add_argument("--" + provider, type=Path)
    args = cli.parse_args(argv)
    try:
        require(args.lock or args.semgrep or any(getattr(args, p) for p in PROVIDERS), "supply a lockfile or analyzer report")
        require(not args.osv or args.lock, "OSV report requires its matching lockfile")
        providers = []
        if args.lock:
            expected = inventory(args.lock)
            if args.osv:
                raw = read_regular(args.osv, LIMIT)
                providers.append(dict(osv(decode_json(raw), expected), reportSha256=sha256(raw).hexdigest()))
            else:
                providers.append({"provider": "inventory", "lockfile": expected["lockfile"],
                                  "lockSha256": expected["sha256"], "expectedPackages": len(expected["packages"]),
                                  "status": "INCOMPLETE", "signals": []})
        if args.semgrep:
            raw = read_regular(args.semgrep, LIMIT)
            providers.append(dict(semgrep(decode_json(raw)), reportSha256=sha256(raw).hexdigest()))
        for provider in PROVIDERS:
            path = getattr(args, provider)
            if path:
                providers.append(import_report(provider, read_regular(path, LIMIT)))
        signals = sum(len(p["signals"]) for p in providers)
        incomplete = any(p["status"] == "INCOMPLETE" for p in providers)
        verdict = "INCOMPLETE" if incomplete else "BLOCK" if signals else "REVIEW"
        print(json.dumps({"schemaVersion": 1, "verdict": verdict, "signals": signals,
                          "provenanceVerified": False, "providers": providers}, indent=2))
        return 2 if incomplete else 1 if signals else 0
    except (ValueError, OSError, RecursionError, TypeError) as exc:
        print("Evidence incomplete: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
