"""Private, local-first history of projected audit evidence."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import unicodedata

from . import __version__
from .checks import RULES, PRIORITY
from .exceptions import ID, HASH, digest, safe_text
from .native import LANGUAGES
from .io import decode_json, read_json
from .scan import read_regular

SHA = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
LIMIT = 32 * 1024 * 1024
MAX_RUNS = 100_000
PROVIDERS = {"inventory", "osv", "semgrep", "phpstan", "psalm", "ruff", "eslint", "clippy"}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def integer(n, maximum=20_000):
    return type(n) is int and 0 <= n <= maximum


def match(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def counts(raw, allowed, maximum=20_000):
    need(isinstance(raw, dict) and set(raw) <= set(allowed)
         and all(integer(v, maximum) for v in raw.values()), "invalid count summary")
    return dict(sorted(raw.items()))


def project(report, commit):
    need(isinstance(report, dict) and type(report.get("schemaVersion")) is int
         and report["schemaVersion"] == 1 and report.get("toolVersion") == __version__,
         "use an audit report from the installed v0.4 version")
    need(match(commit, SHA), "invalid commit SHA")
    mode = report.get("scanMode")
    need(mode in ("full", "baseline", "git"), "invalid scan mode")
    if mode == "git":
        need(report.get("head") == commit and match(report.get("base"), SHA), "commit mismatch")
    else:
        need(report.get("head") is None and report.get("base") is None, "invalid local revision metadata")
    coverage = counts(report.get("coverage"), LANGUAGES, 4096)
    files = report.get("files")
    need(integer(files, 4096) and files > 0 and sum(coverage.values()) == files, "inconsistent file coverage")
    rules = counts(report.get("ruleTotals"), RULES)
    total, new, existing = (report.get(k) for k in ("total", "new", "existing"))
    need(all(integer(n) for n in (total, new, existing)) and total == sum(rules.values())
         and total == new + existing and (mode != "full" or existing == 0), "inconsistent finding totals")
    fail_on = report.get("failOn")
    need(fail_on in ("all", "high") and match(report.get("policyDigest"), HASH), "invalid policy metadata")
    findings, exceptions = report.get("findings"), report.get("exceptions")
    need(isinstance(findings, list) and len(findings) == new and isinstance(exceptions, list)
         and len(exceptions) <= 500, "invalid finding or exception lists")
    states, active, seen_keys = {}, {}, set()
    for row in exceptions:
        need(isinstance(row, dict) and match(row.get("id"), ID) and match(row.get("fingerprint"), HASH)
             and row["id"] not in states and row["fingerprint"] not in seen_keys
             and row.get("state") in ("active", "expired", "ambiguous", "unused")
             and integer(row.get("occurrences")), "invalid exception status")
        state, n = row["state"], row["occurrences"]
        need((state == "unused" and n == 0) or (state in ("active", "expired") and n == 1)
             or (state == "ambiguous" and n > 1), "inconsistent exception status")
        states[row["id"]] = state
        seen_keys.add(row["fingerprint"])
        if state == "active":
            active[row["fingerprint"]] = row["id"]
    refs, new_rules, used_waivers = set(), Counter(), set()
    blocking = waived = 0
    for f in findings:
        need(isinstance(f, dict) and f.get("rule") in RULES and match(f.get("fingerprint"), HASH)
             and isinstance(f.get("ref"), str) and re.fullmatch(r"[0-9a-f]{20}-[1-9]\d{0,5}", f["ref"])
             and f["ref"].startswith(f["fingerprint"][:20] + "-") and f["ref"] not in refs
             and f.get("priority") == PRIORITY[f["rule"]] and type(f.get("blocking")) is bool,
             "invalid new finding")
        refs.add(f["ref"])
        new_rules[f["rule"]] += 1
        if "exception" in f:
            need(f["fingerprint"] in active and active[f["fingerprint"]] == f["exception"] and f["fingerprint"] not in used_waivers
                 and not f["blocking"], "invalid waiver")
            used_waivers.add(f["fingerprint"])
            waived += 1
        else:
            need(f["fingerprint"] not in active and f["blocking"] == (fail_on == "all" or f["priority"] == "high"),
                 "finding gate contradicts policy")
        blocking += int(f["blocking"])
    need(all(n <= rules.get(r, 0) for r, n in new_rules.items()), "new rules exceed total rules")
    policy_blocking = sum(v in ("expired", "ambiguous") for v in states.values())
    verdict = "BLOCK" if blocking or policy_blocking else "PASS"
    need(type(report.get("blocking")) is int and report["blocking"] == blocking
         and type(report.get("policyBlocking")) is int and report["policyBlocking"] == policy_blocking
         and type(report.get("waived")) is int and report["waived"] == waived
         and report.get("verdict") == verdict, "contradictory gate evidence")
    reviewers = None
    if "reviewAgreement" in report:
        a = report["reviewAgreement"]
        need(isinstance(a, dict) and integer(a.get("responses"), 8) and a["responses"] >= 1
             and integer(a.get("agreements")) and isinstance(a.get("disagreements"), list)
             and all(isinstance(x, str) and x in refs for x in a["disagreements"])
             and len(set(a["disagreements"])) == len(a["disagreements"])
             and a["agreements"] + len(a["disagreements"]) == new, "invalid review agreement")
        reviewers = {"responses": a["responses"], "agreements": a["agreements"],
                     "disagreements": len(a["disagreements"])}
    metrics = report.get("metrics", {})
    allowed_metrics = {"functions", "branches", "maxBranches", "modules", "localEdges", "representativeCycles", "maxFanOut", "duplicateGroups"}
    need(isinstance(metrics, dict) and set(metrics) == {"python"} and
         isinstance(metrics["python"], dict) and set(metrics["python"]) == allowed_metrics
         and all(integer(v, 2_000_000) for v in metrics["python"].values()), "invalid maintainability metrics")
    return {"toolVersion": __version__, "commit": commit, "base": report.get("base"),
            "metrics": metrics,
            "scanMode": mode, "revisionEvidence": "committed" if mode == "git" else "operator-attested",
            "policyDigest": report["policyDigest"], "failOn": fail_on, "coverage": coverage,
            "files": files, "total": total, "new": new, "existing": existing,
            "blocking": blocking, "policyBlocking": policy_blocking, "waived": waived,
            "highPriority": sum(n for rule, n in rules.items() if PRIORITY[rule] == "high"),
            "verdict": verdict, "ruleTotals": rules, "newByRule": dict(sorted(new_rules.items())),
            "exceptionStates": dict(sorted(Counter(states.values()).items())), "reviewers": reviewers}


def external_summary(report):
    if report is None:
        return None
    need(isinstance(report, dict) and report.get("schemaVersion") == 1
         and report.get("provenanceVerified") is False and isinstance(report.get("providers"), list)
         and 1 <= len(report["providers"]) <= len(PROVIDERS), "invalid external evidence")
    seen, rows, signals = set(), [], 0
    for row in report["providers"]:
        need(isinstance(row, dict) and isinstance(row.get("provider"), str)
             and row["provider"] in PROVIDERS and row["provider"] not in seen
             and isinstance(row.get("signals"), list) and len(row["signals"]) <= 20_000
             and row.get("status") in ("INCOMPLETE", "FINDINGS", "NO_REPORTED_FINDINGS"),
             "invalid provider summary")
        provider, n, status = row["provider"], len(row["signals"]), row["status"]
        need(status == "INCOMPLETE" or status == ("FINDINGS" if n else "NO_REPORTED_FINDINGS"),
             "inconsistent external evidence")
        seen.add(provider)
        signals += n
        rows.append({"provider": provider, "signals": n, "status": status})
    verdict = "INCOMPLETE" if any(r["status"] == "INCOMPLETE" for r in rows) else "BLOCK" if signals else "REVIEW"
    need(type(report.get("signals")) is int and report["signals"] == signals
         and report.get("verdict") == verdict, "inconsistent external verdict")
    return {"verdict": verdict, "signals": signals, "providers": sorted(rows, key=lambda r: r["provider"]),
            "provenanceVerified": False}


def private_path(path):
    path = Path(path).absolute()
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    need(path.parent.is_dir() and not path.parent.is_symlink(), "database directory must be regular")
    if os.name != "nt":
        need(path.parent.stat().st_mode & 0o077 == 0, "use an owner-only database directory (0700)")
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
    except FileExistsError:
        pass
    need(path.is_file() and not path.is_symlink(), "database must be a regular file")
    if os.name != "nt":
        need(path.stat().st_mode & 0o077 == 0, "use an owner-only database file (0600)")
    return path


class Store:
    def __init__(self, path):
        self.path = private_path(path)
        self.db = sqlite3.connect(self.path, timeout=5)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute("PRAGMA foreign_keys=ON")
            version = self.db.execute("PRAGMA user_version").fetchone()[0]
            need(version in (0, 1), "unsupported workspace database")
            if version == 0:
                self.db.executescript("""
                    BEGIN IMMEDIATE;
                    CREATE TABLE IF NOT EXISTS projects (
                      id TEXT PRIMARY KEY, name TEXT NOT NULL, scope TEXT NOT NULL);
                    CREATE TABLE IF NOT EXISTS audits (
                      id INTEGER PRIMARY KEY, project TEXT NOT NULL REFERENCES projects(id),
                      commit_sha TEXT NOT NULL, run TEXT NOT NULL, recorded TEXT NOT NULL,
                      digest TEXT NOT NULL, body TEXT NOT NULL,
                      UNIQUE(project,commit_sha,run));
                    CREATE INDEX IF NOT EXISTS audits_recent ON audits(project,id DESC);
                    PRAGMA user_version=1;
                    COMMIT;
                """)
            self.db.execute("PRAGMA journal_mode=WAL")
        except Exception:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def register(self, project_id, name, scope):
        need(match(project_id, ID) and safe_text(name, 100) and safe_text(scope, 200),
             "invalid project label, name or scope")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            existing = self.db.execute("SELECT name,scope FROM projects WHERE id=?", (project_id,)).fetchone()
            if existing:
                need(tuple(existing) == (name, scope), "project exists with different scope/name")
            else:
                need(self.db.execute("SELECT count(*) FROM projects").fetchone()[0] < 200, "project limit reached")
                self.db.execute("INSERT INTO projects VALUES (?,?,?)", (project_id, name, scope))
        return {"project": project_id, "name": name, "scope": scope}

    def import_report(self, project_id, commit, run, raw, external=None):
        need(match(project_id, ID) and match(run, ID) and isinstance(raw, bytes) and len(raw) <= LIMIT,
             "invalid project, run or report size")
        result = project(decode_json(raw), commit)
        result["external"] = external_summary(external)
        result["reportSha256"] = sha256(raw).hexdigest()
        body = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        key = digest(result)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            need(self.db.execute("SELECT id FROM projects WHERE id=?", (project_id,)).fetchone() is not None,
                 "register the project first")
            existing = self.db.execute("SELECT id,digest,recorded FROM audits WHERE project=? AND commit_sha=? AND run=?",
                                       (project_id, commit, run)).fetchone()
            if existing:
                need(existing["digest"] == key, "conflicting evidence for immutable run")
                return {"id": existing["id"], "recorded": existing["recorded"], "replayed": True, **result}
            need(self.db.execute("SELECT count(*) FROM audits").fetchone()[0] < MAX_RUNS, "workspace run limit reached")
            recorded = datetime.now(timezone.utc).isoformat()
            row = self.db.execute("INSERT INTO audits(project,commit_sha,run,recorded,digest,body) VALUES (?,?,?,?,?,?)",
                                  (project_id, commit, run, recorded, key, body))
            return {"id": row.lastrowid, "recorded": recorded, "replayed": False, **result}

    def projects(self):
        return [dict(row) for row in self.db.execute("""
          SELECT p.id,p.name,p.scope,(SELECT count(*) FROM audits a WHERE a.project=p.id) AS runs
          FROM projects p ORDER BY p.id LIMIT 200
        """)]

    def history(self, project_id, limit=50, before=2**63-1):
        need(match(project_id, ID) and type(limit) is int and 1 <= limit <= 100
             and type(before) is int and 0 < before <= 2**63-1, "invalid history selection")
        need(self.db.execute("SELECT id FROM projects WHERE id=?", (project_id,)).fetchone() is not None,
             "unknown project")
        return [{"id": r["id"], "recorded": r["recorded"], "run": r["run"], **json.loads(r["body"])}
                for r in self.db.execute("SELECT id,recorded,run,body FROM audits WHERE project=? AND id<? ORDER BY id DESC LIMIT ?",
                                         (project_id, before, limit))]


def main(argv=None):
    cli = argparse.ArgumentParser(description="Private local audit workspace")
    cli.add_argument("--db", type=Path, default=Path.home()/".ai-code-auditor"/"workspace.sqlite")
    sub = cli.add_subparsers(dest="command", required=True)
    register = sub.add_parser("register")
    register.add_argument("--project", required=True)
    register.add_argument("--name", required=True)
    register.add_argument("--scope", required=True, help="attested comparable source scope")
    ingest = sub.add_parser("import")
    ingest.add_argument("--project", required=True)
    ingest.add_argument("--commit", required=True)
    ingest.add_argument("--run", required=True)
    ingest.add_argument("--report", type=Path, required=True)
    ingest.add_argument("--external", type=Path, help="aca-evidence JSON from the same authorized capture")
    listing = sub.add_parser("list")
    listing.add_argument("--project")
    serve = sub.add_parser("serve")
    serve.add_argument("--port", type=int, default=8755)
    export = sub.add_parser("export")
    export.add_argument("--project", required=True)
    export.add_argument("--output", type=Path, required=True)
    export.add_argument("--format",choices=("html","pdf"),default="html")
    args = cli.parse_args(argv)
    store = None
    try:
        store = Store(args.db)
        if args.command == "register":
            result = store.register(args.project, args.name, args.scope)
        elif args.command == "import":
            result = store.import_report(args.project, args.commit, args.run, read_regular(args.report, LIMIT),
                                         read_json(args.external, LIMIT) if args.external else None)
        elif args.command == "list":
            result = store.history(args.project) if args.project else store.projects()
        elif args.command == "export":
            if args.format=="pdf":
                from .pdf_report import render_pdf
                content=render_pdf(store,args.project)
            else:
                from .workspace_web import render
                content=render(store,args.project,standalone=True).encode("utf-8")
            fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
            result = {"exported": True}
        else:
            from .workspace_web import serve_local
            serve_local(store, args.port, os.environ.get("ACA_WORKSPACE_TOKEN", ""))
            return 0
        print(json.dumps(result, indent=2))
        return 0
    except (ValueError, OSError, sqlite3.Error, RecursionError, TypeError) as exc:
        print("Workspace incomplete: " + str(exc), file=sys.stderr)
        return 2
    finally:
        if store:
            store.close()


if __name__ == "__main__":
    sys.exit(main())
