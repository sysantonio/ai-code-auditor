"""Read-only, bounded security signals on exact committed text.

Never emit matched values, source excerpts, or value-derived fingerprints.
No credential verification, use, network call, or history traversal.
"""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
import sys
from .git_source import committed_sources, SHA

# Prefix shapes are candidate evidence only. Do not validate keys online.
MARKERS = {
    "CRED001": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    "CRED002": re.compile(r"\b(?:ghp_|github_pat_)[A-Za-z0-9_]{20,255}\b"),
    "CRED003": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "CRED004": re.compile(r"\b(?:sk_live_|rk_live_)[A-Za-z0-9]{16,255}\b"),
}
CONFIG = {"CONF001":"Literal debug enabled in environment configuration",
          "CONF002":"Literal wildcard CORS origin in environment configuration",
          "CONF003":"Explicit privileged container flag in YAML",
          "CONF004":"Pull-request-target workflow requires independent trust-boundary review",
          "CONF005":"Literal Docker daemon socket mount requires trust-boundary review",
          "CONF006":"Literal host network namespace setting",
          "CONF007":"Literal host PID namespace setting"}
RULES = {**{k:"Potential credential material" for k in MARKERS},**CONFIG}
TEXT_SUFFIXES={".py",".php",".js",".jsx",".ts",".tsx",".mjs",".cjs",".mts",".cts",".go",".rs",".java",
               ".json",".yaml",".yml",".toml",".ini",".conf",".sql",".sh",".ps1",".pem",".key",".xml",
               ".properties",".env",".cfg",".txt"}
SKIP={"vendor","node_modules","target","dist","build","venv",".venv","__pycache__"}
ENV=re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$")
PRIVILEGED=re.compile(r"^\s*privileged\s*:\s*true\s*(?:#.*)?$",re.I)
MAX_SIGNALS=20_000

def selected(name):
    p=PurePosixPath(name)
    if any(part in SKIP for part in p.parts):
        return False
    return (p.suffix.lower() in TEXT_SUFFIXES or p.name.startswith(".env")
            or p.name.startswith("Dockerfile") or p.name in ("docker-compose","compose"))

def redact_line(name,line,number,locations):
    p=PurePosixPath(name)
    rules={key for key,regex in MARKERS.items() if regex.search(line)}
    if p.name.startswith(".env") or p.suffix.lower()==".env":
        m=ENV.fullmatch(line)
        if m:
            key,val=m.groups()
            val=val.strip().strip("'\"")
            if key in ("APP_DEBUG","DEBUG") and val.lower() in ("true","1","yes","on"):
                rules.add("CONF001")
            if key in ("CORS_ALLOWED_ORIGINS","CORS_ORIGIN","ALLOWED_ORIGINS") and val=="*":
                rules.add("CONF002")
    if p.suffix.lower() in (".yaml",".yml"):
        if PRIVILEGED.fullmatch(line):
            rules.add("CONF003")
        if not line.lstrip().startswith("#"):
            if re.match(r"""^\s*(?:-\s*|source\s*:\s*|target\s*:\s*)['"]?/var/run/docker\.sock(?:['":\s]|$)""",line):
                rules.add("CONF005")
            if re.fullmatch(r"""[\s-]*network_mode\s*:\s*['"]?host['"]?\s*(?:#.*)?""",line,re.I):
                rules.add("CONF006")
            if re.fullmatch(r"""[\s-]*pid\s*:\s*['"]?host['"]?\s*(?:#.*)?""",line,re.I):
                rules.add("CONF007")
        if name.startswith(".github/workflows/") and re.search(r"\bpull_request_target\b",line) and not line.lstrip().startswith("#"):
            rules.add("CONF004")
    if not rules:
        return
    ref=sha256(name.encode("utf-8")).hexdigest()
    for rule in sorted(rules):
        item={"rule":rule,"fileRef":ref,"line":number,
              "priority":"high" if rule.startswith("CRED") or rule in {"CONF003","CONF005","CONF007"} else "medium"}
        if locations:
            item["path"]=name
        yield item

def scan_sources(sources,commit,locations=False):
    if not isinstance(commit,str) or not SHA.fullmatch(commit):
        raise ValueError("use exact commit SHA")
    files=bytes_read=0
    findings=[]
    skipped=0
    for name,raw in sources:
        if not selected(name):
            continue
        files+=1
        bytes_read+=len(raw)
        if files>4096 or len(raw)>2*1024*1024 or bytes_read>64*1024*1024:
            raise ValueError("security scan input exceeds bounds")
        try:
            content=raw.decode("utf-8-sig")
            if "\0" in content:
                raise ValueError("binary text")
        except (UnicodeError,ValueError):
            skipped+=1
            continue
        for number,line in enumerate(content.splitlines(),1):
            findings.extend(redact_line(name,line,number,locations))
            if len(findings)>MAX_SIGNALS:
                raise ValueError("security scan finding limit exceeded")
    counts=dict(sorted(Counter(f["rule"] for f in findings).items()))
    return {"schemaVersion":1,"kind":"aca-security","commit":commit,"files":files,
            "unreadableTextFiles":skipped,"bytes":bytes_read,"signals":len(findings),
            "ruleTotals":counts,"findings":findings,
            "verdict":"INCOMPLETE" if not files or skipped else "BLOCK" if findings else "REVIEW",
            "scope":"selected committed text; no history, binary, runtime or credential validity checks",
            "provenanceVerified":False}

def main(argv=None):
    cli=argparse.ArgumentParser(description="Review committed secret/configuration candidates without exposing values")
    cli.add_argument("root",type=Path)
    cli.add_argument("--commit",required=True)
    cli.add_argument("--locations",action="store_true",help="include sensitive local file paths")
    args=cli.parse_args(argv)
    try:
        _,_,sources=committed_sources(args.root,args.commit,(),selector=selected)
        report=scan_sources(sources,args.commit,args.locations)
        print(json.dumps(report,indent=2))
        return {"REVIEW":0,"BLOCK":1,"INCOMPLETE":2}[report["verdict"]]
    except (ValueError,OSError,RecursionError):
        print("Security review incomplete; verify revision, scope and bounds.",file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main())
