"""Opt-in live OSV matching against exact package inventory.

No package manager, resolver, build, source or credential upload. The HTTPS
request contains only package names, ecosystem and exact versions. The caller
must approve sending the inventory. Missing pages or network errors cannot pass.
"""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import time
from urllib.request import build_opener, HTTPRedirectHandler, Request

from .evidence import inventory, IDENT
from .io import decode_json
from .scan import read_regular

API="https://api.osv.dev/v1/querybatch"
BATCH=100
MAX_PACKAGES=2000
MAX_RESPONSE=4*1024*1024
MAX_SIGNALS=20_000
PY_PIN=re.compile(r"([A-Za-z0-9][A-Za-z0-9_.-]{0,127})==([0-9][A-Za-z0-9._+!-]{0,127})\Z")

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def require(ok,message):
    if not ok:
        raise ValueError(message)

def declared_pins(path):
    raw=read_regular(path,2*1024*1024)
    packages=set()
    seen={}
    for line in raw.decode("utf-8-sig").splitlines():
        line=line.strip()
        if not line or line.startswith("#"):
            continue
        match=PY_PIN.fullmatch(line)
        require(match,"only literal name==version pins supported; no options, includes, extras, markers, URLs or ranges")
        name,version=match.groups()
        name=re.sub(r"[-_.]+","-",name).lower()
        require(name not in seen or seen[name]==version,"conflicting pinned versions")
        seen[name]=version
        packages.add(("PyPI",name,version))
    return {"lockfile":path.name,"sha256":sha256(raw).hexdigest(),"packages":packages,
            "inventoryScope":"declared-pins-only"}

def read_inventory(path):
    if path.name.startswith("requirements") and path.suffix==".txt":
        return declared_pins(path)
    return dict(inventory(path),inventoryScope="supported-lockfile-registry-packages")

def request_batch(queries,timeout):
    payload=json.dumps({"queries":queries},separators=(",",":")).encode()
    opener=build_opener(NoRedirect())
    req=Request(API,data=payload,method="POST",
                headers={"Content-Type":"application/json","Accept":"application/json",
                         "User-Agent":"AI-Code-Auditor/0.6"})
    with opener.open(req,timeout=timeout) as response:
        require(response.status==200,"OSV request failed")
        raw=response.read(MAX_RESPONSE+1)
    require(len(raw)<=MAX_RESPONSE,"OSV response exceeds bounds")
    return decode_json(raw)

def lookup(expected,query=request_batch,deadline_seconds=120):
    packages=sorted(expected["packages"])
    require(len(packages)<=MAX_PACKAGES,"online inventory limit exceeded")
    checked=[]
    signals=set()
    deadline=time.monotonic()+deadline_seconds
    reason=None
    for start in range(0,len(packages),BATCH):
        batch=packages[start:start+BATCH]
        queries=[{"package":{"ecosystem":eco,"name":name},"version":version}
                 for eco,name,version in batch]
        try:
            remaining=deadline-time.monotonic()
            require(remaining>0,"OSV time budget exceeded")
            result=query(queries,min(15,remaining))
            require(isinstance(result,dict) and isinstance(result.get("results"),list)
                    and len(result["results"])==len(batch),"OSV result count mismatch")
            # querybatch preserves request order. Each response must be
            # complete before that package contributes to checked coverage.
            for package,entry in zip(batch,result["results"]):
                require(isinstance(entry,dict) and set(entry)<={"vulns","next_page_token"},
                        "unsupported OSV result")
                vulns=entry.get("vulns",[])
                require(isinstance(vulns,list) and len(vulns)<=MAX_SIGNALS,"invalid advisory list")
                for vuln in vulns:
                    require(isinstance(vuln,dict) and isinstance(vuln.get("id"),str)
                            and IDENT.fullmatch(vuln["id"]),"invalid OSV advisory ID")
                    signals.add((*package,vuln["id"]))
                    require(len(signals)<=MAX_SIGNALS,"advisory limit exceeded")
                if entry.get("next_page_token"):
                    # Refuse to treat a truncated advisory list as complete.
                    reason="pagination-required"
                else:
                    checked.append(package)
        except (ValueError,OSError,TimeoutError,RecursionError,TypeError):
            reason="query-incomplete"
            break
    full=len(checked)==len(packages) and bool(packages) and reason is None
    status="INCOMPLETE" if not full else "BLOCK" if signals else "REVIEW"
    return {"schemaVersion":1,"kind":"aca-dependencies","verdict":status,
            "provider":"osv-querybatch","checkedAt":datetime.now(timezone.utc).isoformat(),
            "inventoryScope":expected["inventoryScope"],"inventorySha256":expected["sha256"],
            "expectedPackages":len(packages),"checkedPackages":len(checked),
            "missingPackages":len(packages)-len(checked),"incompleteReason":reason or ("empty-inventory" if not packages else None),
            "signals":[{"ecosystem":eco,"package":name,"version":ver,"advisory":adv}
                       for eco,name,ver,adv in sorted(signals)],"provenanceVerified":False}

def main(argv=None):
    cli=argparse.ArgumentParser(description="Review exact package inventory with explicitly authorized OSV lookups")
    cli.add_argument("inventory",type=Path)
    cli.add_argument("--online",action="store_true",help="authorize sending package names and exact versions to OSV")
    args=cli.parse_args(argv)
    try:
        require(args.online,"--online required; sends only package name, ecosystem and version to OSV")
        report=lookup(read_inventory(args.inventory))
        print(json.dumps(report,indent=2))
        return {"REVIEW":0,"BLOCK":1,"INCOMPLETE":2}[report["verdict"]]
    except (ValueError,OSError,RecursionError,TypeError):
        print("Dependency review incomplete; verify supported inventory and authorization.",file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main())
