"""Combine independent, explicitly revision-attested evidence.

The local manifest declares the required channels. No automatic equivalence,
cross-tool deduplication, or authenticated provenance is claimed.
"""
import argparse
from hashlib import sha256
from html import escape
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import sys

from . import __version__
from .io import decode_json, read_json
from .scan import read_regular
from .workspace import project
from .git_source import SHA
from .security import RULES as SECURITY_RULES

CHANNELS={"code","security","secrets","dependencies","sql-migrations","sql-performance","api-regression"}
MAX_REPORT=16*1024*1024

def require(ok,message):
    if not ok:
        raise ValueError(message)

def integer(value,maximum=1_000_000):
    return type(value) is int and 0<=value<=maximum

def record(doc):
    require(isinstance(doc,dict),"evidence must be a JSON object")
    return doc

def result(verdict,count,summary):
    require(verdict in {"BLOCK","INCOMPLETE","REVIEW"} and integer(count),"invalid channel result")
    return {"verdict":verdict,"signals":count,"summary":summary}

def code(doc,commit):
    require(doc.get("toolVersion")==__version__,"code report must match auditor version")
    # Reuse workspace report validation and policy checks.
    normalized=project(doc,commit)
    require(doc.get("scanMode")=="git" and doc.get("head")==commit,"code evidence must be committed Git comparison")
    return result("BLOCK" if normalized["verdict"]=="BLOCK" else "REVIEW",
                  normalized["total"],{"new":normalized["new"],"blocking":normalized["blocking"],
                  "policyBlocking":normalized["policyBlocking"],"files":normalized["files"],
                  "coverage":normalized["coverage"]})

def security(doc,commit):
    require(doc.get("kind")=="aca-security" and doc.get("commit")==commit,"security revision mismatch")
    findings=doc.get("findings")
    total=doc.get("signals")
    files=doc.get("files")
    unreadable=doc.get("unreadableTextFiles")
    require(integer(files,4096) and integer(unreadable,files) and isinstance(findings,list)
            and integer(total,20_000) and total==len(findings),"invalid security counts")
    counts={}
    for item in findings:
        require(isinstance(item,dict) and isinstance(item.get("rule"),str)
                and item["rule"] in SECURITY_RULES and isinstance(item.get("fileRef"),str)
                and re.fullmatch(r"[a-f0-9]{64}",item["fileRef"])
                and integer(item.get("line"),10_000_000) and item["line"]>0,"invalid security finding")
        counts[item["rule"]]=counts.get(item["rule"],0)+1
    require(counts==doc.get("ruleTotals"),"security totals disagree")
    expected="INCOMPLETE" if not files or unreadable else "BLOCK" if total else "REVIEW"
    require(doc.get("verdict")==expected,"security verdict mismatch")
    return result(expected,total,{"files":files,"unreadableTextFiles":unreadable,"rules":counts})

def secrets(doc,commit):
    require(doc.get("schemaVersion")==1 and doc.get("kind")=="aca-gitleaks"
            and doc.get("commit")==commit and isinstance(doc.get("binarySha256"),str)
            and re.fullmatch(r"[a-f0-9]{64}",doc["binarySha256"]),"secret evidence identity mismatch")
    files=doc.get("selectedFiles")
    total=doc.get("signals")
    rows=doc.get("findings")
    require(integer(files,4096) and files>0 and integer(total,20000)
            and isinstance(rows,list) and len(rows)==total,"invalid secret evidence counts")
    counts={}
    for row in rows:
        require(isinstance(row,dict) and set(row)=={"rule","fileRef","line"}
                and isinstance(row["rule"],str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",row["rule"])
                and isinstance(row["fileRef"],str) and re.fullmatch(r"[a-f0-9]{64}",row["fileRef"])
                and integer(row["line"],10000000) and row["line"]>0,"invalid secret finding")
        counts[row["rule"]]=counts.get(row["rule"],0)+1
    verdict="BLOCK" if total else "REVIEW"
    require(doc.get("verdict")==verdict and doc.get("ruleTotals")==counts,"secret evidence contradicts report")
    return result(verdict,total,{"selectedFiles":files,"rules":counts})

def dependencies(doc,commit):
    require(doc.get("kind")=="aca-dependencies" and doc.get("provider")=="osv-querybatch","invalid dependency report")
    expected=doc.get("expectedPackages")
    checked=doc.get("checkedPackages")
    missing=doc.get("missingPackages")
    signals=doc.get("signals")
    require(integer(expected,2000) and integer(checked,expected) and integer(missing,expected)
            and checked+missing==expected and isinstance(signals,list) and len(signals)<=20_000,
            "dependency coverage mismatch")
    unique=set()
    for signal in signals:
        require(isinstance(signal,dict) and set(signal)=={"ecosystem","package","version","advisory"}
                and all(isinstance(s,str) and 0<len(s)<=256 for s in signal.values()),"invalid advisory")
        key=tuple(signal[k] for k in ("ecosystem","package","version","advisory"))
        require(key not in unique,"duplicate advisory record")
        unique.add(key)
    scope=doc.get("inventoryScope")
    require(scope in {"declared-pins-only","supported-lockfile-registry-packages"},"invalid inventory scope")
    status="INCOMPLETE" if not expected or missing or doc.get("incompleteReason") else "BLOCK" if signals else "REVIEW"
    require(doc.get("verdict")==status,"dependency verdict mismatch")
    return result(status,len(signals),{"expectedPackages":expected,"checkedPackages":checked,"inventoryScope":scope})

def migrations(doc,commit):
    require(doc.get("schemaVersion")==1 and doc.get("head")==commit,"migration revision mismatch")
    status=doc.get("verdict")
    findings=doc.get("findings")
    issues=doc.get("policyIssues")
    incomplete=doc.get("incomplete")
    require(status in ("PASS","BLOCK","SKIP","INCOMPLETE") and
            all(isinstance(x,list) and len(x)<=50_000 for x in (findings,issues,incomplete))
            and integer(doc.get("blocking"),50_000) and integer(doc.get("files"),4096)
            and integer(doc.get("matched"),4096) and doc["files"]<=doc["matched"],
            "invalid migration report")
    require(all(isinstance(f,dict) and type(f.get("blocking")) is bool for f in findings),"invalid migration findings")
    require(doc["files"]+len(incomplete)==doc["matched"],"migration coverage disagrees")
    blocking=sum(f["blocking"] for f in findings)
    require(blocking==doc["blocking"] and type(doc.get("failed")) is bool and
            doc["failed"]==(status in ("BLOCK","INCOMPLETE")),"migration gate mismatch")
    calculated="INCOMPLETE" if incomplete else "BLOCK" if blocking or issues else "PASS" if doc["matched"] else "SKIP"
    require(status==calculated,"migration verdict contradicts evidence")
    return result("INCOMPLETE" if status in ("SKIP","INCOMPLETE") else "BLOCK" if status=="BLOCK" else "REVIEW",
                  len(findings)+len(issues),{"files":doc["files"],"blocking":blocking,"policyIssues":len(issues),
                  "incomplete":len(incomplete)})

def performance(doc,commit):
    require(doc.get("schema_version")==1 and doc.get("redacted") is True
            and type(doc.get("failed")) is bool,"redacted SQL Time Machine v1 report required")
    reasons=doc.get("reasons")
    allowed={"insufficient_samples","timing","shared_read_missing","shared_read_increase",
             "temp_written_missing","temp_written_increase","scan_change"}
    require(isinstance(reasons,list) and all(isinstance(x,str) and x in allowed for x in reasons)
            and len(set(reasons))==len(reasons) and doc["failed"]==bool(reasons),"invalid SQL performance gate")
    def numeric(n,maximum=1e12):
        return type(n) in (int,float) and math.isfinite(n) and 0<=n<=maximum
    samples=[]
    medians=[]
    for side in ("before","after"):
        row=record(doc.get(side))
        require(integer(row.get("samples"),256) and row["samples"]>0
                and numeric(row.get("median_ms")),"missing or invalid SQL samples")
        samples.append(row["samples"])
        medians.append(row["median_ms"])
    budget=record(doc.get("budget"))
    require(integer(budget.get("min_samples"),256) and budget["min_samples"]>=1
            and numeric(budget.get("max_percent"),100000) and numeric(budget.get("min_ms"),86400000)
            and type(budget.get("fail_on_scan")) is bool,"invalid SQL performance budget")
    changes=doc.get("scan_changes")
    require(isinstance(changes,list) and len(changes)<=8192
            and all(isinstance(s,dict) for s in changes),"invalid access-path evidence")
    expected=set()
    if min(samples)<budget["min_samples"]:
        expected.add("insufficient_samples")
    if medians[1]>medians[0]+max(budget["min_ms"],medians[0]*(budget["max_percent"]/100)):
        expected.add("timing")
    if changes and budget["fail_on_scan"]:
        expected.add("scan_change")
    for limit,median,missing,increase in (
        ("max_read_blocks_increase","median_shared_read","shared_read_missing","shared_read_increase"),
        ("max_temp_blocks_increase","median_temp_written","temp_written_missing","temp_written_increase"),
    ):
        cap=budget.get(limit)
        if cap is None:
            continue
        require(integer(cap,2**52),"invalid SQL IO budget")
        old,new=(doc[side].get(median) for side in ("before","after"))
        require(all(v is None or numeric(v,2**52) for v in (old,new)),"invalid SQL IO evidence")
        if old is None or new is None:
            expected.add(missing)
        elif new-old>cap:
            expected.add(increase)
    require(expected==set(reasons),"SQL performance reasons contradict reported measurements")
    status="INCOMPLETE" if any(r in reasons for r in ("insufficient_samples","shared_read_missing","temp_written_missing")) else "BLOCK" if reasons else "REVIEW"
    return result(status,len(reasons),{"beforeSamples":samples[0],"afterSamples":samples[1],
                  "beforeMedianMs":medians[0],"afterMedianMs":medians[1],"reasons":sorted(reasons)})


def api(doc,commit):
    # Local harness contract, not an existing API Flight Recorder native format.
    require(doc.get("kind")=="aca-api-regression" and doc.get("commit")==commit,"API revision mismatch")
    cases=doc.get("cases")
    require(isinstance(cases,list) and 1<=len(cases)<=1000,"missing API case evidence")
    labels=set()
    changed=errors=0
    for item in cases:
        require(isinstance(item,dict) and set(item)=={"label","baselineChanges","candidateChanges","error"}
                and isinstance(item["label"],str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}",item["label"])
                and item["label"] not in labels and integer(item["baselineChanges"],10_000)
                and integer(item["candidateChanges"],10_000) and type(item["error"]) is bool,"invalid API case")
        labels.add(item["label"])
        errors+=item["error"] or item["baselineChanges"]!=0
        changed+=item["candidateChanges"]
    return result("INCOMPLETE" if errors else "BLOCK" if changed else "REVIEW",changed,{"cases":len(cases),"incompleteCases":errors})

ADAPTERS={"code":code,"security":security,"secrets":secrets,"dependencies":dependencies,
          "sql-migrations":migrations,"sql-performance":performance,"api-regression":api}

def consolidate(manifest,directory):
    require(isinstance(manifest,dict) and set(manifest)=={"schemaVersion","project","commit","required","evidence"}
            and type(manifest["schemaVersion"]) is int and manifest["schemaVersion"]==1,"invalid manifest schema")
    name=manifest["project"]
    commit=manifest["commit"]
    require(isinstance(name,str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}",name)
            and isinstance(commit,str) and SHA.fullmatch(commit),"invalid project or commit")
    required=manifest["required"]
    sources=manifest["evidence"]
    require(isinstance(required,list) and 1<=len(required)<=len(CHANNELS)
            and all(isinstance(x,str) and x in CHANNELS for x in required)
            and len(set(required))==len(required) and isinstance(sources,list) and len(sources)<=len(CHANNELS),
            "invalid channel requirements")
    require("code" in required,"code evidence must be required")
    directory=Path(directory).resolve()
    entries={}
    for item in sources:
        require(isinstance(item,dict) and set(item)=={"channel","commit","path"} and item["commit"]==commit,
                "every evidence entry must explicitly attest the target commit")
        channel=item["channel"]
        require(isinstance(channel,str) and channel in CHANNELS and channel not in entries,"duplicate/unsupported channel")
        path=item["path"]
        require(isinstance(path,str) and len(path)<=256 and "\\" not in path and ":" not in path
                and all(part not in ("",".","..") for part in path.split("/")) and not PurePosixPath(path).is_absolute(),
                "invalid evidence file name")
        file=directory.joinpath(*PurePosixPath(path).parts)
        require(file.resolve().is_relative_to(directory),"evidence path escapes directory")
        # No symlink traversal even within the manifest directory.
        for parent in (file,*file.parents):
            if parent==directory:
                break
            require(not parent.is_symlink(),"symlink evidence not supported")
        raw=read_regular(file,MAX_REPORT)
        doc=record(decode_json(raw))
        row=ADAPTERS[channel](doc,commit)
        entries[channel]={**row,"reportSha256":sha256(raw).hexdigest(),
                          "revisionBinding":"report" if channel in {"code","security","secrets","sql-migrations","api-regression"} else "operator-attested"}
    for channel in required:
        if channel not in entries:
            entries[channel]={"verdict":"INCOMPLETE","signals":0,"summary":{"reason":"required-evidence-missing"},
                              "revisionBinding":"missing"}
    blocked=sorted(k for k,v in entries.items() if v["verdict"]=="BLOCK")
    missing=sorted(k for k,v in entries.items() if v["verdict"]=="INCOMPLETE")
    return {"schemaVersion":1,"kind":"aca-consolidated","project":name,"commit":commit,
            "verdict":"BLOCK" if blocked else "INCOMPLETE" if missing else "REVIEW",
            "blockingChannels":blocked,"incompleteChannels":missing,
            "channels":dict(sorted(entries.items())),"required":sorted(required),
            "provenanceVerified":False,"crossToolDeduplication":False}

def html(report):
    rows=[]
    for channel,value in report["channels"].items():
        rows.append("<tr><td>"+escape(channel)+"</td><td>"+escape(value["verdict"])+"</td><td>"+
                    str(value["signals"])+"</td><td>"+escape(value["revisionBinding"])+"</td><td>"+
                    escape(json.dumps(value["summary"],ensure_ascii=True))+"</td></tr>")
    return ("<!doctype html><html lang='en'><meta charset='utf-8'><title>Consolidated review</title>"
            "<style>body{font:15px system-ui;max-width:1000px;margin:40px auto;padding:16px;color:#213033}"
            "table{border-collapse:collapse;width:100%;font-size:13px}th,td{border-bottom:1px solid #dce5e8;"
            "padding:9px;text-align:left;overflow-wrap:anywhere;vertical-align:top}th{background:#086c67;color:white}"
            "code{overflow-wrap:anywhere}@media print{body{margin:0}}</style><h1>Consolidated review evidence</h1><p>"
            +escape(report["project"])+" · "+escape(report["verdict"])+"</p><p><code>"+escape(report["commit"])+"</code></p>"
            "<table><tr><th>Channel</th><th>Status</th><th>Records</th><th>Revision binding</th><th>Evidence</th></tr>"
            +"".join(rows)+"</table><p>Operator-supplied evidence. Not an authenticated attestation or security certification. "
            "Channel counts may overlap; never add them as unique defects. REVIEW is not PASS.</p></html>")

def main(argv=None):
    cli=argparse.ArgumentParser(description="Consolidate revision-attested audit evidence without executing tools")
    cli.add_argument("manifest",type=Path)
    cli.add_argument("--html",type=Path,help="new standalone HTML file")
    args=cli.parse_args(argv)
    try:
        report=consolidate(read_json(args.manifest,64*1024),args.manifest.parent)
        if args.html:
            fd=os.open(args.html,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w",encoding="utf-8") as stream:
                stream.write(html(report))
        print(json.dumps(report,indent=2))
        return {"REVIEW":0,"BLOCK":1,"INCOMPLETE":2}[report["verdict"]]
    except (ValueError,OSError,RecursionError,TypeError,KeyError):
        print("Consolidated review incomplete; verify required reports, identity and schemas.",file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main())
