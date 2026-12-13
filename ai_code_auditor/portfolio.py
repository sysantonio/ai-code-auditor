"""Local multi-project evidence overview, revalidated from original manifests."""
import argparse
from collections import Counter
from html import escape
import json
import os
from pathlib import Path, PurePosixPath
import sys
from .consolidate import consolidate, CHANNELS, require
from .io import read_json

MAX_PROJECTS = 100

def overview(index, directory):
    require(isinstance(index,dict) and set(index)=={"schemaVersion","manifests"}
            and type(index["schemaVersion"]) is int and index["schemaVersion"]==1,
            "invalid portfolio index")
    paths=index["manifests"]
    require(isinstance(paths,list) and 1<=len(paths)<=MAX_PROJECTS
            and all(isinstance(p,str) for p in paths) and len(set(paths))==len(paths),
            "invalid portfolio manifest list")
    root=Path(directory).resolve()
    projects=[]
    seen=set()
    for path in paths:
        require(len(path)<=256 and "\\" not in path and ":" not in path
                and all(part not in ("",".","..") for part in path.split("/"))
                and not PurePosixPath(path).is_absolute(),"invalid manifest path")
        file=root.joinpath(*PurePosixPath(path).parts)
        require(file.resolve().is_relative_to(root),"manifest path escapes directory")
        for parent in (file,*file.parents):
            if parent==root:
                break
            require(not parent.is_symlink(),"symlink manifest not supported")
        report=consolidate(read_json(file,64*1024),file.parent)
        key=(report["project"],report["commit"])
        require(key not in seen,"duplicate project/revision")
        seen.add(key)
        rows={}
        for channel in sorted(CHANNELS):
            evidence=report["channels"].get(channel)
            if evidence:
                rows[channel]={"verdict":evidence["verdict"],"records":evidence["signals"],
                               "required":channel in report["required"]}
            else:
                rows[channel]={"verdict":"NOT_REQUIRED","records":None,"required":False}
        projects.append({"project":report["project"],"commit":report["commit"],
                         "verdict":report["verdict"],"blockingChannels":report["blockingChannels"],
                         "incompleteChannels":report["incompleteChannels"],"channels":rows})
    projects.sort(key=lambda p:(p["project"],p["commit"]))
    counts=Counter(p["verdict"] for p in projects)
    return {"schemaVersion":1,"kind":"aca-portfolio","captures":len(projects),
            "uniqueProjects":len({p["project"] for p in projects}),
            "statusCounts":dict(sorted(counts.items())),
            "verdict":"BLOCK" if counts["BLOCK"] else "INCOMPLETE" if counts["INCOMPLETE"] else "REVIEW",
            "capturesByProject":projects,"provenanceVerified":False}

def html(report):
    columns=sorted(CHANNELS)
    rows=[]
    for p in report["capturesByProject"]:
        cells=["<td>"+escape(p["project"])+"<br><code>"+escape(p["commit"][:12])+"</code></td>",
               "<td>"+escape(p["verdict"])+"</td>"]
        for channel in columns:
            c=p["channels"][channel]
            status=c["verdict"]
            label=status.replace("_"," ")
            if c["records"] is not None:
                label+=" / "+str(c["records"])
            cells.append("<td class='"+escape(status)+"'>"+escape(label)+"</td>")
        rows.append("<tr>"+"".join(cells)+"</tr>")
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Audit portfolio</title><style>"
            "body{font:15px system-ui;color:#172b32;margin:0;background:#f1f5f6}"
            "main{max-width:1320px;padding:24px;margin:auto}h1{font-size:30px}"
            "p{color:#526772}.table{overflow:auto;background:white;border:1px solid #dce5e8;border-radius:12px}"
            "table{border-collapse:collapse;width:100%;font-size:12px}th,td{text-align:left;padding:12px 9px;border-bottom:1px solid #dce5e8;vertical-align:top}"
            "th{background:#086c67;color:white}.BLOCK{color:#a03c32;font-weight:700}"
            ".INCOMPLETE{color:#925d13}.NOT_REQUIRED{color:#526772}.REVIEW{color:#086c67}"
            "@media print{body{background:white}main{padding:0}.table{overflow:visible}table{font-size:9pt}}"
            "</style></head><body><main><h1>Audit portfolio</h1><p>"
            +str(report["uniqueProjects"])+" projects · "+str(report["captures"])+" revision captures · "+escape(report["verdict"])
            +"</p><p>"+escape(json.dumps(report["statusCounts"],sort_keys=True))+"</p><div class='table'><table>"
            "<thead><tr><th>Project / revision</th><th>Overall</th>"
            +"".join("<th>"+escape(x)+"</th>" for x in columns)+"</tr></thead><tbody>"
            +"".join(rows)+"</tbody></table></div><p>Each cell shows a channel verdict and its own record count. "
            "Do not add counts as unique defects. Not required is distinct from incomplete. "
            "Captures are not Git ancestry or a time series. This is operator-attested evidence, not a security certification.</p>"
            "</main></body></html>")

def main(argv=None):
    cli=argparse.ArgumentParser(description="Review multiple consolidated manifests in a local portfolio")
    cli.add_argument("index",type=Path)
    cli.add_argument("--html",type=Path)
    args=cli.parse_args(argv)
    try:
        report=overview(read_json(args.index,64*1024),args.index.parent)
        if args.html:
            fd=os.open(args.html,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w",encoding="utf-8") as stream:
                stream.write(html(report))
        print(json.dumps(report,indent=2))
        return {"REVIEW":0,"BLOCK":1,"INCOMPLETE":2}[report["verdict"]]
    except (ValueError,OSError,RecursionError,TypeError,KeyError):
        print("Portfolio incomplete; verify local index, original evidence and revision identity.",file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main())
