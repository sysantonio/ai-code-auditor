"""Read-only pilot on pinned public sysantonio product snapshots.

Do not run target code, builds, tests, scanner plugins or target configuration.
Ruff, ESLint and PHPStan use operator-owned configurations on staged source.
"""
import contextlib
from collections import Counter
import os
from io import StringIO
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tempfile
import time

from ai_code_auditor.__main__ import main as audit
from ai_code_auditor.git_source import committed_sources, git
from ai_code_auditor.analyzers import import_report
from ai_code_auditor.workspace import Store
from ai_code_auditor.workspace_web import render


def captured_scan(stage, languages, cache=None):
    out, err=StringIO(),StringIO()
    args=[str(stage),"--languages",languages,"--format","json"]
    if cache:
        args+=["--cache",str(cache)]
    started=time.perf_counter()
    with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
        code=audit(args)
    if code not in (0,1):
        raise RuntimeError("internal scanner incomplete: "+err.getvalue()[:1000])
    raw=out.getvalue().encode()
    report=json.loads(raw)
    assert report["scanMode"]=="full" and report["existing"]==0 and report["total"]==report["new"]
    return raw,report,round((time.perf_counter()-started)*1000,3)


def stable(report):
    return {k:v for k,v in report.items() if k!="cache"}


def project(root, case, temp, store, output):
    label=case["id"]
    source_root=root/case["root"]
    root_name,_,sources=committed_sources(source_root,case["commit"],tuple(case["languages"].split(",")))
    stage=temp/label/root_name
    stage.mkdir(parents=True)
    names=[]
    for name,raw in sources:
        if name in case["exclude"] or not (name in case["exact"] or any(name.startswith(p) for p in case["prefixes"])):
            continue
        rel=PurePosixPath(name)
        if "\\" in name or ":" in name or rel.is_absolute() or ".." in rel.parts:
            raise ValueError("unsafe source path")
        target=stage.joinpath(*rel.parts)
        target.parent.mkdir(parents=True,exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        names.append(name)
    assert names and all(e in names for e in case["exact"]), (label,"scope not complete")
    raw,report,elapsed=captured_scan(stage,case["languages"])
    assert report["files"]==len(names), (label,"coverage mismatch")
    cache_result=None
    external=None
    if report["coverage"].get("python",0):
        db=temp/"private"/(label+"-cache.sqlite")
        _,cold,cold_ms=captured_scan(stage,case["languages"],db)
        _,warm,warm_ms=captured_scan(stage,case["languages"],db)
        assert stable(cold)==stable(report)==stable(warm), (label,"cached analysis differs")
        assert warm["cache"]["hits"]==report["coverage"]["python"], (label,"cache coverage")
        cache_result={"pythonFiles":report["coverage"]["python"],"warmHits":warm["cache"]["hits"],
                      "coldMs":cold_ms,"warmMs":warm_ms,"exactParity":True}
        py=[str(stage.joinpath(*PurePosixPath(p).parts)) for p in names if p.endswith(".py")]
        completed=subprocess.run([sys.executable,"-m","ruff","check","--isolated","--no-cache",
                                  "--select","F","--output-format","json",*py],
                                 capture_output=True,timeout=60,check=False)
        if completed.returncode not in (0,1):
            raise RuntimeError("Ruff incomplete")
        normalized=import_report("ruff",completed.stdout)
        for finding in json.loads(completed.stdout):
            location=Path(finding["filename"]).resolve().relative_to(stage.resolve()).as_posix()
            print("ACA_RUFF "+json.dumps({"project":label,"rule":finding["code"],
                "path":str(PurePosixPath(case["root"])/location),"line":finding["location"]["row"]}),flush=True)
        n=len(normalized["signals"])
        external={"schemaVersion":1,"provenanceVerified":False,"signals":n,
                  "verdict":"INCOMPLETE" if normalized["status"]=="INCOMPLETE" else "BLOCK" if n else "REVIEW",
                  "providers":[normalized]}
    providers=list(external["providers"]) if external else []
    if report["coverage"].get("javascript",0):
        js=[p for p in names if p.endswith((".js",".mjs",".cjs"))]
        scan=subprocess.run(["node",os.environ["ACA_ESLINT"],"--no-config-lookup","--config",
            os.environ["ACA_ESLINT_CONFIG"],"--no-ignore","--format","json",*js],cwd=stage,
            capture_output=True,timeout=90,check=False)
        if scan.returncode not in (0,1):
            raise RuntimeError("ESLint did not complete")
        providers.append(import_report("eslint",scan.stdout))
    if report["coverage"].get("php",0):
        scan=subprocess.run(["php",os.environ["ACA_PHPSTAN"],"analyse","--no-progress","--no-ansi",
            "--level=6","--error-format=json","--configuration",os.environ["ACA_PHPSTAN_CONFIG"],"."],
            cwd=stage,capture_output=True,timeout=120,check=False)
        if scan.returncode not in (0,1):
            raise RuntimeError("PHPStan did not complete")
        providers.append(import_report("phpstan",scan.stdout))
    if providers:
        count=sum(len(p["signals"]) for p in providers)
        external={"schemaVersion":1,"provenanceVerified":False,"signals":count,
                  "verdict":"INCOMPLETE" if any(p["status"]=="INCOMPLETE" for p in providers) else "BLOCK" if count else "REVIEW",
                  "providers":providers}
    scope="Pinned Git regular blobs; selected runtime/library files, excludes test/demo/fixture code"
    store.register(label,label,scope)
    entry=store.import_report(label,case["commit"],"full-scan",raw,external)
    assert entry["total"]==report["total"]
    (output/(label+".html")).write_text(render(store,label,standalone=True),encoding="utf-8")
    # Keep only location and fixed rule ID, never source, anchors, messages, or reviewer prose.
    findings=[{"rule":f["rule"],"path":str(PurePosixPath(case["root"])/f["path"]),
               "line":f["line"],"priority":f["priority"],
               "context":f["detail"] if f["rule"] in {"PERF003","REL003","REL004"} else None} for f in report["findings"]]
    result={"project":label,"commit":case["commit"],"coverage":report["coverage"],
            "files":report["files"],"bytes":report["bytes"],"nodes":report["nodes"],
            "signals":report["total"],"highPriority":entry["highPriority"],"rules":report["ruleTotals"],
            "metrics":report["metrics"],"elapsedMs":elapsed,"cache":cache_result,
            "ruffSignals":next((len(p["signals"]) for p in providers if p["provider"]=="ruff"),None),
            "external":[{"provider":p["provider"],"status":p["status"],"signals":len(p["signals"]),
                         "rules":dict(Counter(f["rule"] for f in p["signals"]))} for p in providers],
            "scope":case,"scannedFiles":names,"findings":findings}
    return result


def main():
    cases=json.loads(Path("scripts/own_products.json").read_text(encoding="utf-8"))
    output=Path("own-product-audits");output.mkdir()
    with tempfile.TemporaryDirectory(prefix="aca-public-pilot-") as directory:
        temp=Path(directory)
        store=Store(temp/"private"/"workspace.sqlite")
        results=[]
        try:
            for case in cases:
                checkout=Path.cwd() if case["id"]=="ai-code-auditor" else Path("pilots")/case["id"]
                if case["id"]!="ai-code-auditor":
                    assert git(checkout,"rev-parse","HEAD").decode().strip()==case["commit"]
                try:
                    row=project(checkout,case,temp,store,output)
                    results.append(row)
                    summary={k:v for k,v in row.items() if k not in ("scope","scannedFiles","findings")}
                    print("ACA_PILOT "+json.dumps(summary),flush=True)
                    # Locations are public source references only, not a vulnerability assessment.
                    for finding in row["findings"]:
                        print("ACA_SIGNAL "+json.dumps({"project":case["id"],**finding}),flush=True)
                except (ValueError,RuntimeError,OSError,AssertionError,subprocess.SubprocessError) as error:
                    results.append({"project":case["id"],"commit":case["commit"],"status":"INCOMPLETE",
                                    "reason":str(error)[:500]})
                    print("ACA_INCOMPLETE "+json.dumps(results[-1]),flush=True)
            # Apply the new rule to the exact old and fixed API source, using the
            # same two runtime files. Do not execute the old vulnerable version.
            comparison=[]
            for name,revision in [("before","6f2e064e792cdf6e653a16b9b320975b0ab47179"),
                                  ("after","e1305a71bcb3161f9a4581636472400c807eed4a")]:
                root=Path("pilots/api-flight-recorder")
                target=temp/("go-"+name);target.mkdir()
                _,_,sources=committed_sources(root,revision,("go",))
                for path,raw in sources:
                    if path in ("fixture.go","recorder.go"):
                        (target/path).write_bytes(raw)
                _,report,_=captured_scan(target,"go")
                assert report["files"]==2
                comparison.append({"revision":revision,"files":report["files"],"REL004":report["ruleTotals"].get("REL004",0)})
            print("ACA_GO_COMPARE "+json.dumps(comparison),flush=True)
            assert [r["REL004"] for r in comparison]==[1,0],comparison
            (output/"go-rule-comparison.json").write_text(json.dumps(comparison,indent=2)+"\n",encoding="utf-8")
            (output/"summary.json").write_text(json.dumps(results,indent=2,ensure_ascii=True)+"\n",encoding="utf-8")
            completed=[r for r in results if "signals" in r]
            aggregate={"projects":len(results),"completed":len(completed),"files":sum(r["files"] for r in completed),
                       "signals":sum(r["signals"] for r in completed),"highPriority":sum(r["highPriority"] for r in completed),
                       "ruffSignals":sum(r["ruffSignals"] or 0 for r in completed)}
            print("ACA_TOTAL "+json.dumps(aggregate),flush=True)
            assert len(store.projects())==len(completed)
            if len(completed)!=len(cases):
                return 2
            return 0
        finally:
            store.close()


if __name__=="__main__":
    sys.exit(main())
