"""Combine real tool output for a wholly synthetic project.

SQL plan files are the public SQL Time Machine examples, not measured here.
API case records come from a controlled Go test that invokes the real library.
No target application or production database is contacted.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import subprocess
import sys

from ai_code_auditor.consolidate import consolidate,html

def run(args,cwd,allowed=(0,)):
    result=subprocess.run(args,cwd=cwd,capture_output=True,timeout=90,check=False)
    if result.returncode not in allowed:
        raise RuntimeError("controlled tool failed: "+str(args[0])+" "+result.stderr.decode("utf-8",errors="replace")[:500])
    return result.stdout

def main():
    root=Path.cwd()
    guard=root/"pilots"/"migration-guard"
    stm=root/"pilots"/"sql-time-machine"
    api=root/"pilots"/"api-flight-recorder"
    output=root/"consolidated-demo";output.mkdir()
    with TemporaryDirectory() as tmp:
        project=Path(tmp)/"source";project.mkdir()
        def git(*args):
            return run(["git","-c","user.name=Fixture","-c","user.email=fixture@example.invalid",*args],project).decode().strip()
        def commit():
            git("add",".");git("commit","-qm","fixture")
            return git("rev-parse","HEAD")
        git("init","-q")
        (project/"service.py").write_text("value=42\n",encoding="utf-8")
        (project/"migrations").mkdir()
        (project/"migrations"/"001.sql").write_text("CREATE TABLE sample (id integer);\n",encoding="utf-8")
        run(["node",str(guard/"project"/"init.mjs"),"--adapter","sql","--path","migrations","--dialect","postgres"],project)
        base=commit()
        (project/"service.py").write_text("def load():\n    return 42\n",encoding="utf-8")
        (project/"migrations"/"002.sql").write_text("DROP TABLE sample;\n",encoding="utf-8")
        head=commit()
        evidence=[]
        def save(channel,raw):
            filename=channel+".json"
            (output/filename).write_bytes(raw)
            evidence.append({"channel":channel,"commit":head,"path":filename})
        save("code",run([sys.executable,"-m","ai_code_auditor",str(project),"--git-base",base,"--git-head",head,"--format","json"],root,(0,1)))
        save("security",run([sys.executable,"-m","ai_code_auditor.security",str(project),"--commit",head],root,(0,1)))
        save("sql-migrations",run(["node",str(guard/"project"/"cli.mjs"),"--base",base],project,(0,1)))
        save("sql-performance",run([str(stm/"target"/"release"/"sql-time-machine"),"--before",str(stm/"examples"/"before.json"),
            "--after",str(stm/"examples"/"after.json"),"--fail-on-scan","--redact","--json"],root,(0,1)))
        # A reviewed test file, copied into the disposable checkout only, emits
        # counts from actual calls to the API replay library.
        fixture=api/"aca_v06_test.go"
        fixture.write_text((root/"scripts"/"probes"/"api_regression.go.txt").read_text(encoding="utf-8"),encoding="utf-8")
        try:
            raw=run(["go","test","-count=1","-run","TestACAConsolidatedDemo","-v","."],api)
        finally:
            fixture.unlink()
        line=next(l for l in raw.decode().splitlines() if l.startswith("ACA_API "))
        cases=json.loads(line.removeprefix("ACA_API "))
        assert cases==[{"label":"quote","baselineChanges":0,"candidateChanges":1,"error":False}],cases
        save("api-regression",json.dumps({"schemaVersion":1,"kind":"aca-api-regression","commit":head,"cases":cases}).encode())
        manifest={"schemaVersion":1,"project":"synthetic-release-demo","commit":head,
                  "required":["code","security","sql-migrations","sql-performance","api-regression","dependencies"],"evidence":evidence}
        report=consolidate(manifest,output)
        assert report["verdict"]=="BLOCK" and "sql-migrations" in report["blockingChannels"] and "api-regression" in report["blockingChannels"],report
        assert report["incompleteChannels"]==["dependencies"],report
        (output/"manifest.json").write_text(json.dumps(manifest,indent=2),encoding="utf-8")
        (output/"report.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
        (output/"report.html").write_text(html(report),encoding="utf-8")
        from ai_code_auditor.portfolio import overview,html as portfolio_html
        portfolio=overview({"schemaVersion":1,"manifests":["manifest.json"]},output)
        assert portfolio["verdict"]=="BLOCK" and portfolio["captures"]==1
        (output/"portfolio.json").write_text(json.dumps(portfolio,indent=2),encoding="utf-8")
        (output/"portfolio.html").write_text(portfolio_html(portfolio),encoding="utf-8")
        print("ACA_CONSOLIDATED "+json.dumps({"synthetic":True,"verdict":report["verdict"],
              "blocking":report["blockingChannels"],"incomplete":report["incompleteChannels"],
              "channels":{k:v["verdict"] for k,v in report["channels"].items()}}),flush=True)

if __name__=="__main__":
    main()
