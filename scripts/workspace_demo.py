"""Build a shareable synthetic client report from actual local audit runs."""
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import tempfile
import subprocess
from ai_code_auditor.__main__ import main
from ai_code_auditor.workspace import Store
from ai_code_auditor.workspace_web import render


def demo(output):
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="aca-demo-") as tmp:
        root=Path(tmp)/"source"
        root.mkdir()
        def git(*args):
            return subprocess.check_output(["git","-C",str(root),"-c","user.name=Demo",
                "-c","user.email=demo@example.invalid",*args],stderr=subprocess.DEVNULL,text=True).strip()
        def commit(source):
            (root/"service.py").write_text(source,encoding="utf-8")
            git("add",".")
            git("commit","-qm","synthetic demo")
            return git("rev-parse","HEAD")
        git("init","-q")
        base=commit("pass\n")
        store=Store(Path(tmp)/"private"/"demo.sqlite")
        try:
            store.register("demo-orders","Example project · Order service","Synthetic Python fixture")
            expected=[(1,1),(2,1),(0,0)]
            revisions=[
                "import time\nasync def load():\n    time.sleep(1)\n",
                "import time\nimport pickle\nasync def load():\n    time.sleep(1)\ndef decode(data):\n    return pickle.loads(data)\n",
                "import asyncio\nasync def load():\n    await asyncio.sleep(0)\n",
            ]
            rows=[]
            for i,source in enumerate(revisions):
                head=commit(source)
                out,err=StringIO(),StringIO()
                with redirect_stdout(out),redirect_stderr(err):
                    status=main([str(root),"--git-base",base,"--git-head",head,"--format","json"])
                assert status in (0,1),err.getvalue()
                row=store.import_report("demo-orders",head,"demo-"+str(i+1),out.getvalue().encode())
                assert (row["total"],row["new"])==expected[i],row
                rows.append(row)
                base=head
            store.register("demo-inventory","Example project · Inventory","Synthetic Python fixture")
            report=render(store,"demo-orders",standalone=True)
            assert "Observed signal history" in report and "No external evidence supplied" in report
            assert "service.py" not in report
            (output/"client-report.html").write_text(report,encoding="utf-8")
            from ai_code_auditor.pdf_report import render_pdf
            (output/"client-report.pdf").write_bytes(render_pdf(store,"demo-orders"))
            summary={"synthetic":True,"projects":len(store.projects()),"audits":len(rows),
                     "history":[{"total":r["total"],"new":r["new"],"verdict":r["verdict"]} for r in rows]}
            (output/"summary.json").write_text(json.dumps(summary,indent=2)+"\n",encoding="utf-8")
            print(json.dumps(summary))
        finally:
            store.close()


if __name__=="__main__":
    demo(Path("workspace-demo"))
