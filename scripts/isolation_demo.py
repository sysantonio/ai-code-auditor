"""Real isolated scanner/test workflow on an owned synthetic Git fixture."""
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from ai_code_auditor.plan import create_plan
from ai_code_auditor.runner import execute
from ai_code_auditor.verify import main as verify


def run(image):
    with TemporaryDirectory(prefix="aca-fixture-") as tmp:
        root=Path(tmp)/"source"; root.mkdir()
        def git(*args):
            return subprocess.check_output(["git","-C",str(root),"-c","user.name=Fixture","-c","user.email=fixture@example.invalid",*args],
                stderr=subprocess.DEVNULL,text=True).strip()
        def commit(source):
            (root/"app.py").write_text(source,encoding="utf-8")
            git("add",".");git("commit","-qm","fixture")
            return git("rev-parse","HEAD")
        git("init","-q")
        (root/"test_app.py").write_text("""import asyncio
import unittest
from app import load

class Check(unittest.TestCase):
    def test_contract(self):
        self.assertEqual(asyncio.run(load()), 42)
""",encoding="utf-8")
        base=commit("import time\nimport os\nasync def load():\n    time.sleep(0)\n    try:\n        return 42\n    except Exception:\n        pass\n")
        plan=create_plan(root,base,("python",))
        assert {p["rule"] for p in plan["proposals"]}=={"PERF001","REL001"},plan
        ruff=execute(root,base,"ruff",image)
        assert ruff["verdict"]=="BLOCK" and any(s["rule"]=="F401" for s in ruff["providers"][0]["signals"]),ruff
        sem=execute(root,base,"semgrep",image)
        assert sem["verdict"]=="BLOCK" and sem["signals"]==1,sem
        head=commit("import asyncio\nasync def load():\n    await asyncio.sleep(0)\n    return 42\n")
        clean=execute(root,head,"ruff",image)
        assert clean["verdict"]=="REVIEW",clean
        plan_path=Path(tmp)/"plan.json";plan_path.write_text(json.dumps(plan))
        xml=Path(tmp)/"tests.xml"
        tested=execute(root,head,"unittest",image,True,xml)
        assert tested["verdict"]=="REVIEW" and tested["testEvidence"]=={"tests":1,"failed":0,"skipped":0},tested
        stdout,stderr=StringIO(),StringIO()
        with redirect_stdout(stdout),redirect_stderr(stderr):
            code=verify([str(root),"--base",base,"--head",head,"--test-head",head,"--plan",str(plan_path),"--junit",str(xml)])
        assert code==0,stderr.getvalue()
        fix=json.loads(stdout.getvalue())
        assert fix["removedSignals"]==2 and fix["unresolvedTargets"]==0 and fix["addedSignals"]==0,fix
        print(json.dumps({"synthetic":True,"ruffSignals":ruff["signals"],"semgrepSignals":sem["signals"],
            "cleanRuff":clean["signals"],"testEvidence":tested["testEvidence"],"fix":fix,"imageId":image,"network":"none"}))


if __name__=="__main__":
    run(sys.argv[1])
