import json
from collections import Counter
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
from unittest import TestCase
from ai_code_auditor.runner import command,stage
from ai_code_auditor.plan import create_plan,validate_plan,brain_task
from ai_code_auditor.verify import main as verify


class RunnerPlanTests(TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/"repo";self.root.mkdir()
        self.stage=Path(tmp.name)/"stage";self.stage.mkdir()
        self.git("init","-q")

    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.root),"-c","user.name=Fixture","-c","user.email=fixture@example.invalid",*args],stderr=subprocess.DEVNULL,text=True).strip()

    def commit(self,source):
        (self.root/"app.py").write_text(source,encoding="utf-8")
        self.git("add",".");self.git("commit","-qm","fixture")
        return self.git("rev-parse","HEAD")

    def test_exact_source_staging_and_fixed_container_profile(self):
        (self.root/"pyproject.toml").write_text("[tool.ruff]\n")
        (self.root/"secret.txt").write_text("PRIVATE")
        ref=self.commit("import os\n")
        (self.root/"app.py").write_text("pass\n")
        count,digest=stage(self.root,ref,("python",),self.stage)
        self.assertEqual(count,1)
        self.assertEqual((self.stage/"app.py").read_text(),"import os\n")
        self.assertEqual([p.name for p in self.stage.iterdir()],["app.py"])
        cmd=command("ruff","sha256:"+"a"*64,self.stage,self.stage,"aca-fixture")
        for flag in ("--network=none","--pull=never","--read-only","--cap-drop=ALL","--user=65534:65534"):
            self.assertIn(flag,cmd)
        self.assertIn("--isolated",cmd)
        with self.assertRaises(ValueError):
            command("ruff","latest",self.stage,self.stage,"aca-fixture")

    def test_targeted_fix_requires_selected_signal_to_disappear(self):
        base=self.commit("import time\nimport pickle\nasync def job():\n    time.sleep(1)\ndef decode(data):\n    return pickle.loads(data)\n")
        plan=create_plan(self.root,base,("python",),1)
        self.assertEqual(plan["proposals"][0]["rule"],"SEC002")
        # Removing the other finding must not satisfy the selected target.
        head=self.commit("import pickle\ndef decode(data):\n    return pickle.loads(data)\n")
        plan_path=self.stage/"plan.json";plan_path.write_text(json.dumps(plan))
        junit=self.stage/"tests.xml";junit.write_text('<testsuite tests="1"><testcase name="fixture"/></testsuite>')
        out,err=StringIO(),StringIO()
        with redirect_stdout(out),redirect_stderr(err):
            status=verify([str(self.root),"--base",base,"--head",head,"--test-head",head,
                           "--junit",str(junit),"--plan",str(plan_path)])
        self.assertEqual(status,1,err.getvalue())
        self.assertEqual(json.loads(out.getvalue())["unresolvedTargets"],1)

    def test_brain_payload_is_synthetic_only(self):
        plan={"proposals":[{"rule":"PERF001","location":{"path":"SECRET.py"}}]}
        task=brain_task(plan,"synthetic-demo")
        self.assertEqual(task["origen"],"chatgpt")
        self.assertNotIn("SECRET",json.dumps(task))
        with self.assertRaises(ValueError):
            brain_task(plan,"customer")
