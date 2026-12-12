from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from ai_code_auditor.__main__ import main as audit
from ai_code_auditor.verify import main as verify


class LocalIntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), "-c", "user.name=Fixture",
                                        "-c", "user.email=fixture@example.invalid", *args],
                                       stderr=subprocess.DEVNULL, text=True).strip()

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def run_cli(self, command, args, expected):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = command(args)
        self.assertEqual(code, expected, err.getvalue())
        return json.loads(out.getvalue()) if out.getvalue() else None

    def test_mcp_stdio_allowlist_and_no_source_execution(self):
        (self.root / "app.py").write_text(
            "import time\nasync def secret_canary():\n    time.sleep(1)\n"
            "raise RuntimeError('must never execute')\n", encoding="utf-8")
        calls = [
            {"jsonrpc":"2.0","id":0,"method":"tools/list"},
            {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}},
            {"jsonrpc":"2.0","method":"notifications/initialized"},
            {"jsonrpc":"2.0","id":2,"method":"tools/list"},
            {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"audit_project","arguments":{"project":"demo"}}},
            {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"audit_project","arguments":{"project":"../other"}}},
            {"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"audit_project","arguments":{"project":"demo","command":"run"}}},
        ]
        result = subprocess.run([sys.executable, "-m", "ai_code_auditor.mcp", "--root", "demo="+str(self.root)],
                                input="\n".join(map(json.dumps, calls))+"\n", text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = {r["id"]:r for r in map(json.loads, result.stdout.splitlines())}
        self.assertEqual(rows[0]["error"]["code"], -32002)
        self.assertEqual(rows[1]["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual(rows[2]["result"]["tools"][0]["name"], "audit_project")
        payload = json.loads(rows[3]["result"]["content"][0]["text"])
        self.assertEqual(payload["rules"], {"PERF001": 1})
        self.assertEqual(payload["verdict"], "BLOCK")
        self.assertTrue(rows[4]["result"]["isError"])
        self.assertTrue(rows[5]["result"]["isError"])
        self.assertNotIn("secret_canary", result.stdout)
        self.assertNotIn(str(self.root), result.stdout)

    def test_base_policy_cannot_be_weakened_by_candidate(self):
        self.git("init", "-q")
        (self.root / "domain").mkdir()
        (self.root / "domain" / "service.py").write_text("pass\n", encoding="utf-8")
        policy = self.root / "architecture.json"
        policy.write_text(json.dumps({"version":1,"boundaries":[
            {"id":"domain","language":"python","from":"domain","deny":"infrastructure"}]}))
        base = self.commit()
        policy.write_text(json.dumps({"version":1,"boundaries":[
            {"id":"domain","language":"python","from":"domain","deny":"unrelated"}]}))
        (self.root / "domain" / "service.py").write_text("import infrastructure.db\n", encoding="utf-8")
        head = self.commit()
        report = self.run_cli(audit, [str(self.root), "--git-base", base, "--git-head", head,
                                     "--architecture-base", "architecture.json", "--format","json"], 1)
        self.assertEqual([x["rule"] for x in report["findings"]], ["ARCH003"])

    def test_revision_bound_fix_with_executed_test_fixture(self):
        self.git("init", "-q")
        app = self.root / "app.py"
        app.write_text("import time\nasync def load():\n    time.sleep(0)\n    return 42\n", encoding="utf-8")
        base = self.commit()
        app.write_text("import asyncio\nasync def load():\n    await asyncio.sleep(0)\n    return 42\n", encoding="utf-8")
        head = self.commit()
        # This controlled fixture actually executes the reviewed candidate. The auditor itself never runs it.
        test = subprocess.run([sys.executable, "-c", "import asyncio,app; assert asyncio.run(app.load()) == 42"],
                              cwd=self.root, capture_output=True, timeout=10)
        self.assertEqual(test.returncode, 0, test.stderr)
        report = self.root / "tests.xml"
        report.write_text('<testsuite tests="1" failures="0"><testcase name="async-contract"/></testsuite>')
        args = [str(self.root),"--base",base,"--head",head,"--test-head",head,"--junit",str(report)]
        result = self.run_cli(verify, args, 0)
        self.assertEqual(result["verdict"], "REVIEW")
        self.assertEqual(result["removedSignals"], 1)
        self.assertEqual(result["addedSignals"], 0)
        self.assertFalse(result["provenanceVerified"])
        report.write_text('<testsuite><testcase><failure/></testcase></testsuite>')
        self.assertEqual(self.run_cli(verify,args,1)["verdict"],"BLOCK")
        report.write_text('<testsuite><testcase><skipped/></testcase></testsuite>')
        self.assertEqual(self.run_cli(verify,args,2)["verdict"],"INCOMPLETE")


    def test_expired_exception_blocks_existing_and_proposed_policy_is_ignored(self):
        self.git("init", "-q")
        app = self.root / "app.py"
        app.write_text("import time\nasync def job():\n    time.sleep(1)\n", encoding="utf-8")
        full = self.run_cli(audit, [str(self.root),"--format","json"], 1)
        fingerprint = full["findings"][0]["fingerprint"]
        exceptions = self.root / "exceptions.json"
        row = {"id":"legacy", "fingerprint":fingerprint, "owner":"Maintainer",
               "reason":"Approved fixture with controlled delay","expires":"2000-01-01"}
        exceptions.write_text(json.dumps({"version":1,"exceptions":[row]}))
        base = self.commit()
        exceptions.write_text(json.dumps({"version":1,"exceptions":[dict(row,expires="9999-12-31")]}))
        app.write_text("# layout only\n"+app.read_text())
        head = self.commit()
        result = self.run_cli(audit,[str(self.root),"--git-base",base,"--git-head",head,
            "--exceptions-base","exceptions.json","--format","json"],1)
        self.assertEqual(result["new"],0)
        self.assertEqual(result["policyBlocking"],1)
        self.assertEqual(result["exceptions"][0]["state"],"expired")
        self.assertEqual(result["verdict"],"BLOCK")

    def test_named_reviewers_show_disagreement_without_waiving(self):
        (self.root/"app.py").write_text("import time\nasync def job():\n    time.sleep(1)\n")
        report=self.run_cli(audit,[str(self.root),"--format","json"],1)
        ref=report["findings"][0]["ref"]
        response={"ref":ref,"verdict":"benign","severity":"none","evidence":"fixture",
                  "test":"check scheduler","action":"review manually"}
        a,b=self.root/"a.json",self.root/"b.json"
        a.write_text(json.dumps({"reviews":[response]}))
        b.write_text(json.dumps({"reviews":[dict(response,verdict="confirmed",severity="medium")]}))
        result=self.run_cli(audit,[str(self.root),"--format","json","--reviewer","codex="+str(a),
                                   "--reviewer","claude="+str(b)],1)
        self.assertFalse(result["reviewMatrix"]["identityVerified"])
        self.assertEqual(result["reviewMatrix"]["disagreements"][0]["decisions"]["codex"],["benign","none"])
        self.assertEqual(result["blocking"],1)
