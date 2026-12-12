from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase

from ai_code_auditor.__main__ import main
from ai_code_auditor.scan import audit_local, read_regular
from ai_code_auditor.review import agreement


class ValidationTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
        return path

    def cli(self, *args, status=0):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([str(self.root), *args])
        self.assertEqual(code, status, err.getvalue())
        if status == 2:
            self.assertEqual(out.getvalue(), "")
            return err.getvalue()
        return out.getvalue()

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.root), "-c", "user.name=Test",
             "-c", "user.email=test@example.invalid", *args],
            stderr=subprocess.DEVNULL, text=True,
        ).strip()

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "test fixture")
        return self.git("rev-parse", "HEAD")

    def test_security_signals_and_bound_aliases(self):
        self.write("app.py", """import subprocess as proc
import pickle
def run():
    proc.run("fixed", shell=True)
    pickle.loads(payload)
    proc.run(["fixed"], shell=False)
def shadowed(proc, pickle):
    proc.run("fixed", shell=True)
    pickle.loads(payload)
""")
        report = json.loads(self.cli("--format", "json", "--fail-on", "high", status=1))
        self.assertEqual([f["rule"] for f in report["findings"]], ["SEC001", "SEC002"])
        self.assertEqual(report["blocking"], 2)

    def test_comprehensions_and_shadowing(self):
        self.write("app.py", """import time
async def run(items):
    values = [db.execute(item) for item in items]
    shadowed = [time.sleep(1) for time in items]
    time.sleep(1)
""")
        self.assertEqual([f.rule for f in audit_local(self.root).findings], ["PERF002", "PERF001"])

    def test_git_comparison_ignores_dirty_checkout(self):
        self.git("init", "-q")
        self.write("main.py", "import time\nasync def job():\n    time.sleep(1)\n")
        base = self.commit()
        self.write("main.py", "import time\nasync def job():\n    time.sleep(1)\n    time.sleep(1)\n")
        head = self.commit()
        self.write("main.py", "pass\n")
        report = json.loads(self.cli("--git-base", base, "--git-head", head, "--format", "json", status=1))
        self.assertEqual((report["total"], report["existing"], report["new"]), (2, 1, 1))
        self.assertEqual(report["head"], head)
        self.assertEqual(report["baseCoverage"], {"python": 1})
        self.assertIn("commit SHA", self.cli("--git-base", "main", "--git-head", head, status=2))

    def test_git_rejects_malformed_source_at_target_revision(self):
        self.git("init", "-q")
        self.write("main.py", "pass\n")
        base = self.commit()
        self.write("main.py", "if :\n")
        head = self.commit()
        self.write("main.py", "pass\n")
        self.cli("--git-base", base, "--git-head", head, status=2)

    def test_sarif_and_threshold(self):
        self.write("file with space.py", "import time\nasync def job():\n    time.sleep(1)\n")
        report = json.loads(self.cli("--fail-on", "high", "--format", "sarif"))
        item = report["runs"][0]["results"][0]
        self.assertEqual(report["version"], "2.1.0")
        self.assertEqual(item["ruleId"], "PERF001")
        self.assertEqual(item["properties"]["blocking"], False)
        self.assertEqual(item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "file%20with%20space.py")

    def test_baseline_language_scope_and_strict_json(self):
        self.write("main.py", "pass\n")
        path = self.root / "baseline.json"
        self.cli("--write-baseline", str(path))
        self.assertEqual(json.loads(path.read_text())["version"], 2)
        self.cli("--languages", "python,php", "--baseline", str(path), status=2)
        path.write_text('{"version":1,"version":1,"fingerprints":[]}')
        self.cli("--baseline", str(path), status=2)

    def test_consensus_is_not_a_waiver(self):
        self.write("app.py", "import time\nasync def job():\n    time.sleep(1)\n")
        report = json.loads(self.cli("--format", "json", status=1))
        ref = report["findings"][0]["ref"]
        reply = {"ref": ref, "verdict": "benign", "severity": "none",
                 "evidence": "Local fixture", "test": "Verify scheduler", "action": "Investigate"}
        a = self.write("a.json", json.dumps({"reviews": [reply]}))
        b = self.write("b.json", json.dumps({"reviews": [dict(reply, verdict="confirmed", severity="high")]}))
        result = json.loads(self.cli("--validate-review", str(a), "--validate-review", str(b), "--format", "json", status=1))
        self.assertEqual(result["reviewAgreement"], {"responses": 2, "agreements": 0, "disagreements": [ref]})
        self.assertEqual(result["blocking"], 1)

    def test_file_bound(self):
        path = self.write("large.py", "a" * 100)
        with self.assertRaisesRegex(ValueError, "size limit"):
            read_regular(path, 10)

    def test_exact_duplicates_and_branching_are_review_signals(self):
        body = "\n".join(f"    x = x + {i}" for i in range(10))
        self.write("one.py", "def first(x):\n" + body + "\n    return x\n")
        self.write("two.py", "def second(x):\n    \"different docs\"\n" + body + "\n    return x\n")
        branches = "\n".join(f"    if x == {i}:\n        return {i}" for i in range(12))
        self.write("many.py", "def choose(x):\n" + branches + "\n")
        self.write("small1.py", "def a():\n    return 1\n")
        self.write("small2.py", "def b():\n    return 1\n")
        result = audit_local(self.root)
        self.assertEqual([(f.path, f.rule) for f in result.findings],
                         [("many.py", "MAINT001"), ("one.py", "ARCH002"), ("two.py", "ARCH002")])
