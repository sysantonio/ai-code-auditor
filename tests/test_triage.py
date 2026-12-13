import json
from collections import Counter
from contextlib import redirect_stdout, redirect_stderr
from hashlib import sha256
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
from unittest import TestCase

from ai_code_auditor.git_source import audit_git
from ai_code_auditor.plan import validate_plan
from ai_code_auditor.triage import inventory, decisions, classification, prepare, main
from ai_code_auditor.verify import main as verify


SOURCE = """import time
import pickle
async def job():
    time.sleep(1)
def decode(data):
    return pickle.loads(data)
"""
FIXED = """import time
import json
async def job():
    time.sleep(1)
def decode(data):
    return json.loads(data)
"""


class TriageTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)/"repo"
        self.root.mkdir()
        self.out = Path(tmp.name)/"evidence"
        self.out.mkdir()
        self.git("init", "-q")
        self.base = self.commit(SOURCE)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), "-c", "user.name=Fixture",
                                        "-c", "user.email=fixture@example.invalid", *args],
                                       stderr=subprocess.DEVNULL, text=True).strip()

    def commit(self, source, paths=("app.py",)):
        for path in paths:
            p = self.root/path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(source, encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def snapshot(self, limit=100):
        return inventory(self.root, self.base, ("python",), limit)

    def row(self, f, verdict="confirmed", severity="high"):
        return {"fingerprint": f["fingerprint"], "verdict": verdict, "severity": severity,
                "evidence": "Reviewed the synthetic fixture.", "test": "Exercise the expected behavior.",
                "action": "Prepare a focused proposal."}

    def raw(self, inv, rows):
        return json.dumps({"schemaVersion": 1, "kind": "aca-triage-decisions",
                           "inventoryId": inv["inventoryId"], "decisions": rows}).encode()

    def make_plan(self, inv, rows, targets):
        raw = self.raw(inv, rows)
        return prepare(inv, decisions(raw, inv), targets, sha256(raw).hexdigest())

    def test_inventory_exact_commit_priorities_and_dirty_checkout(self):
        current = self.snapshot()
        self.assertEqual([x["rule"] for x in current["findings"]], ["SEC002", "PERF001"])
        self.assertEqual(current["totalSignals"], 2)
        self.assertEqual(current["scanRoot"], ".")
        (self.root/"app.py").write_text("pass\n", encoding="utf-8")
        self.assertEqual(self.snapshot(), current)
        self.assertFalse(current["authorizesExecution"])

    def test_partial_decisions_not_waivers_or_automatic_approval(self):
        inv = self.snapshot()
        first, second = inv["findings"]
        a = decisions(self.raw(inv, [self.row(first, "benign", "none")]), inv)
        out = classification(inv, a)
        self.assertEqual(out["counts"], {"confirmed": 0, "benign": 1, "needs-context": 0, "unreviewed": 1})
        self.assertEqual(out["withoutDecision"], 1)
        self.assertEqual(out["rows"][0]["fingerprint"], second["fingerprint"])
        self.assertFalse(out["changesGate"])
        self.assertFalse(out["authorizesExecution"])
        for target in (first, second):
            with self.assertRaises(ValueError):
                prepare(inv, a, [target["fingerprint"]], "a"*64)
        self.assertEqual(self.snapshot(), inv)

    def test_confirmed_severity_order_and_required_performance_evidence(self):
        inv = self.snapshot()
        first, second = inv["findings"]
        rows = [self.row(first, severity="low"), self.row(second, severity="high")]
        classified = classification(inv, decisions(self.raw(inv, rows), inv))
        self.assertEqual(classified["rows"][0]["fingerprint"], second["fingerprint"])
        plan = self.make_plan(inv, rows, [second["fingerprint"]])
        self.assertEqual(plan["selected"], 1)
        self.assertIn("paired-performance-measurement", plan["proposals"][0]["requiredEvidence"])
        self.assertFalse(plan["authorizesExecution"])

    def test_stale_malformed_or_duplicate_decisions_rejected(self):
        inv = self.snapshot()
        first = self.row(inv["findings"][0])
        for rows in ([first, first], [dict(first, fingerprint="f"*64)],
                     [dict(first, severity="none")], [dict(first, evidence="")],
                     [dict(first, test="a\nb")], [dict(first, extra=True)],
                     [dict(first, verdict=["confirmed"])]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                decisions(self.raw(inv, rows), inv)
        with self.assertRaises(ValueError):
            decisions(self.raw(inv, [first]), self.snapshot(1))
        with self.assertRaises(ValueError):
            decisions(b'{"schemaVersion":1,"schemaVersion":1}', inv)

    def test_selection_bounds_and_ambiguous_occurrences(self):
        limited = self.snapshot(1)
        self.assertEqual(limited["unselectedUnique"], 1)
        report = classification(limited, {})
        self.assertEqual(report["withoutDecision"], 2)
        dup = self.commit("import time\nasync def job():\n    time.sleep(1)\n    time.sleep(1)\n")
        inv = inventory(self.root, dup, ("python",))
        self.assertEqual(inv["selected"], 0)
        self.assertEqual(inv["ambiguousOccurrences"], 2)
        self.assertEqual(classification(inv, {})["withoutDecision"], 2)

    def test_prepared_plan_works_with_exact_candidate_verification(self):
        inv = self.snapshot()
        target = inv["findings"][0]
        plan = self.make_plan(inv, [self.row(target)], [target["fingerprint"]])
        path = self.out/"plan.json"
        path.write_text(json.dumps(plan), encoding="utf-8")
        junit = self.out/"tests.xml"
        junit.write_text('<testsuite tests="1"><testcase name="fixture"/></testsuite>', encoding="utf-8")
        head = self.commit(FIXED)
        args = [str(self.root), "--base", self.base, "--head", head, "--test-head", head,
                "--plan", str(path), "--junit", str(junit)]
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(verify(args), 0, err.getvalue())
        report = json.loads(out.getvalue())
        self.assertEqual(report["targetedSignals"], 1)
        self.assertEqual(report["unresolvedTargets"], 0)
        self.assertEqual(report["verdict"], "REVIEW")
        self.assertEqual(report["planSha256"], sha256(path.read_bytes()).hexdigest())
        self.assertEqual(report["inventoryId"], plan["inventoryId"])
        self.assertEqual(report["decisionSha256"], plan["decisionSha256"])
        self.assertFalse(report["provenanceVerified"])
        junit.write_text('<testsuite tests="1" failures="1"><testcase name="fixture"><failure/></testcase></testsuite>', encoding="utf-8")
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(verify(args), 1)

    def test_plan_cannot_be_reused_for_another_identical_source_root(self):
        base = self.commit(SOURCE, ("a/app.py", "b/app.py"))
        inv = inventory(self.root/"a", base, ("python",))
        target = inv["findings"][0]
        plan = self.make_plan(inv, [self.row(target)], [target["fingerprint"]])
        before = Counter(f.fingerprint for f in audit_git(self.root/"b", base, ("python",)).findings)
        self.assertEqual(before[target["fingerprint"]], 1)
        with self.assertRaises(ValueError):
            validate_plan(plan, base, ("python",), before, root=self.root/"b")
        self.assertEqual(validate_plan(plan, base, ("python",), before, root=self.root/"a"),
                         {target["fingerprint"]})

    def test_cli_classify_and_explicit_prepare(self):
        inv = self.snapshot()
        target = inv["findings"][0]
        path = self.out/"decisions.json"
        path.write_bytes(self.raw(inv, [self.row(target)]))
        common = [str(self.root), "--commit", self.base, "--decisions", str(path)]
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(["classify", *common]), 0, err.getvalue())
        self.assertEqual(json.loads(out.getvalue())["counts"]["confirmed"], 1)
        out = StringIO()
        with redirect_stdout(out), redirect_stderr(StringIO()):
            self.assertEqual(main(["prepare", *common]), 2)
        self.assertEqual(out.getvalue(), "")
        out = StringIO()
        with redirect_stdout(out), redirect_stderr(StringIO()):
            self.assertEqual(main(["prepare", *common, "--target", target["fingerprint"]]), 0)
        self.assertFalse(json.loads(out.getvalue())["authorizesExecution"])
