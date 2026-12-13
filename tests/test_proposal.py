import json
from contextlib import redirect_stdout, redirect_stderr
from hashlib import sha256
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
from unittest import TestCase

from ai_code_auditor.__main__ import main as audit
from ai_code_auditor.handoff import canonical, capture
from ai_code_auditor.proposal import proposal, main
from ai_code_auditor.triage import inventory, decisions, prepare


ALIAS = "p-0123456789abcdef"
SOURCE = "import time\nimport pickle\nasync def job():\n    time.sleep(1)\ndef decode(data):\n    return pickle.loads(data)\n"


class ProposalTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)/"repo"
        self.root.mkdir()
        self.out = Path(tmp.name)/"evidence"
        self.out.mkdir()
        self.git("init", "-q")
        (self.root/"quiet").mkdir()
        (self.root/"quiet"/"app.py").write_text("pass\n", encoding="utf-8")
        (self.root/"private-source.py").write_text("pass\n", encoding="utf-8")
        self.before = self.commit()
        (self.root/"private-source.py").write_text(SOURCE, encoding="utf-8")
        self.head = self.commit()
        self.inv = inventory(self.root, self.head, ("python",))
        self.target = self.inv["findings"][0]["fingerprint"]
        self.decision = self.out/"decisions.json"
        self.plan = self.out/"plan.json"
        self.manifest = self.out/"manifest.json"
        self.code = self.out/"code.json"
        self.make_plan()
        self.audit_report(self.root)
        self.write_manifest()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), "-c", "user.name=Fixture",
                                        "-c", "user.email=fixture@example.invalid", *args],
                                       stderr=subprocess.DEVNULL, text=True).strip()

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def make_plan(self, targets=None):
        rows = [{"fingerprint": x["fingerprint"], "verdict": "confirmed", "severity": "medium",
                 "evidence": "PRIVATE-REVIEW-EVIDENCE", "test": "PRIVATE-TEST", "action": "PRIVATE-ACTION"}
                for x in self.inv["findings"]]
        self.decision.write_text(json.dumps({"schemaVersion": 1, "kind": "aca-triage-decisions",
                                            "inventoryId": self.inv["inventoryId"], "decisions": rows}), encoding="utf-8")
        raw = self.decision.read_bytes()
        doc = prepare(self.inv, decisions(raw, self.inv), targets or [self.target], sha256(raw).hexdigest())
        self.plan.write_text(json.dumps(doc), encoding="utf-8")

    def audit_report(self, root):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = audit([str(root), "--git-base", self.before, "--git-head", self.head,
                            "--format", "json"])
        self.assertIn(status, (0, 1), err.getvalue())
        self.code.write_text(out.getvalue(), encoding="utf-8")

    def write_manifest(self):
        self.manifest.write_text(json.dumps({
            "schemaVersion": 1, "project": "private-project", "commit": self.head,
            "required": ["code", "security"],
            "evidence": [{"channel": "code", "commit": self.head, "path": "code.json"}],
        }), encoding="utf-8")

    def get(self, project="private-project", alias=ALIAS):
        return proposal(self.root, self.head, ("python",), 100, self.decision,
                        self.plan, self.manifest, project, alias)

    def test_exact_projection_and_stable_identity(self):
        p = self.get()
        self.assertEqual(self.get(), p)
        self.assertEqual(p["captureId"], capture(self.manifest, "private-project", ALIAS)["captureId"])
        self.assertEqual(p["targetFingerprint"], self.target)
        self.assertEqual(p["base"], self.head)
        self.assertEqual(p["planSha256"], sha256(self.plan.read_bytes()).hexdigest())
        self.assertEqual(p["decisionSha256"], sha256(self.decision.read_bytes()).hexdigest())
        self.assertEqual(p["rule"], "SEC002")
        self.assertFalse(p["authorizesExecution"])
        self.assertFalse(p["provenanceVerified"])
        self.assertEqual(p["captureBinding"], "same-revision-count-only")
        self.assertEqual(p["reviewedSeverity"], "medium")
        payload = dict(p)
        key = payload.pop("proposalId")
        self.assertEqual(key, sha256(canonical(payload)).hexdigest())
        for excluded in ("private-source.py", "private-project", "PRIVATE-REVIEW", "PRIVATE-TEST", "PRIVATE-ACTION", "location", "scanRoot"):
            self.assertNotIn(excluded, json.dumps(p))

    def test_tampered_plan_or_changed_review_bytes_rejected(self):
        raw = self.plan.read_bytes()
        for change in (lambda d: d.update(schemaVersion=True),
                       lambda d: d["proposals"][0]["location"].update(path="other.py"),
                       lambda d: d["proposals"][0]["requiredEvidence"].clear(),
                       lambda d: d["proposals"][0]["operatorDecision"].update(severity="low")):
            d = json.loads(raw)
            change(d)
            self.plan.write_text(json.dumps(d), encoding="utf-8")
            with self.assertRaises(ValueError):
                self.get()
        self.plan.write_bytes(raw)
        self.decision.write_bytes(self.decision.read_bytes()+b"\n")
        with self.assertRaises(ValueError):
            self.get()

    def test_multi_target_and_nonmatching_capture_rejected(self):
        self.make_plan([x["fingerprint"] for x in self.inv["findings"]])
        with self.assertRaises(ValueError):
            self.get()
        self.make_plan()
        self.audit_report(self.root/"quiet")
        with self.assertRaises(ValueError):
            self.get()

    def test_project_mismatch_and_cli_fail_closed(self):
        with self.assertRaises(ValueError):
            self.get("wrong")
        args = [str(self.root), "--commit", self.head, "--decisions", str(self.decision),
                "--plan", str(self.plan), "--manifest", str(self.manifest),
                "--expected-project", "private-project", "--alias", ALIAS]
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(args), 0, err.getvalue())
        self.assertEqual(json.loads(out.getvalue()), self.get())
        self.plan.write_text("{}", encoding="utf-8")
        out = StringIO()
        with redirect_stdout(out), redirect_stderr(StringIO()):
            self.assertEqual(main(args), 2)
        self.assertEqual(out.getvalue(), "")
