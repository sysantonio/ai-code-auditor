import json
from unittest import TestCase

from ai_code_auditor.analyzers import import_report


class AnalyzerTests(TestCase):
    def run_report(self, provider, doc):
        raw = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
        return import_report(provider, raw)

    def test_phpstan_totals(self):
        doc = {"totals": {"errors": 0, "file_errors": 1}, "errors": [],
               "files": {"private.php": {"errors": 1, "messages": [
                   {"message": "CANARY", "identifier": "argument.type", "line": 2}]}}}
        result = self.run_report("phpstan", doc)
        self.assertEqual(result["signals"][0]["rule"], "argument.type")
        self.assertNotIn("private.php", json.dumps(result))
        self.assertNotIn("CANARY", json.dumps(result))
        doc["totals"]["file_errors"] = 0
        with self.assertRaises(ValueError):
            self.run_report("phpstan", doc)

    def test_psalm_and_ruff(self):
        p = self.run_report("psalm", [{"severity": "error", "type": "InvalidArgument",
                                      "file_name": "src/a.php", "line_from": 4}])
        self.assertEqual(p["status"], "FINDINGS")
        r = self.run_report("ruff", [{"code": "F401", "filename": "a.py", "location": {"row": 1}}])
        self.assertEqual(r["signals"][0]["rule"], "F401")
        self.assertFalse(r["coverageVerified"])
        r = self.run_report("ruff", [{"code": "invalid-syntax", "filename": "a.py", "location": {"row": 1}}])
        self.assertEqual(r["status"], "INCOMPLETE")

    def test_eslint_totals_and_fatal(self):
        row = {"filePath": "a.js", "errorCount": 1, "warningCount": 0, "fatalErrorCount": 0,
               "messages": [{"ruleId": "no-unused-vars", "severity": 2, "line": 2}]}
        self.assertEqual(self.run_report("eslint", [row])["scannedFiles"], 1)
        row["messages"][0] = {"ruleId": None, "severity": 2, "fatal": True, "line": 1}
        row["fatalErrorCount"] = 1
        self.assertEqual(self.run_report("eslint", [row])["status"], "INCOMPLETE")
        with self.assertRaises(ValueError):
            self.run_report("eslint", [row, row])

    def test_clippy_requires_complete_build(self):
        msg = {"reason": "compiler-message", "message": {"level": "warning",
               "code": {"code": "clippy::needless_return"}, "spans": [
                   {"file_name": "src/lib.rs", "line_start": 3, "is_primary": True}]}}
        a = json.dumps(msg).encode() + b"\n"
        self.assertEqual(self.run_report("clippy", a)["status"], "INCOMPLETE")
        b = a + b'{"reason":"build-finished","success":true}\n'
        self.assertEqual(self.run_report("clippy", b)["status"], "FINDINGS")
        self.assertEqual(self.run_report("clippy", b)["signals"][0]["line"], 3)
