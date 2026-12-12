from contextlib import redirect_stdout, redirect_stderr
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ai_code_auditor.evidence import inventory, osv, semgrep, main
from ai_code_auditor.verify import junit


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def jsonfile(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def test_composer_inventory_and_osv_coverage(self):
        lock = self.jsonfile("composer.lock", {
            "packages": [{"name": "vendor/orders", "version": "v1.2.3"}],
            "packages-dev": [{"name": "vendor/tests", "version": "2.0.0"}],
        })
        expected = inventory(lock)
        self.assertEqual(expected["sha256"], sha256(lock.read_bytes()).hexdigest())
        first = {"package": {"ecosystem": "Packagist", "name": "vendor/orders", "version": "1.2.3"},
                 "vulnerabilities": [{"id": "TEST-ADVISORY-1", "details": "PRIVATE_CANARY"}]}
        second = {"package": {"ecosystem": "Packagist", "name": "vendor/tests", "version": "2.0.0"}}
        report = {"results": [{"source": {"type": "lockfile", "path": "/tmp/composer.lock"},
                               "packages": [first, second]}]}
        result = osv(report, expected)
        self.assertEqual(result["status"], "FINDINGS")
        self.assertEqual(result["reportedPackages"], 2)
        self.assertEqual(result["signals"][0]["advisory"], "TEST-ADVISORY-1")
        self.assertNotIn("PRIVATE_CANARY", json.dumps(result))
        report["results"][0]["packages"].pop()
        self.assertEqual(osv(report, expected)["status"], "INCOMPLETE")
        first["package"]["version"] = "9.0.0"
        with self.assertRaises(ValueError):
            osv(report, expected)

    def test_registry_lock_formats(self):
        lock = self.jsonfile("package-lock.json", {"lockfileVersion": 3, "packages": {
            "": {"version": "1.0.0"},
            "node_modules/@scope/lib": {"version": "2.3.4"},
            "node_modules/outer/node_modules/lib": {"version": "3.1.0"},
        }})
        self.assertEqual(inventory(lock)["packages"], {("npm", "@scope/lib", "2.3.4"), ("npm", "lib", "3.1.0")})
        lock = self.root / "Cargo.lock"
        lock.write_text('version = 4\n[[package]]\nname = "app"\nversion = "1.0.0"\n'
                        '[[package]]\nname = "serde"\nversion = "1.0.1"\n'
                        'source = "registry+https://github.com/rust-lang/crates.io-index"\n', encoding="utf-8")
        self.assertEqual(inventory(lock)["packages"], {("crates.io", "serde", "1.0.1")})
        lock.write_text('[[package]]\nname = "other"\nversion = "1.0.0"\nsource = "git+https://example.invalid/repo"\n')
        with self.assertRaises(ValueError):
            inventory(lock)

    def test_semgrep_evidence_is_projected_and_fails_incomplete(self):
        report = {"results": [{"check_id": "local.review", "path": "private/file.py",
                               "start": {"line": 4}, "extra": {"severity": "WARNING", "message": "PRIVATE_CANARY"}}],
                  "paths": {"scanned": ["private/file.py"]}, "errors": []}
        result = semgrep(report)
        self.assertEqual(result["status"], "FINDINGS")
        self.assertNotIn("PRIVATE_CANARY", json.dumps(result))
        self.assertNotIn("private/file.py", json.dumps(result))
        report["errors"] = [{"message": "parser failure"}]
        self.assertEqual(semgrep(report)["status"], "INCOMPLETE")
        report["paths"]["scanned"] = ["other.py"]
        with self.assertRaises(ValueError):
            semgrep(report)

    def test_cli_no_findings_is_review_not_pass(self):
        report = self.jsonfile("semgrep.json", {"results": [], "errors": [], "paths": {"scanned": ["one.py"]}})
        out = StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["--semgrep", str(report)]), 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["verdict"], "REVIEW")
        self.assertFalse(data["provenanceVerified"])
        self.assertEqual(data["providers"][0]["reportSha256"], sha256(report.read_bytes()).hexdigest())
        lock = self.jsonfile("composer.lock", {"packages": [{"name": "vendor/lib", "version": "1.0.0"}]})
        out = StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["--lock", str(lock)]), 2)
        self.assertEqual(json.loads(out.getvalue())["verdict"], "INCOMPLETE")

    def test_junit_checks_counts_and_rejects_entities(self):
        good = b'<testsuites tests="2" failures="1"><testsuite tests="2"><testcase name="a"/><testcase name="b"><failure/></testcase></testsuite></testsuites>'
        self.assertEqual(junit(good), {"tests": 2, "failed": 1, "skipped": 0})
        self.assertEqual(junit(b'<testsuite><testcase><skipped/></testcase></testsuite>')["skipped"], 1)
        for raw in [b'<testsuite tests="2"><testcase/></testsuite>',
                    b'<testsuite/>', b'<testsuites><testcase/></testsuites>',
                    b'<!DOCTYPE testsuite><testsuite><testcase/></testsuite>',
                    b'<testsuite><testcase><failure/><skipped/></testcase></testsuite>']:
            with self.assertRaises(ValueError):
                junit(raw)
