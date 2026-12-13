import json
from contextlib import redirect_stdout, redirect_stderr
from hashlib import sha256
from io import StringIO
from unittest import TestCase

from ai_code_auditor.handoff import canonical, capture, main
from ai_code_auditor.security import scan_sources
from tests import test_dependencies_consolidate as fixtures

ALIAS = "p-0123456789abcdef"


class HandoffTests(TestCase):
    def setUp(self):
        fixture = fixtures.ConsolidationTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        self.root = fixture.root
        self.path = self.root/"manifest.json"

    def write(self, manifest):
        self.path.write_text(json.dumps(manifest), encoding="utf-8")

    def get(self):
        return capture(self.path, "demo", ALIAS)

    def test_projected_capture_and_missing_distinction(self):
        self.write(self.fixture.manifest())
        row = self.get()
        self.assertEqual(row["verdict"], "INCOMPLETE")
        self.assertEqual(row["projectAlias"], ALIAS)
        self.assertEqual(row["commit"], self.fixture.head)
        self.assertEqual(row["channels"]["security"], {
            "required": True, "verdict": "INCOMPLETE", "records": None,
            "evidenceSha256": None, "revisionBinding": "missing",
        })
        self.assertEqual(row["channels"]["secrets"]["verdict"], "NOT_REQUIRED")
        self.assertIsNone(row["channels"]["secrets"]["records"])
        self.assertEqual(row["channels"]["code"]["records"], 0)
        self.assertIsNotNone(row["channels"]["code"]["evidenceSha256"])
        self.assertFalse(row["provenanceVerified"])
        self.assertFalse(row["crossToolDeduplication"])
        self.assertEqual(self.get(), row)
        digest = row.pop("captureId")
        self.assertEqual(digest, sha256(canonical(row)).hexdigest())
        self.assertNotIn("demo", json.dumps(row))
        self.assertNotIn("code.json", json.dumps(row))
        self.assertNotIn("app.py", json.dumps(row))

    def test_block_and_missing_preserved_without_raw_evidence(self):
        manifest = self.fixture.manifest(("code", "security", "api-regression"))
        token = "ghp_" + "X"*36
        self.fixture.add(manifest, "security",
                         scan_sources([("private-source.php", token.encode())], self.fixture.head))
        self.write(manifest)
        row = self.get()
        self.assertEqual(row["verdict"], "BLOCK")
        self.assertEqual(row["channels"]["security"]["verdict"], "BLOCK")
        self.assertGreater(row["channels"]["security"]["records"], 0)
        self.assertEqual(row["channels"]["api-regression"]["verdict"], "INCOMPLETE")
        for excluded in (token, "private-source.php", "fileRef", "findings", "ruleTotals"):
            self.assertNotIn(excluded, json.dumps(row))

    def test_capture_changes_with_original_evidence_bytes(self):
        self.write(self.fixture.manifest(("code",)))
        old = self.get()
        with (self.root/"code.json").open("a", encoding="utf-8") as f:
            f.write("\n")
        new = self.get()
        self.assertEqual(old["verdict"], new["verdict"])
        self.assertNotEqual(old["captureId"], new["captureId"])

    def test_reject_wrong_alias_project_revision_or_original_report(self):
        self.write(self.fixture.manifest())
        for project, alias in [("other", ALIAS), ("demo", "named-client"), ("demo", "p-ABCDEF0123456789")]:
            with self.subTest(project=project, alias=alias), self.assertRaises(ValueError):
                capture(self.path, project, alias)
        manifest = self.fixture.manifest()
        manifest["evidence"][0]["commit"] = "f"*40
        self.write(manifest)
        with self.assertRaises(ValueError):
            self.get()
        self.write(self.fixture.manifest())
        (self.root/"code.json").write_text('{"kind":"bad"}', encoding="utf-8")
        with self.assertRaises(ValueError):
            self.get()

    def test_cli_valid_incomplete_and_invalid_inputs(self):
        self.write(self.fixture.manifest())
        args = [str(self.path), "--expected-project", "demo", "--alias", ALIAS]
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(args), 2)
        self.assertEqual(json.loads(out.getvalue())["verdict"], "INCOMPLETE")
        self.assertEqual(err.getvalue(), "")
        self.path.write_text('{"project":"demo","project":"other"}', encoding="utf-8")
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(args), 2)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("incomplete", err.getvalue())
