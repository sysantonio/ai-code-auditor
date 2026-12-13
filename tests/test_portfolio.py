import json
from unittest import TestCase
from tests import test_dependencies_consolidate as fixtures
from ai_code_auditor.portfolio import overview,html

class PortfolioTests(TestCase):
    def setUp(self):
        fixture=fixtures.ConsolidationTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture
        self.root=fixture.root

    def write(self,name,value):
        (self.root/name).write_text(json.dumps(value),encoding="utf-8")

    def test_distinguish_missing_and_not_required(self):
        self.write("first.json",self.fixture.manifest())
        other=self.fixture.manifest(("code",))
        other["project"]="other"
        self.write("other.json",other)
        report=overview({"schemaVersion":1,"manifests":["first.json","other.json"]},self.root)
        self.assertEqual(report["statusCounts"],{"INCOMPLETE":1,"REVIEW":1})
        self.assertEqual(report["uniqueProjects"],2)
        self.assertEqual(report["capturesByProject"][0]["channels"]["security"]["verdict"],"INCOMPLETE")
        self.assertEqual(report["capturesByProject"][1]["channels"]["security"]["verdict"],"NOT_REQUIRED")
        self.assertIn("NOT REQUIRED",html(report))

    def test_duplicate_revision_and_traversal_rejected(self):
        self.write("first.json",self.fixture.manifest())
        self.write("duplicate.json",self.fixture.manifest())
        for paths in (["first.json","duplicate.json"],["../first.json"],["first.json","first.json"]):
            with self.assertRaises(ValueError):
                overview({"schemaVersion":1,"manifests":paths},self.root)
