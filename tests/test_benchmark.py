from contextlib import redirect_stdout, redirect_stderr
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from ai_code_auditor.benchmark import compare, main

BASE, HEAD = "a"*40, "b"*40


def snap(commit, times, queries=None):
    return {"schemaVersion": 1, "kind": "aca-benchmark-snapshot", "commit": commit,
            "environmentSha256": "c"*64,
            "workloads": [{"id": "schedule-5000", "definitionSha256": "d"*64,
                           "elapsedNs": times, "queries": queries}]}


def encoded(doc):
    return json.dumps(doc).encode()


class BenchmarkTests(TestCase):
    def compare_docs(self, old, new, **kwargs):
        return compare(encoded(old), encoded(new), BASE, HEAD, **kwargs)

    def test_synthetic_improvement_and_projection(self):
        old = snap(BASE, [8_960_000_000]*5, [15000]*5)
        new = snap(HEAD, [149_000_000]*5, [3]*5)
        report = self.compare_docs(old, new, require_queries=True)
        self.assertEqual(report["verdict"], "REVIEW")
        row = report["workloads"][0]
        self.assertEqual(row["before"]["medianNs"], 8_960_000_000)
        self.assertEqual(row["after"]["medianNs"], 149_000_000)
        self.assertEqual(row["queriesBefore"]["max"], 15000)
        self.assertEqual(row["queriesAfter"]["max"], 3)
        self.assertAlmostEqual(row["medianChangePercent"], -98.337, places=3)
        self.assertIsNone(row["before"]["p95NearestRankNs"])
        self.assertFalse(report["provenanceVerified"])
        self.assertNotIn("elapsedNs", json.dumps(report))

    def test_exact_budget_and_query_regression(self):
        old = snap(BASE, [100]*5, [1]*5)
        new = snap(HEAD, [110]*5, [1]*5)
        self.assertEqual(self.compare_docs(old, new)["verdict"], "REVIEW")
        new["workloads"][0]["elapsedNs"] = [111]*5
        new["workloads"][0]["queries"] = [1, 1, 1, 1, 2]
        row = self.compare_docs(old, new)["workloads"][0]
        self.assertEqual(row["verdict"], "BLOCK")
        self.assertEqual(row["blockingReasons"],
                         ["median-duration-regression", "max-query-count-regression"])

    def test_missing_and_mismatched_samples(self):
        old = snap(BASE, [100]*5, [3]*5)
        new = snap(HEAD, [1]*4)
        row = self.compare_docs(old, new)["workloads"][0]
        self.assertEqual(row["verdict"], "INCOMPLETE")
        self.assertEqual(row["incompleteReasons"],
                         ["insufficient-samples", "sample-count-mismatch", "query-coverage-mismatch"])
        self.assertIsNone(row["medianChangePercent"])
        report = self.compare_docs(snap(BASE, [100]*5), snap(HEAD, [90]*5), require_queries=True)
        self.assertEqual(report["verdict"], "INCOMPLETE")

    def test_known_block_preserves_incomplete_evidence(self):
        old = snap(BASE, [100]*5, [3]*5)
        new = snap(HEAD, [150]*5)
        report = self.compare_docs(old, new)
        self.assertEqual(report["verdict"], "BLOCK")
        self.assertEqual(report["blockingWorkloads"], ["schedule-5000"])
        self.assertEqual(report["incompleteWorkloads"], ["schedule-5000"])

    def test_p95_and_even_median(self):
        old = snap(BASE, list(range(1,21)))
        new = snap(HEAD, list(range(1,21)))
        row = self.compare_docs(old, new)["workloads"][0]
        self.assertEqual(row["before"]["medianNs"], 10.5)
        self.assertEqual(row["after"]["p95NearestRankNs"], 19)

    def test_invalid_identity_coverage_and_values(self):
        old, good = snap(BASE, [100]*5), snap(HEAD, [90]*5)
        variants = [
            ("commit", BASE), ("environmentSha256", "e"*64),
            ("schemaVersion", True), ("kind", "other"),
        ]
        for key, value in variants:
            new = deepcopy(good)
            new[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.compare_docs(old, new)
        for key, value in [
            ("definitionSha256", "e"*64), ("id", "another"),
            ("elapsedNs", [True]*5), ("elapsedNs", [0]*5),
            ("queries", [1]), ("queries", [True]*5), ("unexpected", "text"),
        ]:
            new = deepcopy(good)
            new["workloads"][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.compare_docs(old, new)
        new = deepcopy(good)
        new["workloads"].append(deepcopy(new["workloads"][0]))
        with self.assertRaises(ValueError):
            self.compare_docs(old, new)

    def test_cli_and_invalid_json(self):
        with TemporaryDirectory() as tmp:
            a, b = Path(tmp)/"before.json", Path(tmp)/"after.json"
            a.write_bytes(encoded(snap(BASE, [100]*5)))
            b.write_bytes(encoded(snap(HEAD, [200]*5)))
            args = [str(a), str(b), "--base-commit", BASE, "--head-commit", HEAD]
            out = StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(args), 1)
            self.assertEqual(json.loads(out.getvalue())["verdict"], "BLOCK")
            b.write_bytes(b'{"kind":"a","kind":"b"}')
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(main(args), 2)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("incomplete", err.getvalue())
