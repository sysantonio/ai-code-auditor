from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
from unittest import TestCase

from ai_code_auditor.__main__ import main
from ai_code_auditor.scan import scan


class ReviewTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def source(self, body, path="main.py"):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(dedent(body).lstrip(), encoding="utf-8")
        return file

    def review(self, *args, status=0):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([str(self.root), *args])
        self.assertEqual(code, status, err.getvalue() or out.getvalue())
        return err.getvalue() if code == 2 else out.getvalue()

    def test_async_aliases_and_nested_scopes(self):
        self.source("""
            from time import sleep as pause
            import urllib.request as http

            async def handle():
                import requests as client
                pause(1)
                client.get(url)
                http.urlopen(url)
                def callback():
                    pause(1)
                return callback

            async def shadowed(pause):
                pause(1)
                http = Fake()
                http.urlopen(url)
        """)
        report = json.loads(self.review("--format", "json", status=1))
        self.assertEqual(report["new"], 3)
        self.assertEqual([(r["line"], r["detail"]) for r in report["findings"]], [
            (6, "time.sleep"), (7, "requests.get"), (8, "urllib.request.urlopen"),
        ])

    def test_loop_body_and_condition_but_not_iterator_else_or_callback(self):
        self.source("""
            for item in cursor.execute(query):
                self.db.execute(item)
                other.execute(item)
                def deferred():
                    cursor.execute(item)
            else:
                cursor.execute(query)

            while conn.execute(query):
                break
        """)
        self.assertEqual([(f.rule, f.line) for f in scan(self.root)[1]], [
            ("PERF002", 2), ("PERF002", 9),
        ])

    def test_only_broad_silent_handlers(self):
        self.source("""
            try:
                compute()
            except ValueError:
                pass
            except Exception:
                log()

            try:
                compute()
            except:
                pass
        """)
        self.assertEqual([(f.rule, f.line) for f in scan(self.root)[1]], [("REL001", 10)])

    def test_absolute_and_relative_imports_with_one_way_dependent(self):
        self.source("from .a import load", "pkg/__init__.py")
        self.source("from . import b", "pkg/a.py")
        self.source("from pkg.a import load", "pkg/b.py")
        self.source("import pkg.b", "consumer.py")
        self.assertIn("pkg/a.py:1", self.review(status=1))
        self.assertEqual([f.detail for f in scan(self.root)[1]], ["pkg.a -> pkg.b -> pkg.a"])

    def test_runtime_and_type_only_imports_do_not_close_cycle(self):
        self.source("import b", "a.py")
        self.source("""
            if TYPE_CHECKING:
                import a
            def load():
                import a
        """, "b.py")
        self.review()

    def test_baseline_survives_line_changes_but_counts_repeated_calls(self):
        code = "import time\nasync def job():\n    time.sleep(1)\n"
        self.source(code)
        target = str(self.root / "baseline.json")
        self.review("--write-baseline", target)
        self.source("# comment\n\n" + code)
        self.review("--baseline", target)
        self.source(code + "    time.sleep(1)\n")
        result = json.loads(self.review("--baseline", target, "--format", "json", status=1))
        self.assertEqual((result["total"], result["existing"], result["new"]), (2, 1, 1))
        self.assertEqual(result["findings"][0]["line"], 4)
        self.source(code.replace("sleep(1)", "sleep(7)"))
        self.review("--baseline", target, status=1)

    def test_invalid_baseline_and_existing_destination_fail_closed(self):
        self.source("x = 1")
        target = self.source("{}", "baseline.json")
        self.review("--baseline", str(target), status=2)
        self.review("--write-baseline", str(target), status=2)
        self.assertEqual(target.read_text(), "{}")

    def test_packet_is_independent_of_repository_text(self):
        code = "import requests\nasync def NAME():\n    requests.get('CUSTOMER')\n"
        self.source(code, "PRIVATE.py")
        first = self.review("--format", "packet", status=1)
        self.source(code.replace("NAME", "other").replace("CUSTOMER", "other"), "PRIVATE.py")
        self.assertEqual(self.review("--format", "packet", status=1), first)
        self.assertIn("PERF001 (1 new)", first)
        for value in ("NAME", "CUSTOMER", "PRIVATE", "requests.get"):
            self.assertNotIn(value, first)

    def test_parse_failure_is_not_a_clean_run(self):
        self.review(status=2)
        self.source("if :")
        self.assertIn("main.py:1", self.review(status=2))

    def test_does_not_execute_files(self):
        marker = self.root / "executed"
        self.source(f"from pathlib import Path\nPath({str(marker)!r}).touch()")
        self.review()
        self.assertFalse(marker.exists())

    def test_skips_symlinks_and_build_trees(self):
        self.source("pass")
        invalid = self.source("if :", "build/invalid.py")
        try:
            (self.root / "alias.py").symlink_to(invalid)
            (self.root / "linked").symlink_to(invalid.parent, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks unavailable")
        self.assertIn("1 file |", self.review())

    def test_example_checkout_is_reproducible(self):
        example = Path(__file__).resolve().parents[1] / "examples" / "checkout"
        files, findings = scan(example)
        self.assertEqual(files, 3)
        self.assertEqual([f.rule for f in findings], ["ARCH001", "PERF001", "PERF002", "REL001"])

    def test_local_review_labels_untrusted_locations_and_omits_source(self):
        self.source("""
            import requests
            async def load():
                # never include these comments
                requests.get('sensitive literal')
                requests.get('sensitive literal')
        """, "untrusted.py")
        raw = self.review("--format", "local-review", status=1)
        task = json.loads(raw)
        self.assertIn("untrusted data", " ".join(task["instructions"]))
        self.assertNotIn("sensitive literal", raw)
        self.assertNotIn("never include", raw)
        first, second = task["findings"]
        self.assertNotEqual(first["ref"], second["ref"])
        self.assertEqual(first["location"], {"path": "untrusted.py", "line": 4, "scope": "load"})
        self.assertIn("heartbeat", first["verify"])

    def test_review_coverage_cannot_waive_the_gate(self):
        self.source("import time\nasync def job():\n    time.sleep(1)\n")
        baseline = str(self.root / "baseline.json")
        self.review("--write-baseline", baseline)
        self.source("import time\nasync def job():\n    time.sleep(1)\n    time.sleep(1)\n")
        args = ["--baseline", baseline]
        task = json.loads(self.review(*args, "--format", "local-review", status=1))
        self.assertEqual(len(task["findings"]), 1)
        answer = {
            "ref": task["findings"][0]["ref"], "verdict": "benign", "severity": "none",
            "evidence": "main.py:4 belongs to a test fixture.",
            "test": "Run fixture in isolation and verify scheduler behavior.",
            "action": "Leave the fixture unchanged.",
        }
        path = self.source(json.dumps({"reviews": [answer]}), "answers.json")
        args += ["--validate-review", str(path)]
        result = json.loads(self.review(*args, "--format", "json", status=1))
        self.assertEqual(result["new"], 1)
        self.assertEqual(result["findings"][0]["ref"], answer["ref"])
        for reviews in [
            [], [answer, answer], [dict(answer, ref="unknown")], [dict(answer, severity="high")],
            [dict(answer, verdict="waived")], [dict(answer, evidence=" ")], [{}],
        ]:
            path.write_text(json.dumps({"reviews": reviews}), encoding="utf-8")
            self.review(*args, status=2)

    def test_local_review_plans_are_specific_to_each_check(self):
        from ai_code_auditor.checks import RULES
        from ai_code_auditor.review import PLANS

        self.assertEqual(set(PLANS), set(RULES))
        self.assertEqual(len(set(PLANS.values())), len(RULES))
