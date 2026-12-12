from collections import Counter
import importlib.util
import json
from pathlib import Path
import tempfile
from unittest import TestCase, skipUnless

from ai_code_auditor.scan import audit_local
from ai_code_auditor.native import LANGUAGES

HAS_NATIVE = importlib.util.find_spec("tree_sitter") is not None


@skipUnless(HAS_NATIVE, "install multilang extra for native parser tests")
class NativeTests(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, name, source):
        (self.root / name).write_text(source, encoding="utf-8")

    def test_all_languages_with_positive_and_negative_controls(self):
        self.write("app.php", """<?php
function fetchItems($db, $items) {
    foreach ($items as $item) {
        $db->execute($item);
    }
    try { load(); } catch (Exception $e) { /* deliberate fixture */ }
    shell_exec('constant fixture');
}
function clean($db) { $db->execute('SELECT 1'); }
""")
        self.write("app.js", """async function fetchAll(items) {
    for (const item of items) { await load(item); }
    try { load(); } catch (err) { /* fixture */ }
}
async function clean() {
    await load(1);
    try { load(); } catch (err) { throw err; }
}
""")
        self.write("app.ts", """async function loadAll(ids: number[]) {
    for (const id of ids) { await fetchItem(id); }
    try { fetchItem(1); } catch (error) {}
}
async function clean() { await fetchItem(1); }
""")
        self.write("app.tsx", """const view = <section>Example</section>;
async function clean() { await fetchItem(1); }
""")
        self.write("main.go", """package demo
func run() {
    for i := 0; i < 10; i++ {
        defer closeItem(i)
        func() { defer closeItem(i) }()
    }
    defer closeItem(0)
}
""")
        self.write("lib.rs", """fn run() { let n = Some(1).unwrap(); }
fn clean() -> Option<i32> { Some(1) }
""")
        self.write("Main.java", """class Main {
    void run(java.sql.Statement stmt, int[] ids) throws Exception {
        for (int id : ids) { stmt.executeQuery("SELECT 1"); }
        try { runJob(); } catch (Exception e) { /* ignored */ }
        stmt.executeQuery("SELECT 1");
    }
}
""")
        self.write("safe.py", "x = 1\n")
        report = audit_local(self.root, LANGUAGES)
        self.assertEqual(report.coverage, {
            "go": 1, "java": 1, "javascript": 1, "php": 1,
            "python": 1, "rust": 1, "typescript": 2,
        })
        counts = Counter(f.rule for f in report.findings)
        self.assertEqual(counts, {"PERF003": 2, "REL002": 4,
                                  "PERF004": 1, "SEC003": 1, "PERF005": 1,
                                  "REL003": 1, "PERF006": 1}, report.findings)

    def test_bad_native_source_is_incomplete(self):
        self.write("broken.ts", "function {")
        with self.assertRaisesRegex(ValueError, "syntax"):
            audit_local(self.root, ("typescript",))

    def test_native_fingerprints_are_stable_across_comments_and_lines(self):
        source = "async function run(xs) { for (const x of xs) { await load(x); } }"
        self.write("app.js", source)
        a = audit_local(self.root, ("javascript",)).findings
        self.write("app.js", "// shifted\n" + source.replace("await load(x)", "await /* comment */ load(x)"))
        b = audit_local(self.root, ("javascript",)).findings
        self.assertEqual(len(a), 1)
        self.assertEqual([x.fingerprint for x in a], [x.fingerprint for x in b])
        self.assertNotEqual(a[0].line, b[0].line)

    def test_comments_and_strings_are_not_code(self):
        self.write("app.php", """<?php
// shell_exec('anything')
function run() { $example = "shell_exec('anything')"; }
""")
        self.write("app.js", """const sample = "await load(item)";
async function run(xs) {
    for (const x of xs) { const f = async () => { await load(x); }; }
}
""")
        self.assertFalse(audit_local(self.root, ("php", "javascript")).findings)
