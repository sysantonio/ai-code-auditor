from collections import Counter
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from ai_code_auditor.scan import audit_local

HAS_NATIVE = importlib.util.find_spec("tree_sitter") is not None
PREFIX = r"""<?php
namespace App;
use Illuminate\Http\Request as Incoming;
use Illuminate\Support\Facades\DB as Store;
"""


@skipUnless(HAS_NATIVE, "native PHP parser required")
class PHPHelperTests(TestCase):
    def scan(self, body, extra=""):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"app.php").write_text(PREFIX + extra + "\nclass Service {\n" + body + "\n}",
                                       encoding="utf-8")
            return [f for f in audit_local(root, ("php",)).findings
                    if f.rule in {"PERF010", "SEC007"}]

    def test_query_through_private_chain_and_write_context(self):
        findings = self.scan("""
public function run(array $rows) {
    foreach ($rows as $id) {
        $this->fetch($id);
        $this->save($id);
    }
}
private function fetch(int $id) { return $this->read($id); }
private function read(int $id) { return Store::table('orders')->where('id', $id)->get(); }
private function save(int $id) { return Store::update('UPDATE orders SET active = 1 WHERE id = ?', [$id]); }
""")
        self.assertEqual(Counter(f.rule for f in findings), {"PERF010": 2})
        self.assertEqual(sum("write-or-statement" in f.detail for f in findings), 1)
        self.assertTrue(all(f.scope == r"App\Service.run" for f in findings))

    def test_no_query_for_iterable_callback_retry_or_unknown_dispatch(self):
        self.assertFalse(self.scan("""
public function run(array $rows, $other) {
    foreach ($this->read() as $row) {
        $other->read();
        $this->raw();
        $this->dynamic();
        $this->publicRead();
        $this->cycle();
        Store::transaction(function () { $this->read(); }, 3);
    }
}
private function read() { return Store::select('SELECT 1'); }
private function raw() { return Store::raw('1'); }
private function dynamic() { return $this->missing(); }
public function publicRead() { return Store::select('SELECT 1'); }
private function cycle() { return $this->cycle(); }
"""))

    def test_request_reaches_sql_through_chain(self):
        hits = self.scan("""
public function run(Incoming $r) {
    $text = $r->input('filter');
    return $this->first($text);
}
private function first(string $value) { return $this->second($value); }
private function second(string $value) {
    $sql = 'SELECT ' . $value;
    return Store::select($sql);
}
""")
        self.assertEqual([f.rule for f in hits], ["SEC007"])
        self.assertEqual(hits[0].scope, r"App\Service.run")

    def test_pure_return_into_sql_and_parameter_position(self):
        hits = self.scan("""
public function run(Incoming $r) {
    $sql = $this->build('fixed', $r->query('name'));
    return Store::select($sql);
}
private function build($unused, string $text) { return 'SELECT ' . $text; }
""")
        self.assertEqual([f.rule for f in hits], ["SEC007"])

    def test_safe_binding_fixed_and_rebound_values(self):
        for body, helpers in [
            ("return $this->read($r->input('id'));",
             "private function read($value) { return Store::select('SELECT ?', [$value]); }"),
            ("return $this->read($r->input('id'), 'fixed');",
             "private function read($a, $b) { return Store::select($b); }"),
            ("$text = $r->input('id'); $text = 'fixed'; return $this->read($text);",
             "private function read($value) { return Store::select($value); }"),
            ("$r = other(); return $this->read($r->input('id'));",
             "private function read($value) { return Store::select($value); }"),
            ("return $this->read($r->input('id'));",
             "private function read(int $value) { return Store::select($value); }"),
            ("return $this->read($r->input('id'));",
             "private function read($value) { $value = sanitize($value); return Store::select($value); }"),
            ("return $this->read(value: $r->input('id'));",
             "private function read($value) { return Store::select($value); }"),
            ("return $this->read($r->input('id'));",
             "public function read($value) { return Store::select($value); }"),
            ("return $this->read($r->input('id'));",
             "private function read(&$value) { return Store::select($value); }"),
        ]:
            with self.subTest(body=body, helpers=helpers):
                self.assertFalse(self.scan("public function run(Incoming $r) { "+body+" }\n"+helpers))

    def test_unrelated_same_name_and_fingerprint_stability(self):
        self.assertFalse(self.scan("""
public function run(Incoming $r) { return $this->read($r->input('x')); }
""", "class Other { private function read($x) { return Store::select($x); } }"))
        body = """
public function run(array $rows) { foreach ($rows as $row) { $this->read($row); } }
private function read($x) { return Store::select('SELECT ?', [$x]); }
"""
        a, b = self.scan(body), self.scan("\n// shift\n" + body.replace("$this->read($row)", "$this->read(/* comment */ $row)"))
        self.assertEqual(len(a), 1)
        self.assertEqual([f.fingerprint for f in a], [f.fingerprint for f in b])
        self.assertNotEqual(a[0].line, b[0].line)

    def test_no_cross_trait_or_over_depth_resolution(self):
        self.assertFalse(self.scan("""
use Shared;
public function run(Incoming $r) { return $this->read($r->input('x')); }
private function read($x) { return Store::select($x); }
""", "trait Shared {}"))
        self.assertFalse(self.scan("""
public function run(Incoming $r) { return $this->a($r->input('x')); }
private function a($x) { return $this->b($x); }
private function b($x) { return $this->c($x); }
private function c($x) { return $this->d($x); }
private function d($x) { return $this->e($x); }
private function e($x) { return Store::select($x); }
"""))

    def test_mixed_helper_and_direct_request_text(self):
        hits = self.scan("""
public function run(Incoming $r) {
    $sql = $this->build($r->input('a'));
    return Store::select($sql . $r->input('b'));
}
private function build($text) { return $text; }
""")
        self.assertEqual([f.rule for f in hits], ["SEC007"])

    def test_unknown_argument_evaluation_stops_helper_taint(self):
        self.assertFalse(self.scan("""
public function run(Incoming $r) { return $this->first($r->input('a')); }
private function first($text) { return $this->second($text, unknown($text)); }
private function second($text, $other) { return Store::select($text); }
"""))
        self.assertFalse(self.scan("""
public function run(Incoming $r) {
    $sql = $this->first($r->input('a'));
    return Store::select($sql);
}
private function first($text) {
    $value = $this->second($text, unknown($text));
    return $value;
}
private function second($text, $other) { return $text; }
"""))

    def test_helper_body_change_introduces_signal_at_unchanged_caller(self):
        before = """
public function run(array $rows) {
    foreach ($rows as $row) { $this->read($row); }
}
private function read($x) { return $x; }
"""
        after = before.replace("return $x;", "return Store::select('SELECT ?', [$x]);")
        self.assertEqual(self.scan(before), [])
        hits = self.scan(after)
        self.assertEqual([f.rule for f in hits], ["PERF010"])
        self.assertEqual(hits[0].scope, r"App\Service.run")
