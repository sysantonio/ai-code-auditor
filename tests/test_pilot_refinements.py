from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,skipUnless
import importlib.util
from ai_code_auditor.scan import audit_local

HAS_NATIVE=importlib.util.find_spec("tree_sitter") is not None

@skipUnless(HAS_NATIVE,"native parsers required")
class PilotRefinements(TestCase):
    def scan(self,name,source,language):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/name).write_text(source,encoding="utf-8")
            return audit_local(root,(language,)).findings

    def test_go_unknown_fields_is_not_duplicate_validation(self):
        findings=self.scan("fixture.go",'''
package demo
import j "encoding/json"
func load(r Reader) error {
    dec := j.NewDecoder(r)
    dec.DisallowUnknownFields()
    var data record
    if err := dec.Decode(&data); err != nil { return err }
    return nil
}
func tokens(r Reader) error {
    dec := j.NewDecoder(r)
    var data record
    return dec.Decode(&data)
}
''',"go")
        self.assertEqual([(f.rule,f.scope) for f in findings],[("REL004","load")])

    def test_go_unrelated_and_rebound_decoder(self):
        source='''
package demo
import "encoding/json"
func load(r Reader) error {
    dec := json.NewDecoder(r)
    dec.DisallowUnknownFields()
    dec = other()
    var data record
    return dec.Decode(&data)
}
'''
        self.assertFalse(self.scan("fixture.go",source,"go"))
        self.assertFalse(self.scan("fixture.go",source.replace('"encoding/json"','"example.invalid/json"').replace("    dec = other()\n",""),"go"))

    def test_rust_keeps_formatting_review_signal(self):
        findings=self.scan("lib.rs",'''
fn render() { let mut out = String::new(); writeln!(out,"{}",1).unwrap(); }
fn parse() { read().unwrap(); }
''',"rust")
        self.assertEqual([f.rule for f in findings],["REL003","REL003"])
        self.assertIn("formatting macro",findings[0].detail)
        self.assertEqual(findings[1].detail,"unwrap/expect call")

    def test_async_stream_context_is_not_a_waiver(self):
        findings=self.scan("main.mjs",'''
async function consume(source,reader) {
    for await (const row of source) { await emit(row); }
    while (true) { await reader.read(); }
    for (const id of ids) { await fetchItem(id); }
}
''',"javascript")
        self.assertEqual([f.rule for f in findings],["PERF003"]*3)
        self.assertIn("async iteration",findings[0].detail)
        self.assertIn("reader-like",findings[1].detail)
        self.assertEqual(findings[2].detail,"await in loop")
