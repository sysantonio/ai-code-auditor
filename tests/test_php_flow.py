from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,skipUnless
import importlib.util
from ai_code_auditor.scan import audit_local
from ai_code_auditor.security import scan_sources

HAS_NATIVE=importlib.util.find_spec("tree_sitter") is not None

@skipUnless(HAS_NATIVE,"native PHP parser required")
class PHPFlowTests(TestCase):
    def scan(self,body,parameter="Incoming $r"):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"app.php").write_text(r"""<?php
namespace App;
use Illuminate\Http\Request as Incoming;
use Illuminate\Support\Facades\DB as Store;
function run("""+parameter+") { "+body+" }",encoding="utf-8")
            return [f for f in audit_local(root,("php",)).findings if f.rule=="SEC006"]

    def test_direct_and_local_assignment(self):
        for body in (
            "return Store::select($r->input('query'));",
            "$value=$r->query('name'); $sql='SELECT '.$value; return Store::select($sql);",
            '$value=$r->input("name"); return Store::raw("prefix $value");',
            "$value=$r->input('name'); return Store::table('orders')->whereRaw($value);",
        ):
            self.assertEqual(len(self.scan(body)),1,body)

    def test_bound_values_and_limited_scope(self):
        for body in (
            "$value=$r->input('name'); return Store::select('SELECT ?',[$value]);",
            "$value=$r->input('name'); $value='fixed'; return Store::select($value);",
            "$r=other(); return Store::select($r->input('name'));",
            "$value=$r->input('name'); if ($value) { consume($value); } return Store::select($value);",
            "return Other::select($r->input('name'));",
        ):
            self.assertFalse(self.scan(body),body)
        self.assertFalse(self.scan("return Store::select($r->input('name'));","Other $r"))

class InfrastructureTests(TestCase):
    def test_literal_host_namespaces_and_socket_are_redacted(self):
        report=scan_sources([("compose.yaml",b"services:\n  worker:\n    network_mode: host\n    pid: 'host'\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n    # pid: host\n")],"a"*40)
        self.assertEqual(report["ruleTotals"],{"CONF005":1,"CONF006":1,"CONF007":1})
        self.assertTrue(all("path" not in f for f in report["findings"]))
