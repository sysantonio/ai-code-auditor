import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from ai_code_auditor.security import scan_sources
from ai_code_auditor.scan import audit_local

class SecurityFlowTests(TestCase):
    def test_secret_values_never_appear_in_output(self):
        token="ghp_"+"X"*36
        report=scan_sources([("config.env",("TOKEN="+token+"\nAPP_DEBUG=true\n").encode()),
                             (".github/workflows/a.yml",b"on: pull_request_target\n"),
                             ("compose.yaml",b"services:\n  app:\n    privileged: true\n")],"a"*40)
        self.assertEqual(report["verdict"],"BLOCK")
        self.assertEqual(report["ruleTotals"],{"CONF001":1,"CONF003":1,"CONF004":1,"CRED002":1})
        self.assertNotIn(token,json.dumps(report))
        self.assertNotIn("config.env",json.dumps(report))
        self.assertFalse(any("value" in f for f in report["findings"]))

    def test_binary_or_empty_coverage_never_clean(self):
        for sources in ([],[("bad.py",b"\xff\x00")]):
            self.assertEqual(scan_sources(sources,"a"*40)["verdict"],"INCOMPLETE")

    def flow(self,source):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"app.py").write_text(source,encoding="utf-8")
            return [f.rule for f in audit_local(root).findings if f.rule in {"SEC004","SEC005"}]

    def test_local_input_propagation(self):
        self.assertEqual(self.flow("def run(cursor):\n    value=input()\n    query=f'{value}'\n    cursor.execute(query)\n"),["SEC004"])
        self.assertEqual(self.flow("def run():\n    value=input()\n    alias=value\n    return eval(alias)\n"),["SEC005"])

    def test_literal_parameter_binding_reassignment_and_shadowing(self):
        for src in (
            "def run(cursor):\n    value=input()\n    cursor.execute('SELECT ?', (value,))\n",
            "def run(cursor):\n    value=input()\n    value='fixed'\n    cursor.execute(value)\n",
            "def run(input):\n    eval(input())\n",
            "def run(eval):\n    eval(input())\n",
            "def run(cursor):\n    value=input()\n    if value: pass\n    cursor.execute(value)\n",
        ):
            self.assertEqual(self.flow(src),[])
