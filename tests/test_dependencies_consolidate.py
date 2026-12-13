from contextlib import redirect_stdout,redirect_stderr
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
import subprocess

from ai_code_auditor.dependencies import lookup,read_inventory
from ai_code_auditor.consolidate import consolidate,html
from ai_code_auditor.__main__ import main as audit
from ai_code_auditor.security import scan_sources

class DependencyTests(TestCase):
    def inventory(self):
        return {"packages":{("PyPI","demo","1.0"),("npm","demo","2.0.0")},
                "inventoryScope":"declared-pins-only","sha256":"a"*64}

    def test_exact_queries_order_and_coverage(self):
        def query(queries,timeout):
            self.assertEqual(queries,[{"package":{"ecosystem":"PyPI","name":"demo"},"version":"1.0"},
                                     {"package":{"ecosystem":"npm","name":"demo"},"version":"2.0.0"}])
            return {"results":[{"vulns":[{"id":"TEST-1","modified":"x"}]},{}]}
        result=lookup(self.inventory(),query)
        self.assertEqual(result["verdict"],"BLOCK")
        self.assertEqual(result["checkedPackages"],2)
        self.assertEqual(len(result["signals"]),1)

    def test_pagination_malformed_or_network_never_pass(self):
        for result in ({"results":[{}]}, {"results":[{"next_page_token":"x"},{}]},
                       {"results":[{},{"unknown":True}]}):
            self.assertEqual(lookup(self.inventory(),lambda q,t:result)["verdict"],"INCOMPLETE")
        def broken(q,t):
            raise OSError("offline")
        self.assertEqual(lookup(self.inventory(),broken)["verdict"],"INCOMPLETE")

    def test_python_pins_not_transitive_inventory(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"requirements.txt"
            p.write_text("Demo_Name==1.2.3\n# comment\n",encoding="utf-8")
            self.assertEqual(read_inventory(p)["packages"],{("PyPI","demo-name","1.2.3")})
            p.write_text("-r other.txt\n",encoding="utf-8")
            with self.assertRaises(ValueError):
                read_inventory(p)

class ConsolidationTests(TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.source=self.root/"repo";self.source.mkdir()
        self.git("init","-q")
        (self.source/"app.py").write_text("pass\n",encoding="utf-8")
        base=self.commit()
        (self.source/"app.py").write_text("value=42\n",encoding="utf-8")
        self.head=self.commit()
        out,err=StringIO(),StringIO()
        with redirect_stdout(out),redirect_stderr(err):
            status=audit([str(self.source),"--git-base",base,"--git-head",self.head,"--format","json"])
        self.assertEqual(status,0,err.getvalue())
        (self.root/"code.json").write_text(out.getvalue(),encoding="utf-8")

    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.source),"-c","user.name=Fixture","-c","user.email=fixture@example.invalid",*args],
                                       stderr=subprocess.DEVNULL,text=True).strip()

    def commit(self):
        self.git("add",".");self.git("commit","-qm","fixture")
        return self.git("rev-parse","HEAD")

    def manifest(self,required=("code","security")):
        return {"schemaVersion":1,"project":"demo","commit":self.head,"required":list(required),
                "evidence":[{"channel":"code","commit":self.head,"path":"code.json"}]}

    def add(self,manifest,channel,doc):
        name=channel+".json"
        (self.root/name).write_text(json.dumps(doc),encoding="utf-8")
        manifest["evidence"].append({"channel":channel,"commit":self.head,"path":name})

    def test_missing_required_never_review(self):
        result=consolidate(self.manifest(),self.root)
        self.assertEqual(result["verdict"],"INCOMPLETE")
        self.assertEqual(result["incompleteChannels"],["security"])

    def test_block_and_missing_both_visible(self):
        m=self.manifest(("code","security","api-regression"))
        token="ghp_"+"X"*36
        self.add(m,"security",scan_sources([("app.py",token.encode())],self.head))
        report=consolidate(m,self.root)
        self.assertEqual(report["verdict"],"BLOCK")
        self.assertEqual(report["blockingChannels"],["security"])
        self.assertEqual(report["incompleteChannels"],["api-regression"])
        self.assertNotIn(token,json.dumps(report))
        self.assertNotIn(token,html(report))

    def test_sql_and_api_evidence_scope(self):
        m=self.manifest(("code","sql-performance","api-regression"))
        self.add(m,"sql-performance",{"schema_version":1,"redacted":True,"failed":True,
                                      "reasons":["scan_change"],"before":{"samples":3,"median_ms":1},
                                      "after":{"samples":3,"median_ms":1},
                                      "budget":{"min_samples":3,"max_percent":20,"min_ms":5,"fail_on_scan":True},
                                      "scan_changes":[{}]})
        self.add(m,"api-regression",{"kind":"aca-api-regression","commit":self.head,"cases":[
            {"label":"case-1","baselineChanges":0,"candidateChanges":1,"error":False}]})
        result=consolidate(m,self.root)
        self.assertEqual(result["blockingChannels"],["api-regression","sql-performance"])
        self.assertEqual(result["channels"]["sql-performance"]["revisionBinding"],"operator-attested")

    def test_wrong_commit_and_traversal_rejected(self):
        m=self.manifest()
        m["evidence"][0]["commit"]="f"*40
        with self.assertRaises(ValueError):
            consolidate(m,self.root)
        m=self.manifest()
        m["evidence"][0]["path"]="../code.json"
        with self.assertRaises(ValueError):
            consolidate(m,self.root)


    def test_performance_cannot_omit_failed_budget(self):
        m=self.manifest(("code","sql-performance"))
        self.add(m,"sql-performance",{"schema_version":1,"redacted":True,"failed":False,
            "reasons":[],"before":{"samples":3,"median_ms":1},"after":{"samples":3,"median_ms":50},
            "budget":{"min_samples":3,"max_percent":20,"min_ms":5,"fail_on_scan":True},
            "scan_changes":[]})
        with self.assertRaisesRegex(ValueError,"contradict"):
            consolidate(m,self.root)
