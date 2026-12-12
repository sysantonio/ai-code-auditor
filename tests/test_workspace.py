import base64
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import threading
from tempfile import TemporaryDirectory
from unittest import TestCase
from urllib.request import Request, urlopen
from urllib.error import HTTPError

from ai_code_auditor.__main__ import main
from ai_code_auditor.workspace import Store, project
from ai_code_auditor.workspace_web import render, local_server


class WorkspaceTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root/"private_canary.py").write_text("import time\nasync def job():\n    time.sleep(1)\n")
        out = StringIO()
        with redirect_stdout(out):
            self.assertEqual(main([str(self.root),"--format","json"]),1)
        self.report = out.getvalue().encode()
        self.commit = "1"*40
        self.db = self.root/"workspace.sqlite"
        self.store = Store(self.db)
        self.addCleanup(lambda: self.store.close())
        self.store.register("demo","Example <project>","approved source")

    def test_persistent_projected_history_and_export(self):
        first = self.store.import_report("demo",self.commit,"first",self.report)
        self.assertEqual(first["total"],1)
        self.assertTrue(self.store.import_report("demo",self.commit,"first",self.report)["replayed"])
        with self.assertRaisesRegex(ValueError,"conflicting"):
            self.store.import_report("demo",self.commit,"first",self.report+b" ")
        self.store.register("other","Other","scope")
        self.assertEqual(self.store.history("other"),[])
        self.store.close()
        self.store = Store(self.db)
        self.assertEqual(len(self.store.history("demo")),1)
        html = render(self.store,"demo",standalone=True)
        self.assertIn("Example &lt;project&gt;",html)
        self.assertIn("PERF001",html)
        self.assertNotIn("private_canary.py",html)
        self.assertNotIn("private_canary.py",json.dumps(self.store.history("demo")))

    def test_reject_contradictory_evidence(self):
        for changes in ({"total":2}, {"blocking":0}, {"verdict":"PASS"}, {"coverage":{"python":0}}):
            raw = dict(json.loads(self.report),**changes)
            with self.assertRaises(ValueError):
                project(raw,self.commit)

    def test_external_summary_stays_separate(self):
        external = {"schemaVersion":1,"provenanceVerified":False,"signals":1,"verdict":"BLOCK",
                    "providers":[{"provider":"ruff","status":"FINDINGS","signals":[{"message":"PRIVATE"}]}]}
        r = self.store.import_report("demo",self.commit,"external",self.report,external)
        self.assertEqual(r["external"]["signals"],1)
        self.assertNotIn("PRIVATE",json.dumps(r))

    def test_loopback_auth_and_read_only(self):
        # Keep SQLite on its owning thread; client performs HTTP from a separate thread.
        self.store.import_report("demo",self.commit,"first",self.report)
        server = local_server(self.store,"x"*48)
        url = "http://127.0.0.1:"+str(server.server_port)+"/?project=demo"
        auth = "Basic "+base64.b64encode(("auditor:"+"x"*48).encode()).decode()
        results = []
        def request(headers=None,method="GET"):
            try:
                with urlopen(Request(url,headers=headers or {},method=method),timeout=10) as res:
                    results.append((res.status,res.read().decode(),res.headers))
            except HTTPError as exc:
                results.append((exc.code,"",exc.headers))
        def client():
            request()
            request({"Authorization":auth,"Origin":"https://example.invalid"})
            request({"Authorization":auth},method="POST")
            request({"Authorization":auth})
        worker=threading.Thread(target=client)
        server.timeout=2
        try:
            worker.start()
            for _ in range(4):
                server.handle_request()
            worker.join(12)
            self.assertFalse(worker.is_alive())
        finally:
            server.server_close()
        self.assertEqual([x[0] for x in results],[401,403,405,200])
        self.assertIn("Review signals",results[-1][1])
        self.assertEqual(results[-1][2]["Cache-Control"],"no-store")
