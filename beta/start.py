"""Portable local demonstration. All example sources and identities are synthetic."""
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import sys
import threading
from urllib.request import Request, urlopen
import base64
import webbrowser

from ai_code_auditor.__main__ import main as audit
from ai_code_auditor.workspace import Store
from ai_code_auditor.workspace_web import local_server
from ai_code_auditor.pdf_report import render_pdf

SOURCES=(
    "import time\nasync def load():\n    time.sleep(1)\n",
    "import time\nimport pickle\nasync def load():\n    time.sleep(1)\ndef decode(data):\n    return pickle.loads(data)\n",
    "import asyncio\nasync def load():\n    await asyncio.sleep(0)\n",
)


def seed(store):
    store.register("demo-orders","DEMO - Pedidos","Synthetic Python source")
    store.register("demo-inventory","DEMO - Inventario","Synthetic PHP source")
    with TemporaryDirectory() as tmp:
        root=Path(tmp)
        f=root/"service.py"
        for i,source in enumerate(SOURCES):
            f.write_text(source,encoding="utf-8")
            out,err=StringIO(),StringIO()
            with redirect_stdout(out),redirect_stderr(err):
                code=audit([str(root),"--format","json"])
            if code not in (0,1):
                raise ValueError("demo audit incomplete")
            row=store.import_report("demo-orders",str(i+1)*40,"demo-"+str(i+1),out.getvalue().encode())
            assert row["total"] in (0,1,2)
        f.unlink()
        (root/"model.php").write_text("<?php function load($db,$rows) { foreach ($rows as $row) { $db->execute($row); } }",encoding="utf-8")
        out,err=StringIO(),StringIO()
        with redirect_stdout(out),redirect_stderr(err):
            code=audit([str(root),"--languages","php","--format","json"])
        if code!=1:
            raise ValueError("native PHP parser demo incomplete")
        store.import_report("demo-inventory","4"*40,"demo-1",out.getvalue().encode())


def main():
    os.umask(0o077)
    testing="--self-test" in sys.argv
    tmp=TemporaryDirectory() if testing else None
    private=Path(tmp.name)/"private" if testing else Path(os.environ.get("LOCALAPPDATA",Path.home()))/"AI-Code-Auditor-Beta-0.6"
    store=Store(private/"demo.sqlite")
    server=None
    try:
        seed(store)
        token=secrets.token_hex(32)
        server=local_server(store,token,0)
        url="http://127.0.0.1:"+str(server.server_port)+"/?project=demo-orders"
        if testing:
            errors=[]
            def client():
                try:
                    auth="Basic "+base64.b64encode(("auditor:"+token).encode()).decode()
                    with urlopen(Request(url,headers={"Authorization":auth}),timeout=10) as response:
                        assert response.status==200 and b"Observed signal history" in response.read()
                except Exception as exc:
                    errors.append(exc)
            worker=threading.Thread(target=client)
            worker.start();server.timeout=10;server.handle_request();worker.join(12)
            assert not errors and not worker.is_alive()
            assert render_pdf(store,"demo-orders").startswith(b"%PDF-")
            assert len(store.history("demo-orders"))==3
            assert len(store.history("demo-inventory"))==1
            print(json.dumps({"status":"PASS","projects":2,"audits":4,"pdf":"ok","nativePHP":"ok","http":"ok","runtime":sys.version.split()[0]}))
            return 0
        print("AI CODE AUDITOR | BETA LOCAL 0.6",flush=True)
        print("Abre "+url+"\nUsuario: auditor\nContraseña temporal: "+token+"\nDatos ficticios. Ctrl+C para cerrar.",flush=True)
        try:
            webbrowser.open(url)
        except Exception:
            pass
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0
    finally:
        if server: server.server_close()
        store.close()
        if tmp: tmp.cleanup()


if __name__=="__main__":
    sys.exit(main())
