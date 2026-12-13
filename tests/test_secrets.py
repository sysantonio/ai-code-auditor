from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from ai_code_auditor.secrets import project,verify_binary,LEAK_EXIT
from ai_code_auditor.consolidate import secrets

class SecretProjectionTests(TestCase):
    def test_strip_all_scanner_prose_and_values(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            token="synthetic-canary-value"
            report=project([{"RuleID":"generic-api-key","File":str(root/"app.env"),
                "StartLine":2,"Secret":token,"Match":token,"Description":token,"Fingerprint":token}],
                root,{"app.env"},LEAK_EXIT,"a"*40,"b"*64)
            self.assertNotIn(token,json.dumps(report))
            self.assertNotIn("app.env",json.dumps(report))
            self.assertEqual(report["signals"],1)
            self.assertEqual(secrets(report,"a"*40)["verdict"],"BLOCK")
            self.assertEqual(report["findings"][0]["fileRef"],sha256(b"app.env").hexdigest())

    def test_bad_path_and_status_rejected(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            with self.assertRaises(ValueError):
                project([{"RuleID":"key","File":"../outside","StartLine":1}],root,{"app.env"},LEAK_EXIT,"a"*40,"b"*64)
            with self.assertRaises(ValueError):
                project([],root,{"app.env"},LEAK_EXIT,"a"*40,"b"*64)
            with self.assertRaises(ValueError):
                project([{"RuleID":"key","File":"app.env","StartLine":1}],root,{"app.env"},0,"a"*40,"b"*64)

    def test_binary_pin(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp).resolve()/"binary"
            p.write_bytes(b"fixture")
            verify_binary(p,sha256(b"fixture").hexdigest())
            with self.assertRaises(ValueError):
                verify_binary(p,"a"*64)
