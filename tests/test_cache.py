from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from ai_code_auditor.cache import Cache
from ai_code_auditor.scan import audit_local


class CacheTests(TestCase):
    def test_incremental_rebuilds_graph_and_preserves_fingerprints(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"source"
            root.mkdir()
            (root/"a.py").write_text("import b\nimport time\nasync def load():\n    time.sleep(1)\n")
            (root/"b.py").write_text("import a\n")
            cache=Cache(Path(tmp)/"private"/"cache.sqlite")
            try:
                first=audit_local(root,cache=cache)
                second=audit_local(root,cache=cache)
                self.assertEqual(cache.stats()["hits"],2)
                self.assertEqual([f.fingerprint for f in first.findings],[f.fingerprint for f in second.findings])
                self.assertEqual(first.metrics,second.metrics)
                self.assertEqual(second.metrics["python"]["representativeCycles"],1)
                (root/"b.py").write_text("pass\n")
                third=audit_local(root,cache=cache)
                cold=audit_local(root)
                self.assertEqual(cache.stats()["hits"],3)
                self.assertEqual(cache.stats()["misses"],3)
                self.assertEqual([f.fingerprint for f in third.findings],[f.fingerprint for f in cold.findings])
                self.assertEqual(third.metrics["python"]["representativeCycles"],0)
            finally:
                cache.close()

    def test_corruption_and_policy_change_recompute(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"source";root.mkdir()
            (root/"a.py").write_text("import infrastructure\n")
            cache=Cache(Path(tmp)/"private"/"cache.sqlite")
            try:
                audit_local(root,cache=cache)
                cache.db.execute("UPDATE cache_v1 SET payload=?", (b"{}",))
                cache.db.commit()
                audit_local(root,cache=cache)
                self.assertEqual(cache.stats()["misses"],2)
                audit_local(root,cache=cache,boundaries=[{"id":"test","from":"domain","deny":"infrastructure","language":"python"}])
                self.assertEqual(cache.stats()["misses"],3)
            finally:
                cache.close()
