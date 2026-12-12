"""Reproducible generated workload, correctness first. No performance SLA."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import time
from ai_code_auditor.cache import Cache
from ai_code_auditor.scan import audit_local


def identity(a):
    return [f.fingerprint for f in a.findings], a.metrics, a.coverage, a.nodes


def run():
    with TemporaryDirectory() as tmp:
        root=Path(tmp)/"source";root.mkdir()
        # 250 files, ~2500 functions and predictable cross-file dependencies.
        for i in range(250):
            source="import time\n"+("import module_"+str(i+1)+"\n" if i<249 else "")
            for j in range(10):
                source+=f"\nasync def job_{j}(x):\n    if x > {i+j}:\n        time.sleep({j})\n    return x\n"
            (root/f"module_{i}.py").write_text(source,encoding="utf-8")
        cache=Cache(Path(tmp)/"private"/"cache.sqlite")
        try:
            t=time.perf_counter();cold=audit_local(root,cache=cache);cold_ms=(time.perf_counter()-t)*1000
            t=time.perf_counter();warm=audit_local(root,cache=cache);warm_ms=(time.perf_counter()-t)*1000
            assert identity(cold)==identity(warm)
            assert cache.hits==250 and cache.misses==250
            (root/"module_100.py").write_text("pass\n",encoding="utf-8")
            t=time.perf_counter();incremental=audit_local(root,cache=cache);inc_ms=(time.perf_counter()-t)*1000
            assert identity(incremental)==identity(audit_local(root))
            assert cache.hits==499 and cache.misses==251
            print(json.dumps({"benchmark":"python-cache-v1","files":cold.files,"nodes":cold.nodes,
                "findings":len(cold.findings),"cold_ms":round(cold_ms,3),"warm_ms":round(warm_ms,3),
                "incremental_ms":round(inc_ms,3),"unchanged_reused":249,"changed_reparsed":1,
                "exact_parity":True,"cache_stats":cache.stats()}))
        finally:
            cache.close()

if __name__=="__main__":
    run()
