"""Read-only, pinned pilots on public projects. Report signals, not certified defects."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import time

CASES = (
    ("migration-guard", "pilots/guard/src", "javascript",
     "3c1028af3bbe478e3cde9a7184869dfb06558089", "84287e3bfce2e4b863eedf2b2646af82cf3c757a"),
    ("sql-time-machine", "pilots/stm/src", "rust",
     "6fbf45813e812eb5c9afe2850ccbe5cf6073c5d9", "a43ddceb970205af150107e6315a5962a50a5c7d"),
    ("slotproof", "pilots/slotproof/src", "php", None, None),
)

def run():
    output = Path("pilot-reports")
    output.mkdir()
    summary = []
    for label, root, language, base, head in CASES:
        args = [sys.executable, "-m", "ai_code_auditor", root, "--languages", language, "--format", "json"]
        if base:
            args += ["--git-base", base, "--git-head", head]
        started = time.perf_counter()
        result = subprocess.run(args, capture_output=True, text=True, timeout=60, check=False)
        if result.returncode not in (0, 1):
            raise RuntimeError(label + ": incomplete pilot: " + result.stderr[:1000])
        report = json.loads(result.stdout)
        (output / (label + ".json")).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        summary.append({"project": label, "coverage": report["coverage"],
                        "files": report["files"], "total": report["total"], "new": report["new"],
                        "existing": report["existing"], "rules": dict(Counter(f["rule"] for f in report["findings"])),
                        "elapsed_ms": round((time.perf_counter() - started) * 1000, 2)})
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary))
if __name__ == "__main__":
    run()
