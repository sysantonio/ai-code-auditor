"""Project the actual Cargo JSON-lines result; do not copy source or messages."""
from collections import Counter
import json
from pathlib import Path
import sys
from ai_code_auditor.analyzers import import_report

def main():
    report=import_report("clippy",Path(sys.argv[1]).read_bytes())
    summary={"project":"sql-time-machine","provider":"clippy","status":report["status"],
             "signals":len(report["signals"]),"rules":dict(Counter(x["rule"] for x in report["signals"]))}
    print("ACA_EXTERNAL "+json.dumps(summary),flush=True)
    (Path("clippy-pilot")/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    return 2 if report["status"]=="INCOMPLETE" else 0
if __name__=="__main__":
    sys.exit(main())
