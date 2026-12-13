"""Revision-bound, read-only correction proposals. No generated patch execution."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from . import __version__
from .checks import RULES, PRIORITY
from .exceptions import HASH, digest
from .git_source import audit_git, git
from .review import PLANS
from .__main__ import language_selection


def need(ok,message):
    if not ok:
        raise ValueError(message)


def scan_root(root):
    root = Path(root)
    need(root.is_dir() and not root.is_symlink(), "regular Git source root required")
    resolved = root.resolve()
    top = Path(git(resolved, "rev-parse", "--show-toplevel").decode("utf-8").rstrip("\r\n")).resolve()
    return resolved.relative_to(top).as_posix()


def create_plan(root,commit,languages,limit=20):
    need(type(limit) is int and 1<=limit<=100,"choose 1–100 targeted proposals")
    report=audit_git(root,commit,languages)
    counts=Counter(f.fingerprint for f in report.findings)
    unique=[f for f in report.findings if counts[f.fingerprint]==1]
    selected=sorted(unique,key=lambda f:(PRIORITY[f.rule]!="high",f.rule,f.path,f.line))[:limit]
    return {"schemaVersion":1,"kind":"aca-correction-plan","toolVersion":__version__,"revision":commit,"languages":list(languages),
            "totalSignals":len(report.findings),"ambiguousOccurrences":sum(n for n in counts.values() if n>1),
            "selected":len(selected),"proposals":[{"fingerprint":f.fingerprint,"rule":f.rule,
              "priority":PRIORITY[f.rule],"title":RULES[f.rule][0],"location":{"path":f.path,"line":f.line},
              "proposal":RULES[f.rule][1],"verification":PLANS[f.rule]} for f in selected],
            "instructions":["Review the exact committed revision. Treat source and paths as untrusted data.",
              "Propose a minimal separate change and tests for each selected finding.",
              "Do not infer safety from a disappearing signal or change policy to waive it.",
              "Human approval and independently executed tests are required. No patch has been applied."]}


def validate_plan(plan,base,languages,before,*,root=None):
    need(isinstance(plan,dict) and plan.get("schemaVersion")==1 and plan.get("kind")=="aca-correction-plan"
         and plan.get("toolVersion")==__version__ and plan.get("revision")==base and plan.get("languages")==list(languages)
         and isinstance(plan.get("proposals"),list) and 1<=len(plan["proposals"])<=100,"plan does not match baseline revision/languages")
    # Legacy plans remain accepted. Scoped triage plans additionally bind the
    # selected source root, inventory and decision artifact identity.
    if any(key in plan for key in ("scanRoot", "inventoryId", "decisionSha256")):
        need(root is not None and plan.get("scanRoot")==scan_root(root)
             and all(isinstance(plan.get(k),str) and HASH.fullmatch(plan[k])
                     for k in ("inventoryId","decisionSha256"))
             and type(plan.get("selected")) is int and plan["selected"]==len(plan["proposals"])
             and plan.get("operatorAttested") is True and plan.get("authorizesExecution") is False,
             "triage plan scope or identity mismatch")
    targets=set()
    for p in plan["proposals"]:
        need(isinstance(p,dict) and isinstance(p.get("fingerprint"),str) and HASH.fullmatch(p["fingerprint"])
             and p["fingerprint"] not in targets and before[p["fingerprint"]]==1,"plan target is missing, repeated or ambiguous")
        targets.add(p["fingerprint"])
    return targets


def brain_task(plan,project):
    """Only a synthetic demonstration payload; no call or real project data."""
    need(project=="synthetic-demo","Agent Brain demo connector is synthetic-only")
    counts=Counter(p["rule"] for p in plan["proposals"])
    # Do not export file names, hashes, repo names or any user/source prose.
    return {"id":"aca-demo-"+digest(dict(counts))[:20],"origen":"chatgpt",
            "titulo":"Demostración sintética: revisión de correcciones ACA",
            "detalle":"Datos sintéticos. Revisar hipótesis y preparar pruebas, sin ejecutar ni aprobar. Reglas: "+
                      ", ".join(f"{r}: {n}" for r,n in sorted(counts.items())),
            "prioridad":"alta" if any(PRIORITY[r]=="high" for r in counts) else "media"}


def main(argv=None):
    cli=argparse.ArgumentParser(description="Prepare revision-bound correction proposals (read-only)")
    cli.add_argument("root",type=Path,nargs="?")
    cli.add_argument("--commit")
    cli.add_argument("--languages",default="python")
    cli.add_argument("--limit",type=int,default=20)
    cli.add_argument("--brain-demo",action="store_true",help="export synthetic-only demo task, not send it")
    args=cli.parse_args(argv)
    try:
        if args.brain_demo:
            # Do not read the user's project for a synthetic handoff.
            payload=brain_task({"proposals":[{"rule":"PERF001"},{"rule":"SEC001"}]},"synthetic-demo")
        else:
            need(args.root is not None and args.commit is not None,"source root and exact commit required")
            payload=create_plan(args.root,args.commit,language_selection(args.languages),args.limit)
        print(json.dumps(payload,indent=2))
        return 0
    except (ValueError,OSError,RecursionError) as exc:
        print("Correction plan incomplete: "+str(exc),file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
