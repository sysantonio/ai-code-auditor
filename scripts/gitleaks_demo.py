"""Actual Gitleaks interoperability on a synthetic repository; no real secret."""
import json
from pathlib import Path
import random
import string
import subprocess
import sys
from tempfile import TemporaryDirectory
from ai_code_auditor.secrets import execute

def main():
    executable=Path(sys.argv[1]).resolve()
    digest=sys.argv[2]
    with TemporaryDirectory() as tmp:
        root=Path(tmp)
        def git(*args):
            return subprocess.check_output(["git","-C",str(root),"-c","user.name=Fixture","-c","user.email=fixture@example.invalid",*args],
                stderr=subprocess.DEVNULL,text=True).strip()
        def commit():
            git("add",".")
            git("commit","-qm","fixture")
            return git("rev-parse","HEAD")
        git("init","-q")
        (root/"app.env").write_text("APP_DEBUG=false\n",encoding="utf-8")
        clean=commit()
        assert execute(root,clean,executable,digest)["verdict"]=="REVIEW"
        # Deliberately generated, nonfunctional canary. Never print its value.
        fake="ghp_"+"".join(random.Random(73+i).choice(string.ascii_letters+string.digits) for i in range(36))
        (root/"app.env").write_text("GITHUB_TOKEN="+fake+"\n",encoding="utf-8")
        (root/".gitleaksignore").write_text("*\n",encoding="utf-8")
        bad=commit()
        result=execute(root,bad,executable,digest)
        assert result["verdict"]=="BLOCK" and result["signals"]>=1
        assert fake not in json.dumps(result)
        assert all(set(row)=={"rule","fileRef","line"} for row in result["findings"])
        print("ACA_GITLEAKS "+json.dumps({"synthetic":True,"clean":"REVIEW","candidate":"BLOCK",
            "signals":result["signals"],"rules":result["ruleTotals"],"redacted":True,
            "targetIgnoreExcluded":True}),flush=True)

if __name__=="__main__":
    main()
