"""Windows x64 portable evaluation package from the CI-selected CPython runtime."""
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import sys

def package(dest):
    assert sys.platform=="win32" and sys.maxsize>2**32
    dest=Path(dest).resolve();assert not dest.exists()
    root=Path.cwd(); runtime=dest/"runtime"
    runtime.mkdir(parents=True)
    base=Path(sys.base_prefix)
    for name in ("python.exe","python3.dll","python"+str(sys.version_info.major)+str(sys.version_info.minor)+".dll"):
        shutil.copy2(base/name,runtime/name)
    for p in base.glob("vcruntime*.dll"):
        shutil.copy2(p,runtime/p.name)
    license=next((base/n for n in ("LICENSE.txt","LICENSE","LICENSE.rst") if (base/n).is_file()),None)
    assert license is not None,"CPython runtime license required"
    shutil.copy2(license,runtime/"PYTHON-LICENSE.txt")
    shutil.copytree(base/"DLLs",runtime/"DLLs",ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(base/"Lib",runtime/"Lib",ignore=shutil.ignore_patterns("site-packages","__pycache__","test","tests","idlelib","tkinter","turtle.py"))
    for name in ("ai_code_auditor","beta","examples","docs","tests","README.md","SECURITY.md","CHANGELOG.md","pyproject.toml","requirements-multilang.txt"):
        source=root/name
        if source.is_dir():shutil.copytree(source,dest/name,ignore=shutil.ignore_patterns("__pycache__"))
        else:shutil.copy2(source,dest/name)
    for name in ("Abrir-beta.cmd","Validar-beta.cmd","LEEME.txt"):
        shutil.copy2(root/"beta"/name,dest/name)
    subprocess.run([sys.executable,"-m","pip","install","--only-binary=:all:","--target",str(runtime/"vendor"),
                    "-r",str(root/"requirements-multilang.txt"),"reportlab==4.4.9"],check=True)
    (runtime/("python"+str(sys.version_info.major)+str(sys.version_info.minor)+"._pth")).write_text(
        "Lib\nDLLs\nvendor\n..\n",encoding="ascii")
    source=subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()
    packages=sorted(p.name for p in (runtime/"vendor").glob("*.dist-info"))
    (dest/"MANIFEST.txt").write_text("AI Code Auditor v0.7 evaluation package\nSource: "+source+
        "\nCPython: "+sys.version.split()[0]+"\nInstalled wheel metadata:\n"+"\n".join(packages)+
        "\nThird-party licenses are preserved in runtime and vendor wheel metadata.\nNo code signature or license change.\n",encoding="utf-8")
    files=sorted(p for p in dest.rglob("*") if p.is_file())
    (dest/"SHA256SUMS.txt").write_text("\n".join(sha256(p.read_bytes()).hexdigest()+"  "+p.relative_to(dest).as_posix() for p in files)+"\n",encoding="ascii")
    print("Portable package:",len(files),"files")

if __name__=="__main__":
    package(sys.argv[1])
