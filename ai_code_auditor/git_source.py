"""Read exact committed blobs, without checking out or running repository code."""
import os
from pathlib import Path
import re
import subprocess

from .scan import (audit_sources, language_of, safe_name, MAX_FILE_BYTES,
                   MAX_TOTAL_BYTES, MAX_FILES)

SHA = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
MAX_TREE_BYTES = 16 * 1024 * 1024


def git(root, *args, data=None, limit=MAX_TREE_BYTES):
    env = dict(os.environ, GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0")
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "--literal-pathspecs", *args],
            input=data, stdin=None if data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=env, timeout=60, check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("Git read failed; fetch both complete revisions") from exc
    if len(proc.stdout) > limit:
        raise ValueError("Git output exceeds scan limits")
    return proc.stdout


def revision(root, value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise ValueError("use a complete lowercase commit SHA")
    if git(root, "cat-file", "-t", value, limit=64).strip() != b"commit":
        raise ValueError("revision must identify a commit")
    return value


def committed_sources(root, ref, languages, *, selector=None):
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("choose a regular directory within the local Git checkout")
    root = root.resolve()
    top = Path(git(root, "rev-parse", "--show-toplevel").decode("utf-8").strip()).resolve()
    try:
        prefix = root.relative_to(top).as_posix()
    except ValueError as exc:
        raise ValueError("source root is outside the Git checkout") from exc
    revision(top, ref)
    scope = [] if prefix == "." else ["--", prefix]
    entries = []
    total = 0
    raw_tree = git(top, "ls-tree", "-r", "-z", "-l", "--full-tree", ref, *scope)
    for record in raw_tree.split(b"\0"):
        if not record:
            continue
        meta, name = record.split(b"\t", 1)
        mode, kind, oid, size = meta.split()
        name = name.decode("utf-8")
        if prefix != ".":
            if not name.startswith(prefix + "/"):
                raise ValueError("unexpected file outside selected Git scope")
            name = name[len(prefix) + 1:]
        if not (selector(name) if selector is not None else language_of(name, languages)):
            continue
        safe_name(name)
        if mode not in {b"100644", b"100755"} or kind != b"blob":
            raise ValueError(f"{name}: selected Git source is not a regular blob")
        if not SHA.fullmatch(oid.decode("ascii")) or not size.isdigit():
            raise ValueError("invalid Git tree metadata")
        size = int(size)
        total += size
        entries.append((name, oid, size))
        if size > MAX_FILE_BYTES or len(entries) > MAX_FILES or total > MAX_TOTAL_BYTES:
            raise ValueError("Git source exceeds scan limits")
    batch = (git(top, "cat-file", "--batch",
                 data=b"".join(oid + b"\n" for _, oid, _ in entries),
                 limit=MAX_TOTAL_BYTES + 128 * MAX_FILES)
             if entries else b"")

    def sources():
        offset = 0
        for name, oid, size in entries:
            end = batch.find(b"\n", offset)
            expected = oid + b" blob " + str(size).encode("ascii")
            if end < 0 or batch[offset:end] != expected:
                raise ValueError("unexpected Git object response")
            offset = end + 1
            end = offset + size
            if batch[end:end + 1] != b"\n":
                raise ValueError("truncated Git blob")
            yield name, batch[offset:end]
            offset = end + 1
        if offset != len(batch):
            raise ValueError("unexpected extra Git objects")

    return root.name, any(n == "__init__.py" for n, _, _ in entries), sources()


def audit_git(root, ref, languages, allow_empty=False, boundaries=(), cache=None):
    root_name, package_root, sources = committed_sources(root, ref, languages)
    return audit_sources(sources, languages, root_name, package_root=package_root,
                         allow_empty=allow_empty, boundaries=boundaries, cache=cache)


def read_policy_blob(root, ref, path):
    """Read an exact regular policy blob from the operator-selected base."""
    if not isinstance(path, str) or "\\" in path or ":" in path:
        raise ValueError("use a literal repository-relative policy path")
    safe_name(path)
    top = Path(git(root, "rev-parse", "--show-toplevel").decode("utf-8").strip())
    revision(top, ref)
    record = git(top, "ls-tree", "-z", "-l", "--full-tree", ref, "--", path, limit=4096)
    if record.count(b"\0") != 1:
        raise ValueError("policy missing in trusted base")
    meta, name = record[:-1].split(b"\t", 1)
    mode, kind, oid, size = meta.split()
    if name.decode("utf-8") != path or mode not in {b"100644", b"100755"} or kind != b"blob" or not size.isdigit() or int(size) > 65536:
        raise ValueError("policy must be a regular base blob up to 64 KiB")
    raw = git(top, "cat-file", "blob", oid.decode("ascii"), limit=65536)
    if len(raw) != int(size):
        raise ValueError("architecture policy size mismatch")
    from .io import decode_json
    return decode_json(raw)


def read_architecture_policy(root, ref, path):
    from .architecture import policy
    return policy(read_policy_blob(root, ref, path))
