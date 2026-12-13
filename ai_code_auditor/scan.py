"""Bounded local/static analysis. Never import or execute the target package."""
import ast
from dataclasses import dataclass
import os
from pathlib import Path, PurePosixPath
import stat
import unicodedata

from .checks import Checks, Finding
from .native import EXTENSIONS, LANGUAGES, MAX_NODES, inspect, parser_for

SKIP = {"__pycache__", "build", "dist", "node_modules", "venv", "vendor", "target"}
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_FILES = 4096
MAX_DISCOVERED = 100_000
MAX_TOTAL_NODES = 2_000_000
MAX_FINDINGS = 20_000


@dataclass
class Audit:
    files: int
    coverage: dict
    findings: list
    bytes: int
    nodes: int
    metrics: dict


def language_of(name, languages):
    path = PurePosixPath(name)
    if any(p.startswith(".") or p in SKIP for p in path.parts):
        return None
    language = EXTENSIONS.get(path.suffix.lower())
    return language if language in languages else None


def safe_name(name):
    if (len(name) > 1024 or any(unicodedata.category(c) in {"Cc", "Cf", "Cs"} for c in name)
            or any(part in {"", ".", ".."} for part in name.split("/"))):
        raise ValueError("unsupported source path")
    return name


def read_regular(path, limit=MAX_FILE_BYTES):
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected a regular, non-symlink file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("expected a regular file within size limit")
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("file exceeds size limit")
    return raw


def paths(root, languages=("python",)):
    def fail(error):
        raise error
    if root.is_symlink() or not root.is_dir():
        raise ValueError("choose a non-symlink directory as the import root")
    discovered = 0
    for parent, dirs, files in os.walk(root, followlinks=False, onerror=fail):
        discovered += len(dirs) + len(files)
        if discovered > MAX_DISCOVERED:
            raise ValueError("source tree exceeds discovery limit")
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not d.startswith(".")
                         and not Path(parent, d).is_symlink())
        for name in sorted(files):
            path = Path(parent, name)
            rel = path.relative_to(root).as_posix()
            if language_of(rel, languages) and not path.is_symlink():
                safe_name(rel)
                if not path.is_file():
                    raise ValueError("selected source is not a regular file")
                yield path


def imports(tree, package):
    # Only unconditional module-level imports contribute edges.
    for node in tree.body:
        if isinstance(node, ast.Import):
            for item in node.names:
                yield item.name, "", node.lineno
        if isinstance(node, ast.ImportFrom):
            prefix = []
            if node.level:
                if node.level > len(package):
                    continue
                prefix = package[:len(package) - node.level + 1]
            if node.module:
                prefix += node.module.split(".")
            for item in node.names:
                yield ".".join(prefix + [item.name]), ".".join(prefix), node.lineno


def cycles(edges):
    """Iterative DFS reports each edge back to an active ancestor."""
    done = set()
    for root in sorted(edges):
        if root in done:
            continue
        stack = [(root, iter(sorted(edges[root])))]
        active = {root: 0}
        while stack:
            source, targets = stack[-1]
            target = next(targets, None)
            if target is None:
                done.add(source)
                del active[source]
                stack.pop()
            elif target in active:
                # A new importer may change DFS entry without changing this cycle.
                names = [name for name, _ in stack[active[target]:]]
                start = names.index(min(names))
                yield names[start:] + names[:start] + [names[start]]
            elif target not in done:
                active[target] = len(stack)
                stack.append((target, iter(sorted(edges[target]))))


def python_summary(raw, name, package, boundaries):
    tree = ast.parse(raw.decode("utf-8-sig"), filename=name)
    nodes = sum(1 for _ in ast.walk(tree))
    if nodes > MAX_NODES:
        raise ValueError("syntax tree exceeds 100,000 nodes")
    checked = Checks(name, tree)
    from .flow import review_flow
    found = checked.findings + review_flow(name, tree)
    if boundaries:
        from .architecture import match_boundaries, python_imports
        found.extend(match_boundaries(name, "python", list(python_imports(tree)), boundaries))
    return nodes, found, checked.duplicate_candidates, list(imports(tree, package)), checked.metrics


def audit_sources(sources, languages, root_name, package_root=False, allow_empty=False, boundaries=(), cache=None):
    selected = tuple(sorted(set(languages)))
    if not selected or any(language not in LANGUAGES for language in selected):
        raise ValueError("unknown or empty language selection")
    coverage = dict.fromkeys(selected, 0)
    modules, pending, findings, parsers, duplicate_groups = {}, {}, [], {}, {}
    from .eloquent import EloquentIndex
    eloquent = EloquentIndex() if "php" in selected else None
    prefix = [root_name] if package_root else []
    count = total_bytes = total_nodes = 0
    seen = set()
    metrics = {"functions": 0, "branches": 0, "maxBranches": 0}
    for name, raw in sources:
        name = safe_name(name)
        language = language_of(name, selected)
        if language is None:
            continue
        if name in seen:
            raise ValueError("duplicate source path")
        seen.add(name)
        count += 1
        total_bytes += len(raw)
        if count > MAX_FILES or total_bytes > MAX_TOTAL_BYTES or len(raw) > MAX_FILE_BYTES:
            raise ValueError("scan exceeds 4,096 files, 64 MiB total or 2 MiB per file")
        rel = PurePosixPath(name)
        try:
            if language == "python":
                parts = prefix + list(rel.with_suffix("").parts)
                package = parts[:-1]
                module = ".".join(package if parts[-1] == "__init__" else parts)
                if module in modules:
                    raise ValueError("ambiguous local module")
                modules[module] = name
                cached = None
                if cache is not None:
                    from .cache import key_for
                    key = key_for(raw, name, package, boundaries, cache.engine)
                    cached = cache.get(key, name)
                summary = cached if cached is not None else python_summary(raw, name, package, boundaries)
                nodes, found, duplicates, candidates, stats = summary
                if cache is not None and cached is None:
                    cache.put(key, summary)
                for k, finding in duplicates:
                    duplicate_groups.setdefault(k, []).append(finding)
                pending[module] = candidates
                metrics["functions"] += stats["functions"]
                metrics["branches"] += stats["branches"]
                metrics["maxBranches"] = max(metrics["maxBranches"], stats["maxBranches"])
            else:
                extension = rel.suffix.lower()
                key = (language, extension == ".tsx")
                if key not in parsers:
                    parsers[key] = parser_for(language, extension)
                found, nodes = inspect(raw, name, language, extension, parsers[key], boundaries, eloquent)
            total_nodes += nodes
            if total_nodes > MAX_TOTAL_NODES or len(findings) + len(found) > MAX_FINDINGS:
                raise ValueError("scan exceeds 2 million nodes or 20,000 findings")
            findings.extend(found)
            coverage[language] += 1
        except SyntaxError as exc:
            raise ValueError(f"{name}:{exc.lineno}: {exc.msg}") from exc
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"{name}: {exc}") from exc
    if not count and not allow_empty:
        raise ValueError("no selected source files found under the import root")
    if eloquent is not None:
        findings.extend(eloquent.findings())
        if len(findings) > MAX_FINDINGS:
            raise ValueError("scan exceeds 20,000 findings")
    for group in duplicate_groups.values():
        if len({f.path for f in group}) >= 2:
            if len(findings) + len(group) > MAX_FINDINGS:
                raise ValueError("scan exceeds 20,000 findings")
            findings.extend(group)
    edges = {module: {} for module in modules}
    for source, candidates in pending.items():
        for full, fallback, line in candidates:
            target = full if full in modules else fallback
            if target in modules and target != source:
                edges[source].setdefault(target, line)
    cycle_count = 0
    for cycle in cycles(edges):
        cycle_count += 1
        first = cycle[0]
        detail = " -> ".join(cycle)
        findings.append(Finding(
            "ARCH001", modules[first], edges[first][cycle[1]], "<module>", detail, detail,
        ))
        if len(findings) > MAX_FINDINGS:
            raise ValueError("scan exceeds 20,000 findings")
    graph = {"modules": len(modules), "localEdges": sum(map(len, edges.values())),
             "representativeCycles": cycle_count, "maxFanOut": max(map(len, edges.values()), default=0),
             "duplicateGroups": sum(len({f.path for f in group}) >= 2 for group in duplicate_groups.values())}
    return Audit(count, coverage, sorted(findings, key=lambda f: (f.path, f.line, f.rule)),
                 total_bytes, total_nodes, {"python": {**metrics, **graph}})


def audit_local(root, languages=("python",), boundaries=(), cache=None):
    root = Path(root)
    def sources():
        for path in paths(root, languages):
            yield path.relative_to(root).as_posix(), read_regular(path)
    return audit_sources(sources(), languages, root.absolute().name,
                         package_root=(root / "__init__.py").is_file()
                         and not (root / "__init__.py").is_symlink(), boundaries=boundaries, cache=cache)


def scan(root):
    """Preserve the Python-only v0.1 API."""
    report = audit_local(root)
    return report.files, report.findings
