"""Small read-only MCP stdio server with administrator-selected source roots."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

from . import __version__
from .__main__ import language_selection
from .checks import PRIORITY
from .report import compare
from .review import task
from .scan import audit_local

MAX_FRAME = 128 * 1024
PROTOCOLS = ("2025-11-25", "2025-06-18", "2024-11-05")
LABEL = re.compile(r"[a-z][a-z0-9_-]{0,47}\Z")


def strict(raw):
    def pairs(items):
        obj = {}
        for k, v in items:
            if k in obj:
                raise ValueError("duplicate key")
            obj[k] = v
        return obj
    def invalid(_):
        raise ValueError("invalid number")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid)


class Session:
    def __init__(self, roots, languages, locations=False):
        self.roots = roots
        self.languages = languages
        self.locations = locations
        self.initialized = self.ready = False

    def tools(self):
        return [{
            "name": "audit_project",
            "description": "Review an administrator-approved local project without executing or uploading source. Returns rule counts.",
            "inputSchema": {"type": "object", "additionalProperties": False,
                            "required": ["project"], "properties": {"project": {"enum": sorted(self.roots)}}},
            "annotations": {"readOnlyHint": True, "destructiveHint": False,
                            "idempotentHint": True, "openWorldHint": False},
        }]

    def call(self, params):
        if not isinstance(params, dict) or params.get("name") != "audit_project":
            raise ValueError("unknown tool")
        args = params.get("arguments")
        if not isinstance(args, dict) or set(args) != {"project"} or not isinstance(args["project"], str):
            raise ValueError("use an approved project label")
        if args["project"] not in self.roots:
            raise ValueError("unknown project")
        root = self.roots[args["project"]]
        if root.resolve(strict=True) != root or root.is_symlink():
            raise ValueError("approved project root changed")
        result = audit_local(root, self.languages)
        findings = list(compare(result.findings, Counter()))
        out = {"project": args["project"], "coverage": result.coverage, "files": result.files,
               "verdict": "BLOCK" if findings else "PASS", "total": len(findings),
               "rules": dict(sorted(Counter(f["rule"] for f in findings).items())),
               "highPriority": sum(PRIORITY[f["rule"]] == "high" for f in findings)}
        if self.locations:
            # Operator opt-in, not caller-controlled. Cap sensitive location metadata.
            out["reviewTask"] = task(findings[:50])
            out["truncatedLocations"] = len(findings) > 50
        return out

    def handle(self, request):
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0" or not isinstance(request.get("method"), str):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request"}}
        rid = request.get("id")
        has_id = "id" in request
        method = request["method"]
        if has_id and not (isinstance(rid, str) and len(rid) <= 128 or type(rid) is int and abs(rid) < 2**53):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request ID"}}
        def reply(result):
            return {"jsonrpc": "2.0", "id": rid, "result": result}
        def error(code, message):
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}
        if method == "notifications/initialized" and not has_id:
            self.ready = self.initialized
            return None
        if not has_id:
            return None  # Never execute tools from a notification.
        if method == "initialize":
            params = request.get("params")
            if self.initialized or not isinstance(params, dict) or not isinstance(params.get("protocolVersion"), str):
                return error(-32602, "Invalid initialization")
            self.initialized = True
            protocol = params["protocolVersion"]
            return reply({"protocolVersion": protocol if protocol in PROTOCOLS else PROTOCOLS[0],
                          "serverInfo": {"name": "ai-code-auditor", "version": __version__},
                          "capabilities": {"tools": {}}})
        if method == "ping":
            return reply({})
        if not self.ready:
            return error(-32002, "Initialize first")
        if method == "tools/list":
            return reply({"tools": self.tools()})
        if method == "tools/call":
            try:
                payload = self.call(request.get("params"))
                encoded = json.dumps(payload, ensure_ascii=True)
                if len(encoded) > MAX_FRAME:
                    raise ValueError("response exceeds limit")
                return reply({"content": [{"type": "text", "text": encoded}]})
            except (ValueError, OSError, RecursionError):
                return reply({"isError": True, "content": [{"type": "text", "text":
                    '{"verdict":"INCOMPLETE","message":"Review project scope, parser availability and input limits."}'}]})
        return error(-32601, "Method not found")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only local MCP server")
    parser.add_argument("--root", action="append", required=True, help="label=/absolute/approved/path")
    parser.add_argument("--languages", default="python")
    parser.add_argument("--locations", action="store_true", help="explicitly allow limited finding location metadata")
    args = parser.parse_args(argv)
    roots = {}
    try:
        for entry in args.root:
            label, sep, raw = entry.partition("=")
            path = Path(raw)
            if not sep or not LABEL.fullmatch(label) or label in roots or not path.is_absolute() or path.is_symlink() or not path.is_dir():
                raise ValueError("invalid approved project root")
            roots[label] = path.resolve(strict=True)
        if len(roots) > 16:
            raise ValueError("too many approved roots")
        session = Session(roots, language_selection(args.languages), args.locations)
    except (ValueError, OSError) as exc:
        print("MCP startup incomplete: " + str(exc), file=sys.stderr)
        return 2
    while True:
        line = sys.stdin.buffer.readline(MAX_FRAME + 1)
        if not line:
            return 0
        if len(line) > MAX_FRAME:
            print("MCP frame exceeds limit", file=sys.stderr)
            return 2
        try:
            response = session.handle(strict(line))
        except (ValueError, RecursionError, UnicodeError):
            response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        if response is not None:
            print(json.dumps(response, ensure_ascii=True), flush=True)


if __name__ == "__main__":
    sys.exit(main())
