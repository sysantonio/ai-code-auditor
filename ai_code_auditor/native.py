"""Optional syntax-tree adapters. No target code, imports or build scripts run."""
from hashlib import sha256
from importlib import import_module

from .checks import Finding
from .php_context import framework_findings
from .php_flow import findings as php_flow_findings
from .php_helpers import findings as php_helper_findings
from .native_context import await_context, rust_context, go_json_candidates

EXTENSIONS = {
    ".py": "python", ".php": "php", ".js": "javascript", ".jsx": "javascript",
    ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript",
    ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".go": "go", ".rs": "rust", ".java": "java",
}
LANGUAGES = tuple(sorted(set(EXTENSIONS.values())))
MODULES = {
    "php": "tree_sitter_php", "javascript": "tree_sitter_javascript",
    "typescript": "tree_sitter_typescript", "go": "tree_sitter_go",
    "rust": "tree_sitter_rust", "java": "tree_sitter_java",
}
MAX_NODES = 100_000
MAX_ANCHOR_BYTES = 64 * 1024
FUNCTIONS = {
    "function_declaration", "function_definition", "function_expression",
    "arrow_function", "method_definition", "method_declaration",
    "constructor_declaration", "lambda_expression", "anonymous_function",
    "func_literal", "function_item", "closure_expression",
}
LOOPS = {
    "for_statement", "for_in_statement", "for_of_statement", "foreach_statement",
    "while_statement", "do_statement", "do_while_statement",
    "enhanced_for_statement", "loop_expression", "for_expression", "while_expression",
}
COMMENTS = {"comment", "line_comment", "block_comment", "documentation_comment"}
DB_RECEIVERS = {"db", "conn", "connection", "pdo", "cursor", "stmt", "statement"}


def parser_for(language, extension):
    try:
        from tree_sitter import Language, Parser
        module = import_module(MODULES[language])
        getter = (
            "language_php" if language == "php" else
            ("language_tsx" if extension == ".tsx" else "language_typescript")
            if language == "typescript" else "language"
        )
        return Parser(Language(getattr(module, getter)()))
    except (ImportError, AttributeError, ValueError, TypeError) as exc:
        raise ValueError(f"{language} parser unavailable; install the pinned multilang extra") from exc


def lexeme(raw, node):
    if node is None:
        return ""
    return raw[node.start_byte:node.end_byte].decode("utf-8")


def anchor(raw, node):
    # Hash token text (including literal changes), excluding comments/whitespace.
    if node.end_byte - node.start_byte > MAX_ANCHOR_BYTES:
        raise ValueError("finding anchor exceeds 64 KiB")
    digest = sha256()
    stack = [node]
    while stack:
        child = stack.pop()
        if child.type in COMMENTS:
            continue
        if child.child_count:
            stack.extend(reversed(child.children))
        else:
            token = raw[child.start_byte:child.end_byte]
            digest.update(len(token).to_bytes(4, "big"))
            digest.update(token)
    return digest.hexdigest()


def inspect(raw, path, language, extension, parser, boundaries=(), eloquent=None):
    # Reject invalid UTF-8 before the native parser; never decode with replacement.
    raw.decode("utf-8")
    tree = parser.parse(raw)
    if tree.root_node.has_error:
        raise ValueError(f"{language} syntax not supported or invalid")
    findings = []
    visited = 0
    stack = [(tree.root_node, False, ())]
    while stack:
        node, loop, scope = stack.pop()
        visited += 1
        if visited > MAX_NODES:
            raise ValueError("syntax tree exceeds 100,000 nodes")
        kind = node.type
        if kind in FUNCTIONS:
            loop = False
            name = lexeme(raw, node.child_by_field_name("name"))
            scope = (*scope, name[:128] if name else f"<{kind}>")
        outer_loop = loop
        if kind in LOOPS:
            loop = True
        def emit(rule, detail):
            if len(findings) >= 1000:
                raise ValueError("file exceeds 1,000 findings")
            findings.append(Finding(rule, path, node.start_point.row + 1,
                                    ".".join(scope) or "<module>", detail, anchor(raw, node)))
        if language in {"javascript", "typescript", "php", "java"} and kind == "catch_clause":
            body = node.child_by_field_name("body")
            if body is None:
                body = next((c for c in node.named_children if c.type in {
                    "block", "statement_block", "compound_statement"
                }), None)
            if body is not None and all(c.type in COMMENTS for c in body.named_children):
                emit("REL002", "empty catch")
        if language in {"javascript", "typescript"} and kind == "await_expression" and loop:
            emit("PERF003", await_context(raw, node, lexeme))
        if language == "php":
            if kind == "function_call_expression":
                function = lexeme(raw, node.child_by_field_name("function")).lower()
                if function.lstrip("\\") in {"shell_exec", "exec", "system", "passthru", "popen"}:
                    emit("SEC003", "shell execution call")
            if kind == "member_call_expression" and loop:
                method = lexeme(raw, node.child_by_field_name("name")).lower()
                receiver = lexeme(raw, node.child_by_field_name("object")).lower()
                if method in {"query", "execute", "exec"} and receiver.lstrip("$").split("->")[-1] in DB_RECEIVERS:
                    emit("PERF004", "database-like call in loop")
        if language == "go" and kind == "defer_statement" and loop:
            emit("PERF005", "defer in loop")
        if language == "rust" and kind == "call_expression":
            function = node.child_by_field_name("function")
            if function is not None and function.type == "field_expression":
                field = lexeme(raw, function.child_by_field_name("field"))
                if field in {"unwrap", "expect"}:
                    emit("REL003", rust_context(raw, function, lexeme))
        if language == "java" and kind == "method_invocation" and loop:
            method = lexeme(raw, node.child_by_field_name("name"))
            receiver = lexeme(raw, node.child_by_field_name("object")).lower()
            if method in {"execute", "executeQuery", "executeUpdate"} and receiver.split(".")[-1] in DB_RECEIVERS:
                emit("PERF006", "database-like call in loop")
        # A for initializer / iterable is evaluated once per loop invocation.
        once = [node.child_by_field_name(f) for f in ("initializer", "init", "left", "right", "value")]
        for child in reversed(node.children):
            if child.type in COMMENTS:
                continue
            child_loop = loop
            if kind in LOOPS and any(x is not None and child == x for x in once):
                child_loop = outer_loop
            stack.append((child, child_loop, scope))
    if language == "go":
        for node, scope in go_json_candidates(raw, tree.root_node, lexeme):
            findings.append(Finding("REL004", path, node.start_point.row + 1,
                                    scope, "unknown-field rejection does not reject duplicate JSON keys", anchor(raw, node)))
            if len(findings) > 1000:
                raise ValueError("file exceeds 1,000 findings")
    if language == "php":
        findings.extend(framework_findings(raw, tree.root_node, path, anchor))
        findings.extend(php_flow_findings(raw, tree.root_node, path, anchor))
        findings.extend(php_helper_findings(raw, tree.root_node, path, anchor))
        if eloquent is not None:
            eloquent.add(raw, tree.root_node, path, anchor)
        if boundaries:
            from .architecture import match_boundaries, php_imports
            findings.extend(match_boundaries(path, language, list(php_imports(raw, tree.root_node)), boundaries))
        if len(findings) > 1000:
            raise ValueError("file exceeds 1,000 findings")
    return findings, visited
