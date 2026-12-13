"""Narrow straight-line Laravel request-to-SQL-text candidate analysis.

No framework execution, cross-method dataflow or claims about sanitizers.
Only explicit Request parameter types and recognized DB facade calls.
"""
from .checks import Finding
from .php_context import value, simple_imports, resolve_type, FACADE, from_facade, FUNCTIONS
from .native_context import named, walk

REQUEST = "illuminate\\http\\request"
SOURCES = {"input", "query", "post", "get", "header", "cookie", "route"}
DIRECT = {"select", "selectone", "scalar", "statement", "affectingstatement",
          "insert", "update", "delete", "unprepared", "raw"}
RAW = {"whereraw", "orwhereraw", "orderbyraw", "selectraw", "havingraw", "groupbyraw"}


def arguments(node):
    """Recognize ordinary positional arguments, not unpacking or named args."""
    args = node.child_by_field_name("arguments")
    if args is None:
        return []
    out = []
    for arg in named(args):
        parts = named(arg)
        if (arg.type != "argument" or len(parts) != 1
                or arg.child_by_field_name("name") is not None
                or arg.child_by_field_name("reference_modifier") is not None
                or parts[0].type == "variadic_unpacking"):
            return []
        out.append(parts[0])
    return out


def dirty(raw, node, requests, names, depth=0):
    if node is None:
        return False
    if depth > 64:
        raise ValueError("PHP flow expression exceeds depth budget")
    if node.type == "variable_name":
        return value(raw, node) in names
    if node.type == "member_call_expression":
        return (value(raw, node.child_by_field_name("object")) in requests
                and value(raw, node.child_by_field_name("name")).lower() in SOURCES)
    if node.type == "binary_expression" and value(raw, node.child_by_field_name("operator")) == ".":
        return any(dirty(raw, child, requests, names, depth+1) for child in named(node))
    if node.type in {"encapsed_string", "parenthesized_expression"}:
        return any(dirty(raw, child, requests, names, depth+1) for child in named(node))
    return False


def sink(raw, node, aliases):
    if node is None:
        return False
    method = value(raw, node.child_by_field_name("name")).lower()
    if node.type == "scoped_call_expression":
        return (resolve_type(value(raw, node.child_by_field_name("scope")), aliases) == FACADE
                and method in DIRECT)
    return (node.type == "member_call_expression" and method in RAW
            and from_facade(raw, node.child_by_field_name("object"), aliases))


def findings(raw, root, path, anchor):
    aliases = simple_imports(raw, root)
    result = []
    for function in walk(root):
        if function.type not in FUNCTIONS:
            continue
        requests = set()
        for param in named(function.child_by_field_name("parameters")):
            if param.type != "simple_parameter" or param.child_by_field_name("reference_modifier") is not None:
                continue
            if resolve_type(value(raw, param.child_by_field_name("type")), aliases) == REQUEST:
                requests.add(value(raw, param.child_by_field_name("name")))
        if not requests:
            continue
        names = set()
        scope = value(raw, function.child_by_field_name("name")) or "<function>"
        for stmt in named(function.child_by_field_name("body")):
            if stmt.type not in {"expression_statement", "return_statement"} or len(named(stmt)) != 1:
                break  # Deliberately decline control flow / side effect inference.
            expression = named(stmt)[0]
            target = None
            if expression.type == "assignment_expression":
                left = expression.child_by_field_name("left")
                if left is None or left.type != "variable_name":
                    break
                target = value(raw, left)
                expression = expression.child_by_field_name("right")
            if sink(raw, expression, aliases):
                args = arguments(expression)
                if args and dirty(raw, args[0], requests, names):
                    result.append(Finding("SEC006", path, expression.start_point.row+1, scope,
                        "typed Laravel request reaches raw SQL text argument", anchor(raw, expression)))
                    if len(result) > 1000:
                        raise ValueError("PHP flow finding limit exceeded")
            if target is not None:
                incoming = dirty(raw, expression, requests, names)
                # Rebinding destroys a typed request identity.
                requests.discard(target)
                names.discard(target)
                if incoming:
                    names.add(target)
                # Unknown calls may modify aliases or input by reference.
                elif expression is not None and expression.type in {"function_call_expression","member_call_expression","scoped_call_expression"}:
                    break
            else:
                break  # Only straight-line assignments and a final direct call.
    return result
