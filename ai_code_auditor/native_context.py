"""Conservative context hints and narrow Go JSON review signals.

These hints do not authorize a waiver. No general type/data-flow proof is
claimed for method names, macro targets or imported decoder aliases.
"""
import re


def named(node):
    return [c for c in node.named_children if c.type not in ("comment","line_comment","block_comment")] if node is not None else []


def enclosing(node, types):
    parent=node.parent
    while parent is not None:
        if parent.type in types:
            return parent
        parent=parent.parent
    return None


def walk(root, stop=()):
    if root is None:
        return
    stack=[root]
    while stack:
        node=stack.pop()
        yield node
        if node!=root and node.type in stop:
            continue
        stack.extend(reversed(named(node)))


def await_context(raw,node,value):
    call=next(iter(named(node)),None)
    if call is None or call.type!="call_expression":
        return "await in loop"
    function=call.child_by_field_name("function")
    if function is not None and function.type=="member_expression":
        method=value(raw,function.child_by_field_name("property"))
        if method=="read":
            return "await reader-like call in loop; review sequential stream contract"
    loop=enclosing(node,{"for_in_statement","for_statement","while_statement","do_statement",
                          "function_declaration","function_expression","arrow_function","method_definition"})
    if loop is not None and loop.type=="for_in_statement" and any(c.type=="await" for c in loop.children):
        return "await in async iteration; review ordering and output backpressure"
    return "await in loop"


def rust_context(raw,function,value):
    receiver=function.child_by_field_name("value")
    if receiver is not None and receiver.type=="macro_invocation":
        name=value(raw,receiver.child_by_field_name("macro"))
        if name in ("write","writeln","std::write","std::writeln"):
            return "formatting macro result; verify destination and formatter error contract"
    return "unwrap/expect call"


def go_json_candidates(raw,root,value):
    """Report unknown-field rejection followed by Decode on a local decoder.

    Only plain encoding/json aliases and simple top-level body declarations
    are resolved. Existing duplicate checks elsewhere may make this benign.
    No assertion is made that the input is untrusted or a defect exists.
    """
    aliases=set()
    for node in walk(root):
        if node.type=="import_spec" and value(raw,node.child_by_field_name("path")) in ('"encoding/json"','\x60encoding/json\x60'):
            alias=value(raw,node.child_by_field_name("name")) or "json"
            if re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*",alias) and alias!="_":
                aliases.add(alias)
    if not aliases:
        return
    functions={"function_declaration","method_declaration","func_literal"}
    for func in walk(root):
        if func.type not in functions:
            continue
        body=func.child_by_field_name("body")
        if body is None:
            continue
        # The Go grammar represents a block as a statement_list in current
        # versions; accept either shape without traversing conditional bodies.
        statements=named(body)
        if len(statements)==1 and statements[0].type=="statement_list":
            statements=named(statements[0])
        tracked={}
        for stmt in statements:
            if stmt.type=="short_var_declaration":
                left=named(stmt.child_by_field_name("left"))
                right=named(stmt.child_by_field_name("right"))
                for item in left:
                    tracked.pop(value(raw,item),None)
                if len(left)==len(right)==1 and left[0].type=="identifier" and right[0].type=="call_expression":
                    callee=right[0].child_by_field_name("function")
                    if callee is not None and callee.type=="selector_expression":
                        alias=value(raw,callee.child_by_field_name("operand"))
                        method=value(raw,callee.child_by_field_name("field"))
                        if alias in aliases and method=="NewDecoder":
                            tracked[value(raw,left[0])]=False
                continue
            if not tracked:
                continue
            # Conservatively invalidate candidates on local rebindings, even
            # in branches; we deliberately do not infer receiver identity there.
            nodes=list(walk(stmt,functions))
            for n in nodes:
                if n.type in ("assignment_statement","short_var_declaration","var_spec"):
                    lhs=n.child_by_field_name("left") or n.child_by_field_name("name")
                    if lhs is not None:
                        for name in list(tracked):
                            if re.search(r"\b"+re.escape(name)+r"\b",value(raw,lhs)):
                                tracked.pop(name)
            for n in nodes:
                if n.type!="call_expression":
                    continue
                callee=n.child_by_field_name("function")
                if callee is None or callee.type!="selector_expression":
                    continue
                receiver=value(raw,callee.child_by_field_name("operand"))
                if receiver not in tracked:
                    continue
                method=value(raw,callee.child_by_field_name("field"))
                if method=="DisallowUnknownFields" and stmt.type=="expression_statement":
                    tracked[receiver]=True
                elif method=="Decode" and tracked[receiver]:
                    args=named(n.child_by_field_name("arguments"))
                    if len(args)==1 and args[0].type=="unary_expression" and value(raw,args[0]).lstrip().startswith("&"):
                        yield n,value(raw,func.child_by_field_name("name")) or "<function>"
                        # One review signal per decoder, not each repeated read.
                        tracked[receiver]=False
