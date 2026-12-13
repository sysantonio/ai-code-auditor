"""A narrow straight-line Python input propagation review.

Not a full taint engine. Track explicit input() through simple local
assignments and string expressions. Clear state at control-flow boundaries.
Findings carry only fixed descriptions and hashed structural anchors.
"""
import ast
from hashlib import sha256

from .checks import Finding

def tainted(node, names, input_allowed):
    if node is None:
        return False
    if isinstance(node,ast.Name):
        return node.id in names
    if isinstance(node,ast.Call):
        return input_allowed and isinstance(node.func,ast.Name) and node.func.id=="input"
    if isinstance(node,(ast.BinOp,ast.JoinedStr,ast.FormattedValue)):
        return any(tainted(c,names,input_allowed) for c in ast.iter_child_nodes(node))
    return False

def bound(tree,name):
    # Conservative across file: decline builtin recognition if the name is
    # syntactically bound anywhere, rather than misidentify a custom callable.
    for n in ast.walk(tree):
        if isinstance(n,ast.Name) and n.id==name and isinstance(n.ctx,(ast.Store,ast.Del)):
            return True
        if isinstance(n,ast.arg) and n.arg==name:
            return True
        if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)) and n.name==name:
            return True
        if isinstance(n,ast.alias) and (n.asname or n.name.split(".")[0])==name:
            return True
        if isinstance(n,ast.ExceptHandler) and n.name==name:
            return True
    return False

def review_flow(path,tree):
    allowed=not bound(tree,"input")
    if not allowed:
        return []
    eval_allowed=not bound(tree,"eval")
    exec_allowed=not bound(tree,"exec")
    out=[]
    blocks=[("<module>",tree.body)]
    blocks.extend((n.name,n.body) for n in ast.walk(tree) if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)))
    for scope,body in blocks:
        names=set()
        for stmt in body:
            if isinstance(stmt,ast.Assign) and len(stmt.targets)==1 and isinstance(stmt.targets[0],ast.Name):
                key=stmt.targets[0].id
                dirty=tainted(stmt.value,names,allowed)
                names.discard(key)
                if dirty:
                    names.add(key)
            elif isinstance(stmt,ast.AnnAssign) and isinstance(stmt.target,ast.Name):
                key=stmt.target.id
                dirty=tainted(stmt.value,names,allowed)
                names.discard(key)
                if dirty:
                    names.add(key)
            elif isinstance(stmt,(ast.Expr,ast.Return)):
                call=stmt.value
                if isinstance(call,ast.Call) and call.args:
                    rule=None
                    if tainted(call.args[0],names,allowed):
                        if isinstance(call.func,ast.Attribute) and call.func.attr=="execute" and isinstance(call.func.value,ast.Name) and call.func.value.id in {"db","conn","cursor","cur","connection","session"}:
                            rule="SEC004"
                        elif isinstance(call.func,ast.Name) and ((call.func.id=="eval" and eval_allowed) or (call.func.id=="exec" and exec_allowed)):
                            rule="SEC005"
                    if rule:
                        out.append(Finding(rule,path,call.lineno,scope,"explicit input reaches a sensitive argument",
                                           sha256(ast.dump(call,include_attributes=False).encode()).hexdigest()))
                        if len(out)>1000:
                            raise ValueError("file exceeds flow finding limit")
                # Unknown calls may change state. Avoid assuming a sanitization
                # or carrying a name through arbitrary side effects.
                names.clear()
            else:
                names.clear()
    return out
