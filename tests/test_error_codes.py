from __future__ import annotations

import ast
from pathlib import Path

from szejo.server import SERVED, load_contract, load_routes

ROOT = Path(__file__).resolve().parents[1]
SOURCES = (
    ROOT / "src" / "szejo" / "server.py",
    ROOT / "src" / "szejo" / "gate.py",
    ROOT / "src" / "szejo" / "auth.py",
)
AUTH_ROOTS = frozenset({"bearer_token", "verify", "require_scope"})


def call_name(node: ast.Call) -> str | None:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def const_int(node: ast.AST | None) -> int | None:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    ):
        return node.value
    return None


def const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def argument(call: ast.Call, index: int, keyword: str) -> ast.AST | None:
    if len(call.args) > index:
        return call.args[index]
    for item in call.keywords:
        if item.arg == keyword:
            return item.value
    return None


def nodes_of(fn: ast.AST) -> list[ast.AST]:
    found: list[ast.AST] = []
    for child in ast.iter_child_nodes(fn):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        found.append(child)
        found.extend(nodes_of(child))
    return found


def functions() -> dict[str, list[ast.AST]]:
    found: dict[str, list[ast.AST]] = {}
    for path in SOURCES:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found.setdefault(node.name, []).append(node)
    return found


def call_pair(call: ast.Call) -> tuple[int, str] | None:
    name = call_name(call)
    if name in {"Rejected", "GateError", "AuthError", "_reject"}:
        status = const_int(argument(call, 0, "status"))
        code = const_str(argument(call, 1, "code"))
    elif name == "_blocked":
        status = const_int(argument(call, 2, "status"))
        code = const_str(argument(call, 3, "code"))
    elif name == "unauthenticated":
        status = 401
        node = argument(call, 1, "code")
        code = "invalid_token" if node is None else const_str(node)
    elif name == "forbidden":
        status = 403
        node = argument(call, 1, "code")
        code = "insufficient_scope" if node is None else const_str(node)
    else:
        return None
    if status is None or code is None:
        return None
    return status, code


def assignment_pair(node: ast.Assign) -> tuple[int, str] | None:
    if len(node.targets) != 1 or not isinstance(node.value, ast.Tuple):
        return None
    status = None
    code = None
    for elt in node.value.elts:
        if status is None and const_int(elt) is not None:
            status = const_int(elt)
        elif isinstance(elt, ast.Call) and call_name(elt) == "_error" and elt.args:
            code = const_str(elt.args[0])
    if status is None or code is None:
        return None
    return status, code


def pairs_in(fn: ast.AST) -> set[tuple[int, str]]:
    found: set[tuple[int, str]] = set()
    for node in nodes_of(fn):
        if isinstance(node, ast.Call):
            pair = call_pair(node)
            if pair is not None:
                found.add(pair)
        elif isinstance(node, ast.Assign):
            pair = assignment_pair(node)
            if pair is not None:
                found.add(pair)
    return found


def callees(fn: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in nodes_of(fn):
        if isinstance(node, ast.Call):
            name = call_name(node)
            if name is not None:
                names.add(name)
    return names


def closure(index: dict[str, list[ast.AST]], roots: set[str]) -> set[tuple[int, str]]:
    found: set[tuple[int, str]] = set()
    seen: set[str] = set()
    stack = list(roots)
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        for fn in index.get(name, []):
            found |= pairs_in(fn)
            for callee in callees(fn):
                if callee not in seen and callee in index:
                    stack.append(callee)
    return found


def tuple_codes(fn: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in nodes_of(fn):
        if not isinstance(node, ast.Tuple) or len(node.elts) != 2:
            continue
        status = const_int(node.elts[0])
        code = const_str(node.elts[1])
        if status is None or code is None or not 400 <= status <= 599:
            continue
        if code.isidentifier():
            found.add(code)
    return found


def source_codes(index: dict[str, list[ast.AST]]) -> set[str]:
    codes: set[str] = set()
    for fns in index.values():
        for fn in fns:
            codes.update(code for _, code in pairs_in(fn))
            codes.update(tuple_codes(fn))
    return codes


def handler_methods() -> dict[str, str]:
    tree = ast.parse((ROOT / "src" / "szejo" / "server.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.AnnAssign) or not isinstance(node.target, ast.Attribute):
            continue
        if node.target.attr != "handlers" or not isinstance(node.value, ast.Dict):
            continue
        found: dict[str, str] = {}
        for key, value in zip(node.value.keys, node.value.values, strict=True):
            if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
                continue
            if isinstance(value, ast.Attribute):
                found[key.value] = value.attr
        return found
    return {}


def produced() -> dict[str, set[tuple[int, str]]]:
    index = functions()
    handlers = handler_methods()
    auth = closure(index, set(AUTH_ROOTS))
    body = closure(index, {"_read_body"})
    served = pairs_in(index["_serve"][0])
    out: dict[str, set[tuple[int, str]]] = {}
    for route in load_routes(load_contract()):
        errors: set[tuple[int, str]] = set()
        if route.operation_id in handlers:
            errors |= closure(index, {handlers[route.operation_id]})
        if route.scope is not None:
            assert route.operation_id in handlers
            errors |= auth
            errors |= served
        if route.body_schema is not None:
            errors |= body
        out[route.operation_id] = errors
    return out


def test_served_routes_only_use_declared_errors() -> None:
    contract = load_contract()
    code_schema = contract["components"]["schemas"]["Error"]["properties"]["error"]["properties"][
        "code"
    ]
    assert code_schema == {"$ref": "#/components/schemas/ErrorCode"}
    declared = contract["components"]["schemas"]["ErrorCode"]["enum"]
    assert isinstance(declared, list)
    assert len(declared) == len(set(declared))
    index = functions()
    assert set(declared) == source_codes(index)
    routes = load_routes(contract)
    assert {route.operation_id for route in routes} == set(SERVED)
    by_operation = produced()
    assert set(by_operation) == set(SERVED)
    for route in routes:
        operation = contract["paths"][route.template][route.method.lower()]
        assert operation["operationId"] == route.operation_id
        allowed = set(operation["responses"])
        for status, code in sorted(by_operation[route.operation_id]):
            assert str(status) in allowed, f"{route.operation_id} {status} {code}"
            assert code in declared, f"{route.operation_id} {code}"
