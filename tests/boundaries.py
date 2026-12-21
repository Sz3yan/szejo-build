from __future__ import annotations

import ast
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Only:
    target: str
    importers: tuple[str, ...]
    reason: str


@dataclass(frozen=True)
class Leaf:
    module: str
    reason: str


def module_name(package_dir: Path, path: Path) -> str:
    parts = list(path.relative_to(package_dir.parent).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def resolve(current: str, is_package: bool, node: ast.ImportFrom) -> str:
    if node.level == 0:
        return node.module or ""
    base = current.split(".")
    if not is_package:
        base = base[:-1]
    base = base[: len(base) - (node.level - 1)]
    return ".".join([*base, *([node.module] if node.module else [])])


def imports(package_dir: Path) -> dict[str, set[str]]:
    package = package_dir.name
    graph: dict[str, set[str]] = {}
    for path in sorted(package_dir.rglob("*.py")):
        current = module_name(package_dir, path)
        found: set[str] = set()
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                found.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                origin = resolve(current, path.name == "__init__.py", node)
                found.add(origin)
                found.update(f"{origin}.{alias.name}" for alias in node.names)
        graph[current] = {name for name in found if name.split(".")[0] == package}
    return graph


def within(name: str, prefix: str) -> bool:
    return name == prefix or name.startswith(prefix + ".")


def owner(graph: dict[str, set[str]], name: str) -> str | None:
    while name:
        if name in graph:
            return name
        name = name.rpartition(".")[0]
    return None


def check(package_dir: Path, rules: Iterable[Only | Leaf]) -> list[str]:
    graph = imports(package_dir)
    found: list[str] = []
    for importer, targets in sorted(graph.items()):
        modules = {owner(graph, name) for name in targets} - {None, importer}
        for rule in rules:
            if isinstance(rule, Only):
                if within(importer, rule.target) or any(
                    within(importer, allowed) for allowed in rule.importers
                ):
                    continue
                for name in sorted(m for m in modules if m and within(m, rule.target)):
                    found.append(f"{importer} imports {name}. {rule.reason}")
            elif within(importer, rule.module):
                outside = sorted(m for m in modules if m and not within(m, rule.module))
                package = package_dir.name
                for name in outside:
                    if name != package:
                        found.append(f"{importer} imports {name}. {rule.reason}")
    return found
