"""Python analysis with the ast module (no code is imported or executed).

For each module:
  - import aliases are resolved, so `from cryptography.hazmat.primitives.asymmetric
    import rsa as r; r.generate_private_key(...)` is recognised
  - calls and attributes listed in data/rules/python.yaml are matched by suffix
    of the fully qualified name
  - arguments are resolved: literals; names assigned in the same function;
    module constants, including constants imported from other scanned modules;
    simple attribute chains (hashes.SHA1()); and, when the argument is a
    parameter of the enclosing function, the literal values passed at every
    call site of that function in the scanned code (one level)
"""

from __future__ import annotations

import ast
import functools
from collections import defaultdict
from typing import Any

from kvant import datastore
from kvant.code.engine import render


@functools.cache
def _rules():
    d = datastore.load("rules/python.yaml")
    return d.get("calls", []), d.get("attributes", [])


def _dotted(node: ast.AST) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    if isinstance(node, ast.Call):
        inner = _dotted(node.func)
        if inner:
            return ".".join([inner] + list(reversed(parts)))
    return None


def _suffix_match(full: str, pattern: str) -> bool:
    f, p = full.split("."), pattern.split(".")
    if len(p) > len(f):
        # an unresolved local name like `rsa.generate_private_key` matches the tail
        return f == p[-len(f):] and len(f) >= 2
    return f[-len(p):] == p


class Module:
    def __init__(self, rel: str, tree: ast.Module):
        self.rel = rel
        self.tree = tree
        self.modname = rel[:-3].replace("/", ".").removesuffix(".__init__")
        self.aliases: dict[str, str] = {}
        self.constants: dict[str, tuple[Any, int]] = {}
        self.imported_consts: dict[str, tuple[str, str]] = {}  # local -> (module, name)
        self.functions: dict[str, ast.FunctionDef] = {}
        self._collect()

    def _collect(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module:
                base = node.module
                for a in node.names:
                    local = a.asname or a.name
                    self.aliases[local] = f"{base}.{a.name}"
                    self.imported_consts[local] = (base, a.name)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, node)
        for node in self.tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                v = _literal(node.value)
                if v is not None:
                    self.constants[node.targets[0].id] = (v, node.lineno)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                v = _literal(node.value)
                if v is not None:
                    self.constants[node.target.id] = (v, node.lineno)

    def qualify(self, dotted: str) -> str:
        head, _, rest = dotted.partition(".")
        if head in self.aliases:
            return self.aliases[head] + ("." + rest if rest else "")
        return dotted


def _literal(node: ast.AST) -> Any:
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, str)):
        return node.value
    return None


class Analyzer:
    def __init__(self, sources: dict[str, str]):
        self.modules: dict[str, Module] = {}
        self.by_modname: dict[str, Module] = {}
        for rel, text in sources.items():
            try:
                tree = ast.parse(text, filename=rel)
            except (SyntaxError, ValueError):
                continue
            m = Module(rel, tree)
            self.modules[rel] = m
            self.by_modname[m.modname] = m
        self.call_sites: dict[str, list[tuple[Module, ast.Call]]] = defaultdict(list)
        for m in self.modules.values():
            for node in ast.walk(m.tree):
                if isinstance(node, ast.Call):
                    d = _dotted(node.func)
                    if d:
                        self.call_sites[d.split(".")[-1]].append((m, node))

    # ------------------------------------------------------------ resolution
    def module_const(self, m: Module, name: str, depth: int = 0) -> tuple[Any, str]:
        if name in m.constants:
            v, ln = m.constants[name]
            return v, f"{name} = {v!r} at {m.rel}:{ln}"
        if name in m.imported_consts and depth < 3:
            mod, orig = m.imported_consts[name]
            target = self.by_modname.get(mod) or next(
                (x for k, x in self.by_modname.items() if k.endswith("." + mod) or k == mod.split(".")[-1]), None)
            if target is not None:
                v, step = self.module_const(target, orig, depth + 1)
                if v is not None:
                    return v, f"{name} imported from {mod}; {step}"
        return None, ""

    def resolve(self, m: Module, func: ast.AST | None, node: ast.AST, depth: int = 0) -> list[tuple[Any, list[str]]]:
        """Possible values for an argument expression, each with its trace."""
        lit = _literal(node)
        if lit is not None:
            return [(lit, [])]
        if isinstance(node, (ast.Attribute, ast.Call)):
            d = _dotted(node.func if isinstance(node, ast.Call) else node)
            if d:
                q = m.qualify(d)
                return [(q.split(".")[-1], [f"{d} resolves to {q}"])]
        if isinstance(node, ast.Name):
            name = node.id
            if func is not None:
                for sub in ast.walk(func):
                    if isinstance(sub, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name
                                                           for t in sub.targets):
                        v = _literal(sub.value)
                        if v is not None:
                            return [(v, [f"{name} = {v!r} at {m.rel}:{sub.lineno}"])]
                params = [a.arg for a in func.args.args + func.args.kwonlyargs]
                if name in params and depth < 1:
                    return self._from_call_sites(m, func, name, params, depth)
            v, step = self.module_const(m, name)
            if v is not None:
                return [(v, [step])]
            return [(None, [f"{name} not resolved"])]
        return [(None, ["expression not resolved"])]

    def _from_call_sites(self, m: Module, func, pname: str, params: list[str], depth: int):
        out = []
        pos = params.index(pname)
        is_method = bool(params) and params[0] in ("self", "cls")
        defaults = func.args.defaults
        for cm, call in self.call_sites.get(func.name, [])[:50]:
            arg = None
            for kw in call.keywords:
                if kw.arg == pname:
                    arg = kw.value
            p = pos - (1 if is_method and isinstance(call.func, ast.Attribute) else 0)
            if arg is None and 0 <= p < len(call.args):
                arg = call.args[p]
            if arg is None:
                continue
            caller = _enclosing_function(cm.tree, call)
            for v, tr in self.resolve(cm, caller, arg, depth + 1):
                out.append((v, [f"{pname} is a parameter of {func.name}(); call at {cm.rel}:{call.lineno}"] + tr))
        if not out:
            n_def = len(defaults)
            idx = len(func.args.args) - n_def
            if pos >= idx and n_def:
                v = _literal(defaults[pos - idx])
                if v is not None:
                    return [(v, [f"{pname} default {v!r} in {func.name}() at {m.rel}:{func.lineno}"])]
            return [(None, [f"{pname} is a parameter of {func.name}(); no resolvable call site"])]
        return out

    # ------------------------------------------------------------ matching
    def hits(self):
        calls, attrs = _rules()
        for m in self.modules.values():
            parents = _parent_map(m.tree)
            for node in ast.walk(m.tree):
                if isinstance(node, ast.Call):
                    d = _dotted(node.func)
                    if not d:
                        continue
                    q = m.qualify(d)
                    for rule in calls:
                        if not _suffix_match(q, rule["call"]):
                            continue
                        func = _enclosing_function_p(parents, node)
                        variants: list[tuple[dict, list[str]]] = [({}, [])]
                        for aname, spec in (rule.get("args") or {}).items():
                            argnode = None
                            for kw in node.keywords:
                                if kw.arg == spec.get("kw"):
                                    argnode = kw.value
                            if argnode is None and "pos" in spec and spec["pos"] < len(node.args):
                                argnode = node.args[spec["pos"]]
                            if argnode is None:
                                continue
                            new = []
                            for vals, tr in variants:
                                for v, t in self.resolve(m, func, argnode):
                                    new.append(({**vals, aname: v}, tr + t))
                            variants = new
                        for vals, tr in variants[:10]:
                            name = render(rule["alg"], {k: _clean(v) for k, v in vals.items()})
                            if name:
                                yield {"rel": m.rel, "line": node.lineno, "name": name, "role": rule["role"],
                                       "dimension": rule["dimension"], "rule": f"python:{rule['call']}",
                                       "trace": tr, "agility": rule.get("agility", "code"),
                                       "qualified": q}
                        break
                elif isinstance(node, ast.Attribute):
                    d = _dotted(node)
                    if not d:
                        continue
                    q = m.qualify(d)
                    for rule in attrs:
                        if _suffix_match(q, rule["attr"]) and len(q.split(".")) >= 2:
                            yield {"rel": m.rel, "line": node.lineno, "name": rule["alg"], "role": rule["role"],
                                   "dimension": rule["dimension"], "rule": f"python:{rule['attr']}",
                                   "trace": [], "agility": rule.get("agility", "code"), "qualified": q}
                            break


def _clean(v: Any) -> Any:
    if isinstance(v, str):
        s = v.replace("()", "")
        s = {"PROTOCOL_TLS_CLIENT": "", "PROTOCOL_TLS_SERVER": "", "PROTOCOL_TLS": ""}.get(s, s)
        return s.removeprefix("PROTOCOL_").removeprefix("MODE_")
    return v


def _parent_map(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    p = {}
    for node in ast.walk(tree):
        for c in ast.iter_child_nodes(node):
            p[c] = node
    return p


def _enclosing_function_p(parents, node):
    while node in parents:
        node = parents[node]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return node
    return None


def _enclosing_function(tree, target):
    return _enclosing_function_p(_parent_map(tree), target)


def scan_modules(sources: dict[str, str]):
    an = Analyzer(sources)
    seen = set()
    for h in an.hits():
        key = (h["rel"], h["line"], h["name"], h["rule"])
        if key in seen:
            continue
        seen.add(key)
        yield h
