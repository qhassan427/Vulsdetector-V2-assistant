"""Deterministic context resolvers over the Phase 0 symbol index.

Each resolver answers one of the questions reviewers said they could not answer
from a function-local snippet (corpus/missing_fact_taxonomy.json). They are
deliberately plain queries plus small, auditable evaluation:

    resolve_macro                transitive #define expansion, numeric where possible
    resolve_declaration          declaration of a symbol, preferring the alert's scope
    resolve_capacity             array capacity of an expression, macros expanded
    resolve_function_definition  a callee's signature and location
    find_callers                 call sites of the alert's enclosing function
    resolve_type_definition      struct/typedef body
    resolve_allocation_site      allocator call that produced a pointer

No LLM, no preprocessing, no build. Every answer carries the file:line it came
from, and anything not answerable returns `found=False` rather than a guess.
"""

from __future__ import annotations

import ast
import functools
import os
import re
import sqlite3
from typing import Any

from tree_sitter import Language, Parser
import tree_sitter_c as ts_c

C_LANG = Language(ts_c.language())

C_KEYWORDS = {
    "if", "else", "for", "while", "do", "switch", "case", "default", "break",
    "continue", "return", "goto", "sizeof", "typedef", "struct", "union", "enum",
    "static", "const", "volatile", "extern", "register", "inline", "unsigned",
    "signed", "char", "short", "int", "long", "float", "double", "void", "size_t",
    "NULL", "true", "false",
}

# argument position holding the destination / source for common sinks
SINK_ARGS = {
    "memcpy": (0, 1), "memmove": (0, 1), "memset": (0, None), "strcpy": (0, 1),
    "strncpy": (0, 1), "strcat": (0, 1), "strncat": (0, 1), "sprintf": (0, None),
    "snprintf": (0, None), "vsprintf": (0, None), "gets": (0, None),
    "sscanf": (2, 0), "fscanf": (2, None), "bcopy": (1, 0),
}


def base_symbol(expr: str) -> str | None:
    """Reduce an lvalue expression to the identifier whose declaration matters.

    `sc->strbuff` -> strbuff, `(char*)buf` -> buf, `tmp[i]` -> tmp
    """
    text = (expr or "").strip()
    text = re.sub(r"^\(\s*[A-Za-z_][\w\s*]*\)\s*", "", text)  # leading cast
    text = text.strip("&* \t")
    if "->" in text or "." in text:
        tail = re.split(r"->|\.", text)[-1]
        match = re.match(r"[A-Za-z_]\w*", tail.strip())
        if match:
            return match.group(0)
    match = re.match(r"[A-Za-z_]\w*", text)
    return match.group(0) if match else None


def identifiers(text: str) -> list[str]:
    seen: list[str] = []
    for name in re.findall(r"[A-Za-z_]\w*", text or ""):
        if name not in C_KEYWORDS and name not in seen:
            seen.append(name)
    return seen


def _safe_int(expr: str) -> int | None:
    """Evaluate a constant integer expression; None if it is not constant."""
    text = (expr or "").strip().rstrip(";").strip()
    text = re.sub(r"\b(\d+)[uUlL]+\b", r"\1", text)          # 64UL -> 64
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    if not text or not re.fullmatch(r"[\d\s+\-*/()<>xXa-fA-F]+", text):
        return None
    try:
        node = ast.parse(text, mode="eval").body
    except SyntaxError:
        return None

    def walk(n: ast.AST) -> int | None:
        if isinstance(n, ast.Constant) and isinstance(n.value, int):
            return n.value
        if isinstance(n, ast.BinOp):
            left, right = walk(n.left), walk(n.right)
            if left is None or right is None:
                return None
            if isinstance(n.op, ast.Add):
                return left + right
            if isinstance(n.op, ast.Sub):
                return left - right
            if isinstance(n.op, ast.Mult):
                return left * right
            if isinstance(n.op, ast.FloorDiv) or isinstance(n.op, ast.Div):
                return left // right if right else None
            if isinstance(n.op, ast.LShift):
                return left << right
            if isinstance(n.op, ast.RShift):
                return left >> right
            return None
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
            inner = walk(n.operand)
            return -inner if inner is not None else None
        return None

    return walk(node)


def first_call(line: str) -> tuple[str | None, list[str]]:
    """Return (callee, argument texts) for the first call in a line."""
    src = b"void _vd_probe(void){ " + line.strip().encode("utf-8", "replace") + b" }"
    try:
        tree = Parser(C_LANG).parse(src)
    except Exception:
        return None, []
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            callee = src[fn.start_byte:fn.end_byte].decode("utf-8", "replace") if fn else None
            args = []
            if args_node is not None:
                for child in args_node.children:
                    if child.type not in {"(", ")", ","}:
                        args.append(src[child.start_byte:child.end_byte].decode("utf-8", "replace"))
            return callee, args
        stack.extend(reversed(node.children))
    return None, []


def split_args(arg_text: str) -> list[str]:
    """Split a call's argument text on top-level commas."""
    text = (arg_text or "").strip()
    if text.startswith("(") and text.endswith(")"):
        text = text[1:-1]
    parts, depth, current = [], 0, []
    for char in text:
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        if char == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    if current:
        parts.append("".join(current).strip())
    return [p for p in parts if p]


def param_index(params: str, symbol: str) -> int | None:
    """Position of `symbol` in a function's parameter list."""
    for i, param in enumerate(split_args(params)):
        if re.search(rf"\b{re.escape(symbol)}\b", param):
            return i
    return None


def find_alias_in_source(source: str, symbol: str) -> dict[str, Any]:
    """Find `symbol = <expr>;` where the right-hand side is not an allocation.

    Local pointers frequently just alias a sized object (`p = sc->strbuff`), so
    the capacity question transfers to whatever they point at.
    """
    pattern = re.compile(
        rf"^\s*{re.escape(symbol)}\s*=\s*(?:\([^)]*\)\s*)?([A-Za-z_][\w\[\]\->. ]*?)\s*;",
    )
    for line_no, line in enumerate(source.splitlines(), 1):
        match = pattern.match(line)
        if match:
            rhs = match.group(1).strip()
            if re.match(r"^(x?m|c|re)alloc|^alloca|^strn?dup|^g_|^k[zc]?alloc|^vmalloc", rhs):
                continue
            if rhs and rhs != symbol:
                return {"found": True, "expression": rhs, "line": line_no}
    return {"found": False}


def find_allocation_in_source(source: str, symbol: str) -> dict[str, Any]:
    """Locate `symbol = <allocator>(...)` inside a function body.

    The index records a call's arguments but not its assignment target, so the
    allocation that gives a pointer its size is found by reading the source.
    """
    allocators = r"(?:x?m|c|re)alloc|alloca|strdup|strndup|g_malloc0?|g_new0?|k[zc]?alloc|vmalloc"
    pattern = re.compile(
        rf"\b{re.escape(symbol)}\s*=\s*(?:\([^)]*\)\s*)?({allocators})\s*\(([^;]*)\)\s*;",
        re.IGNORECASE,
    )
    for line_no, line in enumerate(source.splitlines(), 1):
        match = pattern.search(line)
        if match:
            return {"found": True, "allocator": match.group(1),
                    "size_expression": match.group(2).strip(), "line": line_no}
    return {"found": False}


class RepoIndex:
    """Read-only query layer over one checkout's symbol database."""

    def __init__(self, db_path: str, tree_root: str | None = None) -> None:
        self.db_path = db_path
        # Struct bodies are truncated in the index; the checkout lets a
        # field lookup fall back to the real source.
        self.tree_root = tree_root
        self.last_unresolved: str | None = None
        self.conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        self.conn.row_factory = sqlite3.Row

    # -- macros ---------------------------------------------------------
    @functools.lru_cache(maxsize=4096)
    def resolve_macro(self, name: str, _depth: int = 0) -> dict[str, Any]:
        rows = self.conn.execute(
            "SELECT m.name,m.value,m.is_function_like,m.line,f.path"
            " FROM macros m JOIN files f ON f.id=m.file_id WHERE m.name=?",
            (name,),
        ).fetchall()
        if not rows:
            return {"found": False, "name": name}

        values = {r["value"] for r in rows if r["value"]}
        row = rows[0]
        result: dict[str, Any] = {
            "found": True,
            "name": name,
            "value": row["value"],
            "evidence": f"{row['path']}:{row['line']}",
            "definition_count": len(rows),
            "conflicting_definitions": len(values) > 1,
            "function_like": bool(row["is_function_like"]),
        }

        numeric = _safe_int(row["value"])
        chain = [name]
        value = row["value"]
        depth = 0
        # A macro often expands to another macro; follow the chain, but never in
        # a cycle and never far enough to become unreviewable.
        while numeric is None and depth < 6:
            token = (value or "").strip()
            if not re.fullmatch(r"[A-Za-z_]\w*", token) or token in chain:
                break
            nested = self.conn.execute(
                "SELECT value FROM macros WHERE name=? LIMIT 1", (token,)
            ).fetchone()
            if not nested:
                break
            chain.append(token)
            value = nested["value"]
            numeric = _safe_int(value)
            depth += 1

        result["numeric"] = numeric
        result["expansion_chain"] = chain
        if result["conflicting_definitions"]:
            # Multiple #define sites (typically #ifdef variants) mean the value
            # is build-dependent; refuse to pick one.
            result["numeric"] = None
            result["ambiguous_reason"] = f"{len(values)} distinct definitions"
        return result

    # -- declarations ---------------------------------------------------
    def resolve_declaration(self, name: str, scope: str | None = None) -> dict[str, Any]:
        rows = self.conn.execute(
            "SELECT d.name,d.type,d.array_size,d.scope,d.kind,d.line,f.path"
            " FROM decls d JOIN files f ON f.id=d.file_id WHERE d.name=?",
            (name,),
        ).fetchall()
        if not rows:
            return {"found": False, "name": name}
        # Prefer the alert's own function, then struct fields, then anything.
        ordered = (
            [r for r in rows if scope and r["scope"] == scope]
            or [r for r in rows if r["kind"] == "field"]
            or [r for r in rows if r["kind"] == "var"]
            or list(rows)
        )
        row = ordered[0]
        return {
            "found": True,
            "name": name,
            "type": row["type"],
            "array_size": row["array_size"],
            "kind": row["kind"],
            "scope": row["scope"],
            "evidence": f"{row['path']}:{row['line']}",
            "candidate_count": len(rows),
            "is_pointer": "*" in (row["type"] or "") and not row["array_size"],
        }

    def eval_size_expression(self, expr: str) -> tuple[int | None, list[str]]:
        """Evaluate an array-size expression, substituting macros inside it.

        `PATH_MAX*2+50` is constant, but only once PATH_MAX is expanded; the
        expression as a whole is not a macro name, so it has to be rewritten
        term by term.
        """
        text = (expr or "").strip()
        direct = _safe_int(text)
        if direct is not None:
            return direct, []

        chain: list[str] = []
        substituted = text
        for name in identifiers(text):
            macro = self.resolve_macro(name)
            if not macro["found"]:
                # Constants such as PATH_MAX live in system headers, which are
                # deliberately not in the sparse checkout. Say so, rather than
                # assuming a value the target platform may not use.
                self.last_unresolved = name
                return None, chain
            if macro.get("numeric") is None:
                self.last_unresolved = name
                return None, chain
            chain.append(f"{name}={macro['numeric']}")
            substituted = re.sub(rf"\b{re.escape(name)}\b", str(macro["numeric"]), substituted)
        return (_safe_int(substituted), chain) if chain else (None, chain)

    def resolve_field_capacity(self, expr: str, scope: str | None = None) -> dict[str, Any]:
        """Resolve `obj->field` / `obj.field` through the base object's type.

        Resolving the field name alone is unsound in a large codebase: `local->gb`
        in the NFC stack matched one of 88 declarations called `gb`, and the one
        chosen was an unrelated `s16` in an OMAP display driver. The base
        object's declared type is what disambiguates it.
        """
        match = re.match(r"^\s*&?\s*([A-Za-z_]\w*)\s*(->|\.)\s*([A-Za-z_]\w*)\s*$", expr or "")
        if not match:
            return {"found": False, "reason": "not a simple field access"}
        base, field = match.group(1), match.group(3)

        base_decl = self.resolve_declaration(base, scope)
        if not base_decl["found"]:
            return {"found": False, "reason": f"base object '{base}' not declared"}

        type_text = base_decl.get("type") or ""
        type_match = re.search(r"(?:struct|union|class)\s+([A-Za-z_]\w*)|([A-Za-z_]\w*)",
                               type_text.replace("const", " "))
        type_name = (type_match.group(1) or type_match.group(2)) if type_match else None
        if not type_name:
            return {"found": False, "reason": f"cannot name the type of '{base}' ({type_text})"}

        type_def = self.resolve_type_definition(type_name)
        body = type_def.get("body") or ""
        if not type_def["found"] or field not in body:
            body = self._read_type_body(type_def) or body
        if not body or field not in body:
            return {"found": False, "reason": f"field '{field}' not found in type '{type_name}'",
                    "type_name": type_name}

        # The field's own declaration inside the struct body carries the size.
        field_match = re.search(
            rf"(?:^|[;{{}}\n])\s*([A-Za-z_][\w \t*]*?)\b{re.escape(field)}\s*\[([^\];]*)\]\s*;",
            body)
        if not field_match:
            pointer = re.search(rf"[\w \t]+\*\s*{re.escape(field)}\s*;", body)
            return {"found": False, "type_name": type_name,
                    "reason": (f"'{type_name}.{field}' is a pointer, not a sized array"
                               if pointer else
                               f"no array size on '{type_name}.{field}'"),
                    "evidence": type_def.get("evidence")}

        size_expr = field_match.group(2).strip()
        self.last_unresolved = None
        capacity, chain = self.eval_size_expression(size_expr)
        return {
            "found": capacity is not None,
            "expression": expr,
            "symbol": f"{type_name}.{field}",
            "capacity": capacity,
            "size_expression": size_expr,
            "macro_chain": chain,
            "type_name": type_name,
            "evidence": type_def.get("evidence"),
            "reason": None if capacity is not None else
                      f"size '{size_expr}' not constant"
                      + (f" ('{self.last_unresolved}' undefined here)" if self.last_unresolved else ""),
        }

    def _read_type_body(self, type_def: dict[str, Any]) -> str | None:
        """Re-read a struct body from source when the indexed copy was truncated."""
        if not self.tree_root or not type_def.get("evidence"):
            return None
        path, _, line_no = str(type_def["evidence"]).rpartition(":")
        full = os.path.join(self.tree_root, path.replace("/", os.sep))
        if not os.path.isfile(full) or not line_no.isdigit():
            return None
        try:
            lines = open(full, "rb").read().decode("utf-8", "replace").splitlines()
        except OSError:
            return None
        start = max(0, int(line_no) - 1)
        depth, collected = 0, []
        for raw in lines[start:start + 500]:
            collected.append(raw)
            depth += raw.count("{") - raw.count("}")
            if depth <= 0 and len(collected) > 1:
                break
        return "\n".join(collected)

    def resolve_capacity(self, expr: str, scope: str | None = None) -> dict[str, Any]:
        """Capacity in elements of an array-valued expression, macros expanded."""
        if re.search(r"->|\.", expr or ""):
            through_type = self.resolve_field_capacity(expr, scope)
            if through_type["found"]:
                return through_type

        symbol = base_symbol(expr)
        if not symbol:
            return {"found": False, "expression": expr, "reason": "no base symbol"}
        decl = self.resolve_declaration(symbol, scope)
        if not decl["found"]:
            return {"found": False, "expression": expr, "symbol": symbol,
                    "reason": "declaration not found"}

        size_expr = decl.get("array_size")
        if not size_expr:
            return {
                "found": False, "expression": expr, "symbol": symbol,
                "declaration": decl,
                "reason": "pointer, not a sized array" if decl["is_pointer"]
                          else "no array size on declaration",
            }

        self.last_unresolved = None
        capacity, chain = self.eval_size_expression(size_expr)
        unresolved = self.last_unresolved
        return {
            "found": capacity is not None,
            "expression": expr,
            "symbol": symbol,
            "capacity": capacity,
            "size_expression": size_expr,
            "macro_chain": chain,
            "declaration": decl,
            "unresolved_constant": unresolved,
            "reason": (
                None if capacity is not None
                else f"constant '{unresolved}' not defined in repository (system header)"
                if unresolved
                else "size expression not constant"
            ),
        }

    # -- functions ------------------------------------------------------
    def resolve_function_definition(self, name: str) -> dict[str, Any]:
        rows = self.conn.execute(
            "SELECT fn.name,fn.signature,fn.params,fn.start_line,fn.end_line,f.path"
            " FROM functions fn JOIN files f ON f.id=fn.file_id WHERE fn.name=?",
            (name,),
        ).fetchall()
        if not rows:
            return {"found": False, "name": name}
        row = rows[0]
        return {
            "found": True,
            "name": name,
            "signature": row["signature"],
            "params": row["params"],
            "evidence": f"{row['path']}:{row['start_line']}-{row['end_line']}",
            "definition_count": len(rows),
        }

    def find_callers(self, name: str, limit: int = 25) -> dict[str, Any]:
        rows = self.conn.execute(
            "SELECT c.caller,c.args,c.line,f.path FROM calls c JOIN files f ON f.id=c.file_id"
            " WHERE c.callee=? LIMIT ?",
            (name, limit),
        ).fetchall()
        total = self.conn.execute(
            "SELECT COUNT(*) AS n FROM calls WHERE callee=?", (name,)
        ).fetchone()["n"]
        return {
            "found": bool(rows),
            "name": name,
            "call_site_count": total,
            "call_sites": [
                {"caller": r["caller"], "args": r["args"], "evidence": f"{r['path']}:{r['line']}"}
                for r in rows
            ],
        }

    def resolve_type_definition(self, name: str) -> dict[str, Any]:
        rows = self.conn.execute(
            "SELECT t.name,t.kind,t.body,t.line,f.path FROM types t JOIN files f ON f.id=t.file_id"
            " WHERE t.name=?",
            (name,),
        ).fetchall()
        if not rows:
            return {"found": False, "name": name}
        row = rows[0]
        return {
            "found": True, "name": name, "kind": row["kind"], "body": row["body"],
            "evidence": f"{row['path']}:{row['line']}", "definition_count": len(rows),
        }

    def resolve_allocation_site(self, symbol: str, scope: str | None = None) -> dict[str, Any]:
        rows = self.conn.execute(
            "SELECT c.callee,c.args,c.line,c.caller,f.path FROM calls c"
            " JOIN files f ON f.id=c.file_id"
            " WHERE c.is_alloc=1 AND (? IS NULL OR c.caller=?) LIMIT 200",
            (scope, scope),
        ).fetchall()
        hits = [r for r in rows if symbol and symbol in (r["args"] or "")]
        pool = hits or ([] if scope else [])
        if not pool:
            return {"found": False, "symbol": symbol}
        row = pool[0]
        return {
            "found": True, "symbol": symbol, "allocator": row["callee"],
            "size_expression": row["args"], "evidence": f"{row['path']}:{row['line']}",
        }

    def close(self) -> None:
        self.conn.close()


def open_index(index_dir: str, checkout_id: str,
               tree_root: str | None = None) -> RepoIndex | None:
    path = os.path.join(index_dir, checkout_id.replace("/", "_") + ".db")
    return RepoIndex(path, tree_root) if os.path.exists(path) else None
