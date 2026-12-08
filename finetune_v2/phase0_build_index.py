"""Phase 0 step 3 — build a queryable symbol index over each fetched checkout.

The index exists to answer the six questions the abstention analysis said
reviewers actually needed (see corpus/missing_fact_taxonomy.json):

    resolve_function_definition  -> functions
    find_callers                 -> calls
    resolve_macro                -> macros
    resolve_declaration          -> decls (incl. array capacity)
    resolve_type_definition      -> types
    resolve_allocation_site      -> calls joined to decls

Parsing only. No preprocessing, no compilation, so `#ifdef` variants are all
indexed and macro bodies are stored unexpanded. That is a deliberate limit:
where it cannot answer, a resolver must abstain rather than guess.

One SQLite database per checkout at phase0/index/<checkout_id>.db.

Run:
    python finetune_v2/phase0_build_index.py            # all fetched checkouts
    python finetune_v2/phase0_build_index.py --limit 3
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import time
from typing import Any, Iterable

from tree_sitter import Language, Node, Parser
import tree_sitter_c as ts_c
import tree_sitter_cpp as ts_cpp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PHASE0 = os.path.join(ROOT, "phase0")
INDEX_DIR = os.path.join(PHASE0, "index")

C_LANG = Language(ts_c.language())
CPP_LANG = Language(ts_cpp.language())

C_SUFFIXES = {".c", ".h", ".inc"}
CPP_SUFFIXES = {".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"}
MAX_FILE_BYTES = 4_000_000

ALLOCATORS = {
    "malloc", "calloc", "realloc", "alloca", "strdup", "strndup",
    "g_malloc", "g_malloc0", "g_new", "g_new0", "xmalloc", "xcalloc",
    "kmalloc", "kzalloc", "kcalloc", "vmalloc", "operator new",
}

SCHEMA = """
CREATE TABLE files (id INTEGER PRIMARY KEY, path TEXT, lang TEXT, lines INTEGER);
CREATE TABLE functions (
    id INTEGER PRIMARY KEY, file_id INTEGER, name TEXT, params TEXT,
    start_line INTEGER, end_line INTEGER, signature TEXT);
CREATE TABLE calls (
    id INTEGER PRIMARY KEY, file_id INTEGER, callee TEXT, caller TEXT,
    line INTEGER, args TEXT, is_alloc INTEGER);
CREATE TABLE decls (
    id INTEGER PRIMARY KEY, file_id INTEGER, name TEXT, type TEXT,
    array_size TEXT, scope TEXT, line INTEGER, kind TEXT);
CREATE TABLE macros (
    id INTEGER PRIMARY KEY, file_id INTEGER, name TEXT, value TEXT,
    is_function_like INTEGER, line INTEGER);
CREATE TABLE types (
    id INTEGER PRIMARY KEY, file_id INTEGER, name TEXT, kind TEXT,
    body TEXT, line INTEGER);
CREATE INDEX idx_fn_name ON functions(name);
CREATE INDEX idx_call_callee ON calls(callee);
CREATE INDEX idx_call_caller ON calls(caller);
CREATE INDEX idx_decl_name ON decls(name);
CREATE INDEX idx_macro_name ON macros(name);
CREATE INDEX idx_type_name ON types(name);
CREATE INDEX idx_file_path ON files(path);
"""


def read_jsonl(path: str) -> Iterable[dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


def text(node: Node, src: bytes, limit: int = 400) -> str:
    # Trailing CR survives on CRLF checkouts and would corrupt comparisons such
    # as macro value "1024\r" != "1024".
    return src[node.start_byte : node.end_byte][:limit].decode("utf-8", "replace").strip()


def declarator_name(node: Node, src: bytes) -> tuple[str | None, str | None]:
    """Peel pointer/array/function declarators down to the identifier.

    Returns (name, array_size_expression_or_None).
    """
    array_size: str | None = None
    current = node
    for _ in range(12):
        if current is None:
            break
        kind = current.type
        if kind in {"identifier", "field_identifier", "type_identifier"}:
            return text(current, src, 200), array_size
        if kind == "array_declarator":
            size = current.child_by_field_name("size")
            if size is not None and array_size is None:
                array_size = text(size, src, 120)
            current = current.child_by_field_name("declarator")
            continue
        if kind in {"pointer_declarator", "function_declarator", "parenthesized_declarator",
                    "init_declarator", "reference_declarator"}:
            current = current.child_by_field_name("declarator") or (
                current.children[0] if current.children else None
            )
            continue
        if kind in {"qualified_identifier", "destructor_name", "operator_name"}:
            return text(current, src, 200), array_size
        break
    return None, array_size


class Indexer:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.counts = {"files": 0, "functions": 0, "calls": 0, "decls": 0,
                       "macros": 0, "types": 0, "parse_errors": 0}

    def index_file(self, path: str, rel_path: str, lang: Language, lang_name: str) -> None:
        try:
            src = open(path, "rb").read()
        except OSError:
            return
        if not src or len(src) > MAX_FILE_BYTES:
            return

        parser = Parser(lang)
        try:
            tree = parser.parse(src)
        except Exception:
            self.counts["parse_errors"] += 1
            return

        cur = self.conn.cursor()
        cur.execute(
            "INSERT INTO files (path, lang, lines) VALUES (?,?,?)",
            (rel_path, lang_name, src.count(b"\n") + 1),
        )
        file_id = cur.lastrowid
        self.counts["files"] += 1
        if tree.root_node.has_error:
            self.counts["parse_errors"] += 1

        self._walk(tree.root_node, src, file_id, cur)

    def _walk(self, root: Node, src: bytes, file_id: int, cur: sqlite3.Cursor) -> None:
        """Iterative traversal.

        Recursion overflows Python's stack on real code: deeply nested
        preprocessor conditionals and long binary-operator chains routinely
        exceed 1000 frames.
        """
        stack: list[tuple[Node, str | None]] = [(root, None)]
        while stack:
            node, enclosing = stack.pop()
            self._visit(node, src, file_id, cur, enclosing, stack)

    def _visit(self, node: Node, src: bytes, file_id: int, cur: sqlite3.Cursor,
               enclosing: str | None, stack: list[tuple[Node, str | None]]) -> None:
        kind = node.type
        child_scope = enclosing

        if kind == "function_definition":
            declarator = node.child_by_field_name("declarator")
            name, _ = declarator_name(declarator, src) if declarator else (None, None)
            type_node = node.child_by_field_name("type")
            params = ""
            if declarator is not None:
                for child in declarator.children:
                    if child.type == "parameter_list":
                        params = text(child, src, 500)
                        break
            if name:
                cur.execute(
                    "INSERT INTO functions (file_id,name,params,start_line,end_line,signature)"
                    " VALUES (?,?,?,?,?,?)",
                    (file_id, name, params, node.start_point[0] + 1,
                     node.end_point[0] + 1,
                     ((text(type_node, src, 80) + " ") if type_node else "") + name + params),
                )
                self.counts["functions"] += 1
            child_scope = name or enclosing

        elif kind == "call_expression":
            fn = node.child_by_field_name("function")
            callee = None
            if fn is not None:
                if fn.type in {"identifier", "qualified_identifier"}:
                    callee = text(fn, src, 200)
                elif fn.type == "field_expression":
                    field = fn.child_by_field_name("field")
                    callee = text(field, src, 200) if field is not None else None
            if callee:
                args_node = node.child_by_field_name("arguments")
                cur.execute(
                    "INSERT INTO calls (file_id,callee,caller,line,args,is_alloc)"
                    " VALUES (?,?,?,?,?,?)",
                    (file_id, callee, enclosing, node.start_point[0] + 1,
                     text(args_node, src, 300) if args_node else "",
                     1 if callee in ALLOCATORS else 0),
                )
                self.counts["calls"] += 1

        elif kind in {"declaration", "field_declaration", "parameter_declaration"}:
            type_node = node.child_by_field_name("type")
            type_text = text(type_node, src, 120) if type_node is not None else ""
            decl_kind = {"declaration": "var", "field_declaration": "field",
                         "parameter_declaration": "param"}[kind]
            for child in node.children:
                if child.type in {"identifier", "array_declarator", "pointer_declarator",
                                  "init_declarator", "field_identifier", "function_declarator"}:
                    name, array_size = declarator_name(child, src)
                    if name:
                        cur.execute(
                            "INSERT INTO decls (file_id,name,type,array_size,scope,line,kind)"
                            " VALUES (?,?,?,?,?,?,?)",
                            (file_id, name, type_text, array_size, enclosing,
                             node.start_point[0] + 1, decl_kind),
                        )
                        self.counts["decls"] += 1

        elif kind in {"preproc_def", "preproc_function_def"}:
            name_node = node.child_by_field_name("name")
            value_node = node.child_by_field_name("value")
            if name_node is not None:
                cur.execute(
                    "INSERT INTO macros (file_id,name,value,is_function_like,line)"
                    " VALUES (?,?,?,?,?)",
                    (file_id, text(name_node, src, 200),
                     text(value_node, src, 400) if value_node is not None else "",
                     1 if kind == "preproc_function_def" else 0,
                     node.start_point[0] + 1),
                )
                self.counts["macros"] += 1

        elif kind in {"type_definition", "struct_specifier", "union_specifier",
                      "enum_specifier", "class_specifier"}:
            name = None
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                name = text(name_node, src, 200)
            elif kind == "type_definition":
                for child in reversed(node.children):
                    got, _ = declarator_name(child, src)
                    if got:
                        name = got
                        break
            if name:
                cur.execute(
                    "INSERT INTO types (file_id,name,kind,body,line) VALUES (?,?,?,?,?)",
                    (file_id, name, kind, text(node, src, 1200), node.start_point[0] + 1),
                )
                self.counts["types"] += 1

        for child in reversed(node.children):
            stack.append((child, child_scope))


def index_checkout(entry: dict[str, Any], force: bool = False) -> dict[str, Any]:
    checkout_id = entry["checkout_id"]
    db_path = os.path.join(INDEX_DIR, checkout_id.replace("/", "_") + ".db")
    if os.path.exists(db_path) and not force:
        return {"checkout_id": checkout_id, "status": "cached"}

    root = entry.get("path")
    if not root or not os.path.isdir(root):
        return {"checkout_id": checkout_id, "status": "missing_tree"}

    if os.path.exists(db_path):
        os.remove(db_path)
    os.makedirs(INDEX_DIR, exist_ok=True)

    started = time.time()
    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA)
    indexer = Indexer(conn)

    for dirpath, dirnames, filenames in os.walk(root):
        if ".git" in dirnames:
            dirnames.remove(".git")
        for name in filenames:
            suffix = os.path.splitext(name)[1].lower()
            if suffix in C_SUFFIXES:
                lang, lang_name = C_LANG, "c"
            elif suffix in CPP_SUFFIXES:
                lang, lang_name = CPP_LANG, "cpp"
            else:
                continue
            full = os.path.join(dirpath, name)
            indexer.index_file(full, os.path.relpath(full, root).replace("\\", "/"),
                               lang, lang_name)

    conn.commit()
    conn.close()
    return {
        "checkout_id": checkout_id,
        "status": "ok",
        "db": db_path,
        "seconds": round(time.time() - started, 1),
        **indexer.counts,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--only", action="append", default=[])
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    status = {
        row["checkout_id"]: row
        for row in read_jsonl(os.path.join(PHASE0, "fetch_status.jsonl"))
        if row["status"] in {"ok", "partial", "cached"} and row.get("path")
    }
    todo = [status[k] for k in sorted(status)]
    if args.only:
        todo = [c for c in todo if c["checkout_id"] in set(args.only)]
    if args.limit:
        todo = todo[: args.limit]

    os.makedirs(INDEX_DIR, exist_ok=True)
    results = []
    print(f"indexing {len(todo)} checkout(s)\n")
    for i, entry in enumerate(todo, 1):
        try:
            result = index_checkout(entry, force=args.force)
        except Exception as exc:  # one pathological file must not lose the run
            result = {"checkout_id": entry["checkout_id"], "status": "error",
                      "error": f"{type(exc).__name__}: {exc}"[:300]}
        results.append(result)
        if result["status"] == "ok":
            print(f"[{i:3d}/{len(todo)}] {entry['checkout_id'][:46]:46} "
                  f"{result['files']:6d} files  {result['functions']:7d} fn  "
                  f"{result['calls']:8d} calls  {result['macros']:7d} macros  "
                  f"{result['seconds']:6.1f}s")
        else:
            print(f"[{i:3d}/{len(todo)}] {entry['checkout_id'][:46]:46} {result['status']}")

    with open(os.path.join(PHASE0, "index_status.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
        for row in results:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")

    done = [r for r in results if r["status"] == "ok"]
    if done:
        print(f"\nindexed {len(done)} checkouts: "
              f"{sum(r['files'] for r in done)} files, "
              f"{sum(r['functions'] for r in done)} functions, "
              f"{sum(r['calls'] for r in done)} calls, "
              f"{sum(r['macros'] for r in done)} macros, "
              f"{sum(r['decls'] for r in done)} decls")


if __name__ == "__main__":
    main()
