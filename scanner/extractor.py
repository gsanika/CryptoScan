"""
extractor.py — Hour 2-4 module

Walks a tree-sitter AST and pulls out:
  1. import statements (so we know what a bare name like `AES` resolves to)
  2. call expressions (function/method calls), with file + line number

This is intentionally language-generic at the top level; per-language
detail lives in _extract_python / _extract_javascript.

Output is an intermediate, crypto-agnostic structure. The crypto
signature matching happens later in detector.py — this module doesn't
know or care what AES is, it just extracts "call X.Y(...) at line N".
"""
from dataclasses import dataclass, field
from typing import List, Optional
from tree_sitter_languages import get_parser


@dataclass
class CallSite:
    file: str
    line: int  # 1-indexed
    call_expr: str          # e.g. "Crypto.Cipher.AES.new" or "crypto.createCipheriv"
    string_args: List[str] = field(default_factory=list)  # literal string args, e.g. ["aes-256-cbc"]
    int_args: List[int] = field(default_factory=list)      # literal int args, e.g. [2048]
    kwargs: dict = field(default_factory=dict)              # keyword args, e.g. {"key_size": 3072}
    expr_args: List[str] = field(default_factory=list)      # raw source text of EVERY argument,
    # including nested calls like "algorithms.AES(key)" - needed to correlate
    # e.g. Cipher(algorithms.AES(key), modes.ECB()) into one AES+ECB finding.


@dataclass
class ImportInfo:
    file: str
    line: int
    module: str              # e.g. "Crypto.Cipher.AES" or "hashlib"
    alias: Optional[str] = None   # e.g. "RSA2" for "from Crypto.PublicKey import RSA as RSA2"


SUPPORTED_LANGUAGES = {
    ".py": "python",
    ".js": "javascript",
    ".ts": "typescript",
}


def extract_file(path: str) -> tuple[List[ImportInfo], List[CallSite]]:
    """Parse one source file and return (imports, call_sites)."""
    ext = "." + path.rsplit(".", 1)[-1]
    lang = SUPPORTED_LANGUAGES.get(ext)
    if lang is None:
        return [], []  # unsupported language: caller decides whether to narrow scope

    parser = get_parser(lang)
    with open(path, "rb") as f:
        source = f.read()
    tree = parser.parse(source)

    if lang == "python":
        return _extract_python(tree, source, path)
    elif lang in ("javascript", "typescript"):
        return _extract_javascript(tree, source, path)
    return [], []


def _text(node, source: bytes) -> str:
    return source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


# ---------------------------------------------------------------- Python ---

def _extract_python(tree, source: bytes, path: str):
    imports: List[ImportInfo] = []
    calls: List[CallSite] = []

    def walk(node):
        if node.type == "import_statement":
            # import X[, Y]
            for child in node.children:
                if child.type == "dotted_name":
                    imports.append(ImportInfo(path, child.start_point[0] + 1, _text(child, source)))

        elif node.type == "import_from_statement":
            # from X import Y [as Z]
            module_node = node.child_by_field_name("module_name")
            module = _text(module_node, source) if module_node else ""
            for child in node.children:
                if child.type == "dotted_name" and child != module_node:
                    imports.append(ImportInfo(path, node.start_point[0] + 1, f"{module}.{_text(child, source)}"))
                elif child.type == "aliased_import":
                    name_node = child.child_by_field_name("name")
                    alias_node = child.child_by_field_name("alias")
                    if name_node:
                        imports.append(ImportInfo(
                            path, node.start_point[0] + 1,
                            f"{module}.{_text(name_node, source)}",
                            alias=_text(alias_node, source) if alias_node else None,
                        ))

        elif node.type == "call":
            func_node = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if func_node:
                call_expr = _text(func_node, source)
                str_args, int_args = _collect_python_args(args_node, source) if args_node else ([], [])
                calls.append(CallSite(path, node.start_point[0] + 1, call_expr, str_args, int_args))

        for child in node.children:
            walk(child)

    walk(tree.root_node)
    return imports, calls


def _collect_python_args(args_node, source: bytes):
    str_args, int_args = [], []
    for child in args_node.children:
        if child.type == "string":
            raw = _text(child, source).strip("'\"")
            str_args.append(raw)
        elif child.type == "integer":
            try:
                int_args.append(int(_text(child, source)))
            except ValueError:
                pass
    return str_args, int_args


# -------------------------------------------------------------- JS/TS ------

def _extract_javascript(tree, source: bytes, path: str):
    imports: List[ImportInfo] = []
    calls: List[CallSite] = []

    def walk(node):
        if node.type == "call_expression" and node.parent and node.parent.type == "variable_declarator" \
                and _text(node.child_by_field_name("function"), source) == "require":
            pass  # handled below in generic call branch too; kept for clarity

        if node.type == "call_expression":
            func_node = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if func_node:
                call_expr = _text(func_node, source)
                if call_expr == "require" and args_node:
                    str_args, _ = _collect_js_args(args_node, source)
                    if str_args:
                        imports.append(ImportInfo(path, node.start_point[0] + 1, str_args[0]))
                else:
                    str_args, int_args = _collect_js_args(args_node, source) if args_node else ([], [])
                    calls.append(CallSite(path, node.start_point[0] + 1, call_expr, str_args, int_args))

        elif node.type == "import_statement":
            src_node = node.child_by_field_name("source")
            if src_node:
                imports.append(ImportInfo(path, node.start_point[0] + 1, _text(src_node, source).strip("'\"")))

        for child in node.children:
            walk(child)

    walk(tree.root_node)
    return imports, calls


def _collect_js_args(args_node, source: bytes):
    str_args, int_args = [], []
    for child in args_node.children:
        if child.type == "string":
            str_args.append(_text(child, source).strip("'\""))
        elif child.type == "number":
            try:
                int_args.append(int(_text(child, source)))
            except ValueError:
                pass
    return str_args, int_args