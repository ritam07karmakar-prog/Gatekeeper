import ast
import hashlib
import json
import os
import re
from pathlib import PurePosixPath
from typing import Any

import networkx as nx
from tree_sitter import Language, Parser
import tree_sitter_python as tspython

PY_LANGUAGE = Language(tspython.language())
_PARSER = Parser(PY_LANGUAGE)

_HUNK_HEADER_PATTERN = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@(.*)$")


def _get_max_traversal_depth() -> int:
    raw = os.getenv("AST_MAX_TRAVERSAL_DEPTH", "").strip()
    if not raw:
        raise RuntimeError("AST_MAX_TRAVERSAL_DEPTH is not configured in environment.")
    return max(1, int(raw))


def _canonical_sha256(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# 1. Diff-Blind Interface Contract Extractor (Feeds agent.py safely)
# ---------------------------------------------------------------------------

def extract_public_interface_contract(filepath: str, file_content: str) -> str:
    """
    Extracts ONLY public module/class/function signatures, type annotations,
    and docstrings using Python's built-in `ast`.
    STRICT INVARIANT: All function bodies are stripped so `agent.py` never
    sees implementation logic.
    """
    try:
        tree = ast.parse(file_content, filename=filepath)
    except SyntaxError as exc:
        return f"# Unparseable Python file ({filepath}): SyntaxError at line {exc.lineno}"

    lines: list[str] = [f"# Public Interface Contract for: {filepath}"]

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith("_") and not (
                node.name.startswith("__") and node.name.endswith("__")
            ):
                continue
            lines.append(_format_func_signature(node, indent=""))

        elif isinstance(node, ast.ClassDef):
            if node.name.startswith("_"):
                continue
            bases = ", ".join(ast.unparse(b) for b in node.bases)
            header = f"class {node.name}({bases}):" if bases else f"class {node.name}:"
            lines.append(header)
            class_doc = ast.get_docstring(node)
            if class_doc:
                lines.append(f'    """{class_doc}"""')

            method_count = 0
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if item.name.startswith("_") and item.name != "__init__":
                        continue
                    lines.append(_format_func_signature(item, indent="    "))
                    method_count += 1
            if method_count == 0 and not class_doc:
                lines.append("    pass")

    if len(lines) == 1:
        lines.append("# No public classes or functions exposed at module top-level.")

    return "\n".join(lines)


def _format_func_signature(
    node: ast.FunctionDef | ast.AsyncFunctionDef, indent: str
) -> str:
    prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
    args_str = ast.unparse(node.args)
    ret_str = f" -> {ast.unparse(node.returns)}" if node.returns else ""
    sig = f"{indent}{prefix} {node.name}({args_str}){ret_str}:"
    doc = ast.get_docstring(node)
    if doc:
        return f'{sig}\n{indent}    """{doc}"""\n{indent}    ...'
    return f"{sig}\n{indent}    ..."


# ---------------------------------------------------------------------------
# 2. Modified Symbol Extractor (Maps git diff line ranges -> AST symbols)
# ---------------------------------------------------------------------------

def extract_modified_symbols(
    filepath: str, file_content: str, pr_diff: str
) -> list[str]:
    """
    Deterministically maps changed line numbers in `pr_diff` to enclosing
    function/method definitions in `file_content`.
    """
    changed_lines: set[int] = set()
    current_new_line = 0

    for raw_line in pr_diff.splitlines():
        hunk_match = _HUNK_HEADER_PATTERN.match(raw_line)
        if hunk_match:
            current_new_line = int(hunk_match.group(1))
            continue
        if raw_line.startswith("+++") or raw_line.startswith("---"):
            continue
        if raw_line.startswith("+"):
            changed_lines.add(current_new_line)
            current_new_line += 1
        elif raw_line.startswith("-"):
            # Deletion affects the surrounding function at current_new_line
            changed_lines.add(max(1, current_new_line))
        else:
            current_new_line += 1

    try:
        tree = ast.parse(file_content, filename=filepath)
    except SyntaxError:
        return []

    modified_symbols: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start_ln = getattr(node, "lineno", 0)
            end_ln = getattr(node, "end_lineno", start_ln)
            if any(start_ln <= ln <= end_ln for ln in changed_lines):
                modified_symbols.add(f"{filepath}::{node.name}")

    return sorted(modified_symbols)


# ---------------------------------------------------------------------------
# 3. Tree-Sitter Intra-Repo Blast-Radius Graph Builder (Normalized GraphResult)
# ---------------------------------------------------------------------------

def build_blast_radius_graph(
    repo_files: dict[str, str],
    modified_symbols: list[str],
    sensitive_globs: list[str] | None = None,
) -> dict[str, Any]:
    """
    Parses a map of `{repo_relative_path: source_code}` using tree-sitter-python,
    constructs a directed call graph, and traverses upstream callers up to
    `AST_MAX_TRAVERSAL_DEPTH`.

    Returns the normalized `GraphResult` + `2_blast_radius` receipt metrics.
    """
    max_depth = _get_max_traversal_depth()
    sensitive_patterns = sensitive_globs or []

    # Directed edge (caller -> callee)
    call_graph = nx.DiGraph()
    short_name_index: dict[str, list[str]] = {}
    symbol_to_file: dict[str, str] = {}

    # Pass 1: Register all function/method definitions across fetched Python files
    parsed_trees: dict[str, tuple[bytes, Any]] = {}
    for rel_path, content in sorted(repo_files.items()):
        if not rel_path.endswith(".py"):
            continue
        src_bytes = content.encode("utf-8", errors="replace")
        tree = _PARSER.parse(src_bytes)
        parsed_trees[rel_path] = (src_bytes, tree)

        def collect_defs(node: Any) -> None:
            if node.type == "function_definition":
                name_node = node.child_by_field_name("name")
                if name_node:
                    fn_name = src_bytes[name_node.start_byte : name_node.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    qual_id = f"{rel_path}::{fn_name}"
                    call_graph.add_node(qual_id, label=fn_name, type="function", file=rel_path)
                    short_name_index.setdefault(fn_name, []).append(qual_id)
                    symbol_to_file[qual_id] = rel_path
            for child in node.children:
                collect_defs(child)

        collect_defs(tree.root_node)

    # Pass 2: Extract call edges between definitions
    for rel_path, (src_bytes, tree) in parsed_trees.items():
        def collect_calls(node: Any, active_caller: str | None = None) -> None:
            if node.type == "function_definition":
                name_node = node.child_by_field_name("name")
                if name_node:
                    fn_name = src_bytes[name_node.start_byte : name_node.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    active_caller = f"{rel_path}::{fn_name}"

            elif node.type == "call" and active_caller:
                fn_node = node.child_by_field_name("function")
                if fn_node:
                    raw_callee = src_bytes[fn_node.start_byte : fn_node.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    short_callee = raw_callee.split(".")[-1]
                    for target_qual_id in short_name_index.get(short_callee, []):
                        if target_qual_id != active_caller:
                            call_graph.add_edge(active_caller, target_qual_id, kind="calls")

            for child in node.children:
                collect_calls(child, active_caller)

        collect_calls(tree.root_node)

    # Pass 3: Bounded upstream traversal (reverse BFS up to max_depth)
    modified_set = set(modified_symbols)
    impacted_set: set[str] = set()
    reversed_graph = call_graph.reverse(copy=False)

    for sym in modified_set:
        if sym not in reversed_graph:
            continue
        lengths = nx.single_source_shortest_path_length(
            reversed_graph, sym, cutoff=max_depth
        )
        for upstream_node, dist in lengths.items():
            if dist > 0 and upstream_node not in modified_set:
                impacted_set.add(upstream_node)

    # Build normalized GraphResult nodes & edges for frontend + scope_guard
    nodes_out: list[dict[str, Any]] = []
    for node_id in sorted(call_graph.nodes):
        attrs = call_graph.nodes[node_id]
        file_path = attrs.get("file", "")
        is_sensitive = _matches_any_glob(file_path, sensitive_patterns)
        nodes_out.append(
            {
                "id": node_id,
                "label": attrs.get("label", node_id),
                "type": attrs.get("type", "function"),
                "file": file_path,
                "is_modified": node_id in modified_set,
                "is_sensitive": is_sensitive,
                "is_impacted": node_id in impacted_set,
            }
        )

    edges_out: list[dict[str, str]] = [
        {
            "source": u,
            "target": v,
            "kind": call_graph.edges[u, v].get("kind", "calls"),
        }
        for u, v in sorted(call_graph.edges)
    ]

    graph_payload = {
        "ast_mode": "tree_sitter_python",
        "nodes": nodes_out,
        "edges": edges_out,
    }
    graph_hash = _canonical_sha256(graph_payload)

    return {
        "graph_result": graph_payload,
        "blast_radius_summary": {
            "ast_mode": "tree_sitter_python",
            "modified_symbols_count": len(modified_set),
            "upstream_impacted_count": len(impacted_set),
            "impacted_nodes": sorted(impacted_set),
            "graph_hash": graph_hash,
        },
    }


def _matches_any_glob(filepath: str, patterns: list[str]) -> bool:
    path = PurePosixPath(filepath.lstrip("/"))
    for pat in patterns:
        clean = pat.strip()
        if not clean:
            continue
        if path.match(clean):
            return True
        # Handle leading "**/" when file is at repo root (e.g., "billing/prorate.py")
        if clean.startswith("**/") and path.match(clean[3:]):
            return True
    return False