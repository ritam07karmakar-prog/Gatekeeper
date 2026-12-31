from pathlib import PurePosixPath
from typing import Any
import networkx as nx

def _matches_glob(filepath: str, pattern: str) -> bool:
    clean = pattern.strip()
    if not clean:
        return False
    path = PurePosixPath(filepath.lstrip("/"))
    if path.match(clean):
        return True
    if clean.startswith("**/") and path.match(clean[3:]):
        return True
    return False


def _matches_any(filepath: str, globs: list[str]) -> bool:
    return any(_matches_glob(filepath, pattern) for pattern in globs)

def evaluate_scope_compliance(
    changed_files: list[str],
    ticket_domain: str,
    policy: dict[str, Any],
    graph_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Deterministically classifies each changed file into:
      - IN_SCOPE
      - INDIRECT_SENSITIVE (sensitive file reached legitimately from an in-scope file via AST graph)
      - OUT_OF_SCOPE_SENSITIVE (sensitive file touched with no domain/graph justification)

    Emits exact Parameter 3 (`3_scope_compliance`) schema for the Signed Receipt.
    """
    normalized_domain = (ticket_domain or "").strip().lower()
    scope_rules: list[dict[str, Any]] = policy.get("scope", [])
    global_sensitive: list[str] = policy.get("global_sensitive_globs", [])

    # 1. Resolve matching domain rules from externalized policy
    matched_rules = [
        r for r in scope_rules if r.get("domain", "").strip().lower() == normalized_domain
    ]

    allowed_globs: list[str] = []
    domain_sensitive_globs: list[str] = list(global_sensitive)
    rule_lookup: list[tuple[str, str]] = []

    for rule in matched_rules:
        rid = rule.get("rule_id", "")
        for g in rule.get("allowed_globs", []):
            allowed_globs.append(g)
            rule_lookup.append((g, rid))
        for g in rule.get("sensitive_globs", []):
            domain_sensitive_globs.append(g)
            rule_lookup.append((g, rid))

    # Collect sensitive globs belonging to OTHER domains as well
    for rule in scope_rules:
        if rule.get("domain", "").strip().lower() != normalized_domain:
            rid = rule.get("rule_id", "")
            for g in rule.get("sensitive_globs", []):
                domain_sensitive_globs.append(g)
                rule_lookup.append((g, rid))

    # 2. Build file-level reachability graph from ast_mapper's GraphResult
    file_graph = nx.DiGraph()
    if graph_result:
        node_to_file = {
            n["id"]: n["file"] for n in graph_result.get("nodes", []) if "id" in n and "file" in n
        }
        for edge in graph_result.get("edges", []):
            src_file = node_to_file.get(edge.get("source", ""))
            dst_file = node_to_file.get(edge.get("target", ""))
            if src_file and dst_file and src_file != dst_file:
                file_graph.add_edge(src_file, dst_file)

    in_scope_files = [
        f for f in changed_files if allowed_globs and _matches_any(f, allowed_globs)
    ]

    # 3. Classify every changed file deterministically
    findings: list[dict[str, Any]] = []
    out_of_scope_sensitive_count = 0
    indirect_sensitive_count = 0

    for filepath in sorted(set(changed_files)):
        is_allowed = bool(allowed_globs) and _matches_any(filepath, allowed_globs)
        is_sensitive = _matches_any(filepath, domain_sensitive_globs)

        matched_rule_id: str | None = None
        for glob_pat, rid in rule_lookup:
            if _matches_glob(filepath, glob_pat):
                matched_rule_id = rid
                break

        # Check AST graph reachability between any in-scope file and this file
        reachable = is_allowed
        if not reachable and in_scope_files and filepath in file_graph:
            for src in in_scope_files:
                if src in file_graph and (
                    nx.has_path(file_graph, src, filepath)
                    or nx.has_path(file_graph, filepath, src)
                ):
                    reachable = True
                    break

        if is_allowed:
            classification = "IN_SCOPE"
        elif is_sensitive and reachable:
            classification = "INDIRECT_SENSITIVE"
            indirect_sensitive_count += 1
        elif is_sensitive:
            classification = "OUT_OF_SCOPE_SENSITIVE"
            out_of_scope_sensitive_count += 1
        else:
            # Non-sensitive file outside explicit allowed_globs
            classification = "IN_SCOPE" if not allowed_globs else "INDIRECT_SENSITIVE"
            if classification == "INDIRECT_SENSITIVE":
                indirect_sensitive_count += 1

        findings.append(
            {
                "file_path": filepath,
                "classification": classification,
                "reachable_from_domain": reachable,
                "matched_policy_rule": matched_rule_id,
            }
        )

    if out_of_scope_sensitive_count > 0:
        overall_status = "VIOLATION"
    elif indirect_sensitive_count > 0:
        overall_status = "WARNING"
    else:
        overall_status = "CLEAR"

    return {
        "status": overall_status,
        "out_of_scope_sensitive_count": out_of_scope_sensitive_count,
        "indirect_sensitive_count": indirect_sensitive_count,
        "findings": findings,
    }
