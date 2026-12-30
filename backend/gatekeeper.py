from typing import Any

def evaluate_gate_decision(
    acceptance_param: dict[str, Any],
    blast_radius_param: dict[str, Any],
    scope_param: dict[str, Any],
    policy: dict[str, Any],
) -> dict[str, Any]:
    """
    Pure boolean policy evaluator (NO arbitrary risk scores).
    Evaluates every rule in `policy["gates"]` against Parameters 1-3 and emits
    Parameter 4 (`4_gate_decision`) of the Signed Verification Receipt.
    """
    counts = acceptance_param.get("summary_counts", {})
    fail_ac_count = int(counts.get("fail_ac", 0))
    harness_error_count = int(counts.get("harness_error", 0))
    human_qa_count = int(counts.get("needs_human_qa", 0))
    out_of_scope_count = int(scope_param.get("out_of_scope_sensitive_count", 0))

    condition_evaluators: dict[str, tuple[bool, str]] = {
        "no_ac_failures": (
            fail_ac_count == 0,
            "All testable Acceptance Criteria passed."
            if fail_ac_count == 0
            else f"{fail_ac_count} Acceptance Criterion check(s) failed.",
        ),
        "no_harness_errors": (
            harness_error_count == 0,
            "Verification harness executed cleanly."
            if harness_error_count == 0
            else f"{harness_error_count} verification harness/syntax error(s) occurred.",
        ),
        "no_scope_violations": (
            out_of_scope_count == 0,
            "All modified files comply with ticket domain scope."
            if out_of_scope_count == 0
            else f"{out_of_scope_count} out-of-scope sensitive file(s) modified.",
        ),
        "all_acs_testable": (
            human_qa_count == 0,
            "All Acceptance Criteria were deterministically verifiable."
            if human_qa_count == 0
            else f"{human_qa_count} Acceptance Criterion item(s) require human QA sign-off.",
        ),
    }

    rule_evaluations: list[dict[str, str]] = []
    has_block = False
    has_human_qa = False

    for gate in policy.get("gates", []):
        rule_id = gate.get("rule_id", "UNKNOWN_RULE")
        condition_key = gate.get("condition", "")
        on_fail = gate.get("on_fail", "BLOCK").upper()

        if condition_key not in condition_evaluators:
            # Fail-closed on unknown policy conditions
            rule_evaluations.append(
                {
                    "rule_id": rule_id,
                    "outcome": "BLOCK",
                    "reason": f"Unrecognized policy condition '{condition_key}'.",
                }
            )
            has_block = True
            continue

        passed, reason = condition_evaluators[condition_key]
        if passed:
            outcome = "PASS"
        elif on_fail == "NEEDS_HUMAN_QA":
            outcome = "WARN"
            has_human_qa = True
        elif on_fail == "WARN":
            outcome = "WARN"
        else:
            outcome = "BLOCK"
            has_block = True

        rule_evaluations.append(
            {
                "rule_id": rule_id,
                "outcome": outcome,
                "reason": reason,
            }
        )

    if has_block:
        decision = "BLOCKED"
    elif has_human_qa:
        decision = "NEEDS_HUMAN_QA"
    else:
        decision = "READY_FOR_QA"

    return {
        "decision": decision,
        "rule_evaluations": rule_evaluations,
    }
