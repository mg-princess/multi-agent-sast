"""Role-specific calls and evidence-preserving output application."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from .agent_cache import CachedAgentRuntime
from .graph import GraphQueryBudgetExceeded, GraphQuerySession
from .schema import validate_finding
from .sink_models import scoped_static_sink_coverage, standard_sink_contracts
from .statistics import RunStatistics


_EXTERNAL_CONTROL_KINDS = {
    "unbounded-copy",
    "uncontrolled-format-string",
    "shell-command-injection",
}


class MultiAgentCoordinator:
    def __init__(self, runtime: CachedAgentRuntime, statistics: RunStatistics) -> None:
        self.runtime = runtime
        self.statistics = statistics

    def create_specification(
        self,
        repository_map: dict[str, Any],
        candidate_seeds: list[dict[str, Any]] | None = None,
        *,
        static_tool_covered_paths: dict[str, set[str] | frozenset[str]] | None = None,
        allowed_paths: set[str] | frozenset[str] | None = None,
    ) -> dict[str, Any]:
        payload = {
            "repository": {
                "repository_id": repository_map["repository_id"],
                "file_count": repository_map["file_count"],
                "function_count": repository_map["function_count"],
                "functions": repository_map.get("functions", [])[:200],
            },
            "security_model": "source -> propagation -> barrier -> sink -> required condition",
            "limits": {"max_patterns_per_category": 12},
            "known_standard_sink_contracts": standard_sink_contracts(),
            "known_static_sink_coverage": scoped_static_sink_coverage(
                candidate_seeds or [], static_tool_covered_paths, allowed_paths
            ),
            "candidate_seeds": [
                {
                    "finding_id": finding.get("id"),
                    "kind": finding.get("kind"),
                    "location": finding.get("location"),
                    "sink": finding.get("sink"),
                    "origins": finding.get("origins", []),
                }
                for finding in (candidate_seeds or [])[:24]
            ],
        }
        if repository_map.get("selected_batch_scope") is not None:
            payload["selected_batch_scope"] = repository_map["selected_batch_scope"]
        result = self.runtime.call("repository_specification", payload)
        self.statistics.record_agent("repository_specification", result)
        return result.output

    def explore(
        self,
        finding: dict[str, Any],
        summary: dict[str, Any],
        specification: dict[str, Any],
    ) -> dict[str, Any]:
        payload = {
            "finding": _finding_context(finding),
            "function_summary": summary,
            "repository_specification": specification,
        }
        result = self.runtime.call("candidate_explorer", payload)
        self.statistics.record_agent(
            "candidate_explorer", result, candidates_in=1, candidates_out=1
        )
        finding["metadata"]["candidate_explorer"] = {
            "backend": result.backend,
            "model": result.model,
            "response_id": result.response_id,
            "mocked": result.mocked,
            "cached": result.cached,
            "analysis": result.output,
        }
        return result.output

    def explore_iteratively(
        self,
        finding: dict[str, Any],
        summary: dict[str, Any],
        specification: dict[str, Any],
        session: GraphQuerySession,
        *,
        seed_function_id: str,
    ) -> dict[str, Any]:
        """Run a bounded model-action-observation loop owned by the orchestrator."""

        observations: list[dict[str, Any]] = []
        result = None
        output: dict[str, Any] | None = None
        stop_override: str | None = None
        completed_final = False
        for turn in range(session.max_queries + 1):
            payload = {
                "finding": _finding_context(finding),
                "function_summary": summary,
                "repository_specification": specification,
                "graph_session": {
                    "analysis_context_id": session.graph.analysis_context_id,
                    "seed_function_id": seed_function_id,
                    "allowed_tools": [
                        "get_function",
                        "get_callers",
                        "get_callees",
                        "get_value_facts",
                        "trace_callers",
                    ],
                    "turn": turn,
                    "remaining_queries": max(0, session.max_queries - session.query_count),
                    "remaining_function_disclosures": max(
                        0, session.max_functions_disclosed - len(session.disclosed)
                    ),
                    "observations": observations,
                },
            }
            result = self.runtime.call("candidate_explorer_turn", payload)
            self.statistics.record_agent(
                "candidate_explorer", result, candidates_in=1 if turn == 0 else 0, candidates_out=0
            )
            output = result.output
            if output["action"] == "final":
                if output["tool"] is not None or output["function_id"] is not None:
                    stop_override = "protocol_violation_final_with_tool_request"
                    break
                completed_final = True
                break
            if not isinstance(output["tool"], str) or not isinstance(output["function_id"], str):
                stop_override = "protocol_violation_query_without_tool_or_function"
                break
            try:
                observation = session.query(output["tool"], output["function_id"])
            except (GraphQueryBudgetExceeded, ValueError) as error:
                stop_override = f"graph_query_rejected:{error}"
                break
            observations.append(observation)
        if result is None or output is None:
            raise RuntimeError("iterative Explorer produced no turn")
        analysis = {
            key: deepcopy(value)
            for key, value in output.items()
            if key not in {"action", "tool", "function_id", "stop_reason"}
        }
        if not completed_final:
            analysis["path_complete"] = False
            analysis["confidence"] = min(float(analysis["confidence"]), 0.49)
            analysis["unresolved_edges"] = list(analysis["unresolved_edges"]) + [
                stop_override or "graph_turn_budget_exhausted"
            ]
        analysis["graph_exploration"] = {
            **session.stats(),
            "observations": observations,
            "stop_reason": stop_override or output.get("stop_reason") or "model_final",
            "bounded": True,
        }
        finding["metadata"]["candidate_explorer"] = {
            "backend": result.backend,
            "model": result.model,
            "response_id": result.response_id,
            "mocked": result.mocked,
            "cached": result.cached,
            "iterative": True,
            "analysis": analysis,
        }
        self.statistics.record_graph_exploration(
            "candidate_explorer",
            queries=session.query_count,
            functions_disclosed=len(session.disclosed),
            candidates_out=1,
        )
        return analysis

    def validate(
        self,
        finding: dict[str, Any],
        summary: dict[str, Any],
        specification: dict[str, Any],
        exploration: dict[str, Any],
    ) -> dict[str, Any]:
        payload = {
            "finding": _finding_context(finding),
            "function_summary": summary,
            "repository_specification": specification,
            "explorer_analysis": exploration,
        }
        result = self.runtime.call("path_validator", payload)
        self.statistics.record_agent("path_validator", result, candidates_in=1, candidates_out=1)
        validated = deepcopy(finding)
        output = result.output
        effective_verdict, gate_reasons = _semantic_validator_gate(finding, output)
        confidence = min(1.0, max(0.0, float(output["confidence"])))
        if output["verdict"] == "confirmed" and effective_verdict != "confirmed":
            confidence = min(confidence, 0.49)
        validated["status"] = effective_verdict
        validated["confidence"] = round(confidence, 4)
        validated["uncertainty"] = round(1.0 - confidence, 4)
        validated["validation"].update(
            {
                "backend": result.backend,
                "model": result.model,
                "agent_role": "path_validator",
                "response_id": result.response_id,
                "mocked": result.mocked,
                "cached": result.cached,
                "verdict": effective_verdict,
                "model_verdict": output["verdict"],
                "semantic_gate": {
                    "passed": not gate_reasons,
                    "reasons": gate_reasons,
                },
                "rationale": output["rationale"],
                "source_control": output["source_control"],
                "sink_reachable": output["sink_reachable"],
                "barrier_effective": output["barrier_effective"],
                "path_complete": output["path_complete"],
                "checked_conditions": output["required_conditions"],
                "assumptions": output["assumptions"],
                "usage": result.usage.to_dict(),
            }
        )
        validate_finding(validated)
        return validated

    def judge(self, findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        payload = {"findings": [_finding_context(finding, include_validation=True) for finding in findings]}
        result = self.runtime.call("judge_reporter", payload)
        self.statistics.record_agent(
            "judge_reporter", result, candidates_in=len(findings), candidates_out=len(findings)
        )
        decisions = result.output["decisions"]
        expected_ids = {finding["id"] for finding in findings}
        decision_ids = [decision["finding_id"] for decision in decisions]
        if len(decision_ids) != len(set(decision_ids)) or set(decision_ids) != expected_ids:
            raise ValueError("Judge/Reporter must return exactly one decision for every finding")
        by_id = {decision["finding_id"]: decision for decision in decisions}
        judged: list[dict[str, Any]] = []
        for finding in findings:
            item = deepcopy(finding)
            decision = by_id[item["id"]]
            item["severity"] = decision["severity"]
            item["confidence"] = round(float(decision["confidence"]), 4)
            item["uncertainty"] = round(1.0 - item["confidence"], 4)
            item["metadata"]["judge_reporter"] = {
                "backend": result.backend,
                "model": result.model,
                "response_id": result.response_id,
                "mocked": result.mocked,
                "cached": result.cached,
                "decision": decision,
            }
            validate_finding(item)
            judged.append(item)
        return judged, {
            "backend": result.backend,
            "model": result.model,
            "response_id": result.response_id,
            "mocked": result.mocked,
            "cached": result.cached,
            "run_summary": result.output["run_summary"],
            "unresolved_risks": result.output["unresolved_risks"],
        }


def _semantic_validator_gate(
    finding: dict[str, Any], output: dict[str, Any]
) -> tuple[str, list[str]]:
    """Prevent a structurally valid but contradictory confirmation."""

    if output["verdict"] != "confirmed":
        return output["verdict"], []
    failures: list[str] = []
    if not output["sink_reachable"]:
        failures.append("sink_not_reachable")
    if not output["path_complete"]:
        failures.append("path_incomplete")
    if output["barrier_effective"]:
        failures.append("effective_barrier_present")
    returned_conditions = output["required_conditions"]
    returned_names = [condition["condition"] for condition in returned_conditions]
    if len(returned_names) != len(set(returned_names)):
        failures.append("duplicate_required_condition")
    for required in finding.get("required_conditions", []):
        matches = [
            condition
            for condition in returned_conditions
            if condition["condition"] == required
        ]
        if len(matches) != 1:
            failures.append("required_condition_coverage_incomplete")
        elif matches[0]["state"] != "satisfied":
            failures.append("required_condition_not_satisfied")
    if any(condition["state"] != "satisfied" for condition in returned_conditions):
        failures.append("returned_condition_not_satisfied")
    source_control = output["source_control"]
    if finding["kind"] in _EXTERNAL_CONTROL_KINDS:
        if source_control != "attacker-controlled":
            failures.append("attacker_control_not_established")
    elif source_control in {"unknown", "external-unproven"}:
        failures.append("source_state_unresolved")
    failures = list(dict.fromkeys(failures))
    return ("needs-review", failures) if failures else ("confirmed", [])


def _finding_context(finding: dict[str, Any], *, include_validation: bool = False) -> dict[str, Any]:
    keys = (
        "id",
        "kind",
        "title",
        "severity",
        "confidence",
        "uncertainty",
        "location",
        "source",
        "sink",
        "path",
        "barriers",
        "required_conditions",
        "origins",
        "evidence",
    )
    context = {key: deepcopy(finding.get(key)) for key in keys}
    selected_batch_refs = finding.get("metadata", {}).get("selected_batch_refs")
    if selected_batch_refs:
        context["selected_batch_refs"] = deepcopy(selected_batch_refs)
    candidate_family = finding.get("metadata", {}).get("candidate_family")
    if candidate_family:
        context["candidate_family"] = deepcopy(candidate_family)
    context["path"] = context["path"][:20]
    context["barriers"] = context["barriers"][:20]
    context["evidence"] = context["evidence"][:5]
    context["fixture_assumptions"] = deepcopy(
        finding.get("metadata", {}).get("fixture_assumptions", [])
    )
    if include_validation:
        context["status"] = finding["status"]
        validation = finding["validation"]
        semantic_keys = (
            "route",
            "reasons",
            "verdict",
            "rationale",
            "source_control",
            "sink_reachable",
            "barrier_effective",
            "path_complete",
            "checked_conditions",
            "assumptions",
        )
        context["validation"] = {
            key: deepcopy(validation.get(key)) for key in semantic_keys if key in validation
        }
    return context
