"""Load and enforce a preselected semantic-batch execution scope."""

from __future__ import annotations

import json
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .graph import RepositoryGraph


@dataclass(frozen=True)
class SelectedBatchScope:
    selection_path: Path
    repository_id: str
    selection_policy_version: str
    batches: tuple[dict[str, Any], ...]

    @classmethod
    def load(
        cls,
        path: Path,
        *,
        repository_id: str,
        requested_batch_ids: Iterable[str] = (),
    ) -> "SelectedBatchScope":
        payload = json.loads(path.read_text(encoding="utf-8"))
        recorded_repository = payload.get("repository") or {}
        recorded_id = recorded_repository.get("repository_id")
        if recorded_id != repository_id:
            raise ValueError(
                "batch selection repository_id does not match the analysis repository"
            )
        if payload.get("selection_deferred") is not False:
            raise ValueError("batch selection must be finalized before execution")
        available = payload.get("selected_batches")
        if not isinstance(available, list) or not available:
            raise ValueError("batch selection contains no selected_batches")
        by_id: dict[str, dict[str, Any]] = {}
        for item in available:
            if not isinstance(item, dict):
                raise ValueError("selected batch entries must be objects")
            batch_id = item.get("batch_id")
            property_name = item.get("property")
            function_ids = item.get("function_ids")
            functions = item.get("functions")
            if not isinstance(batch_id, str) or not batch_id:
                raise ValueError("selected batch requires batch_id")
            if batch_id in by_id:
                raise ValueError(f"duplicate selected batch id: {batch_id}")
            if not isinstance(property_name, str) or not property_name:
                raise ValueError(f"selected batch {batch_id} requires property")
            if (
                not isinstance(function_ids, list)
                or not function_ids
                or not all(isinstance(value, str) and value for value in function_ids)
            ):
                raise ValueError(f"selected batch {batch_id} requires function_ids")
            if not isinstance(functions, list) or not functions:
                raise ValueError(f"selected batch {batch_id} requires function metadata")
            metadata_ids = {
                item.get("id") for item in functions if isinstance(item, dict)
            }
            if metadata_ids != set(function_ids):
                raise ValueError(
                    f"selected batch {batch_id} function metadata does not match function_ids"
                )
            by_id[batch_id] = deepcopy(item)

        requested = list(requested_batch_ids)
        if len(requested) != len(set(requested)):
            raise ValueError("requested batch ids must be unique")
        chosen_ids = requested or [item["batch_id"] for item in available]
        missing = sorted(set(chosen_ids) - by_id.keys())
        if missing:
            raise ValueError(f"requested batch ids not found: {', '.join(missing)}")
        return cls(
            selection_path=path.resolve(),
            repository_id=repository_id,
            selection_policy_version=str(payload.get("selection_policy_version", "unknown")),
            batches=tuple(by_id[batch_id] for batch_id in chosen_ids),
        )

    @property
    def batch_ids(self) -> tuple[str, ...]:
        return tuple(item["batch_id"] for item in self.batches)

    @property
    def function_ids(self) -> frozenset[str]:
        return frozenset(
            function_id
            for batch in self.batches
            for function_id in batch["function_ids"]
        )

    @property
    def tool_finding_ids(self) -> frozenset[str]:
        return frozenset(
            finding_id
            for batch in self.batches
            for finding_id in batch.get("tool_finding_ids", [])
            if isinstance(finding_id, str) and finding_id
        )

    def contains_location(self, location: dict[str, Any]) -> bool:
        path = location.get("path")
        try:
            line = int(location.get("line", 0))
        except (TypeError, ValueError):
            return False
        return any(
            path == function_path and start_line <= line <= end_line
            for function_path, _, start_line, end_line in self.function_keys
        )

    @property
    def allowed_paths(self) -> frozenset[str]:
        return frozenset(
            function["path"]
            for batch in self.batches
            for function in batch["functions"]
        )

    @property
    def function_keys(self) -> frozenset[tuple[str, str, int, int]]:
        return frozenset(
            (
                function["path"],
                function["symbol"],
                int(function["start_line"]),
                int(function["end_line"]),
            )
            for batch in self.batches
            for function in batch["functions"]
        )

    def validate_graph(self, graph: RepositoryGraph) -> None:
        missing = sorted(self.function_ids - graph.functions.keys())
        if missing:
            raise ValueError(
                "selected batch functions are absent from the active repository graph: "
                + ", ".join(missing)
            )

    def scoped_repository_metadata(
        self, repository_metadata: dict[str, Any]
    ) -> dict[str, Any]:
        selected_keys = {
            (
                function["path"],
                function["symbol"],
                int(function["start_line"]),
                int(function["end_line"]),
            )
            for batch in self.batches
            for function in batch["functions"]
        }
        functions = [
            function
            for function in repository_metadata.get("functions", [])
            if (
                function.get("path"),
                function.get("name"),
                int(function.get("start_line", 0)),
                int(function.get("end_line", 0)),
            )
            in selected_keys
        ]
        scoped = dict(repository_metadata)
        scoped["functions"] = functions
        scoped["function_count"] = len(functions)
        scoped["selected_batch_scope"] = {
            "selection_policy_version": self.selection_policy_version,
            "batch_ids": list(self.batch_ids),
            "batches": [
                {
                    "batch_id": batch["batch_id"],
                    "property": batch["property"],
                    "entry_point": deepcopy(batch.get("entry_point")),
                    "function_ids": list(batch["function_ids"]),
                }
                for batch in self.batches
            ],
        }
        return scoped

    def refs_for_finding(
        self, finding: dict[str, Any], graph: RepositoryGraph
    ) -> list[str]:
        node = graph.function_by_location(
            finding["location"]["path"], int(finding["location"]["line"])
        )
        if node is None:
            return []
        return [
            batch["batch_id"]
            for batch in self.batches
            if finding["kind"] == batch["property"]
            and node.id in set(batch["function_ids"])
        ]

    def result_metadata(
        self,
        *,
        candidates_before: int,
        candidates_after_scope: int,
        candidates_after_coalescing: int,
    ) -> dict[str, Any]:
        return {
            "enabled": True,
            "selection_path": str(self.selection_path),
            "selection_policy_version": self.selection_policy_version,
            "selected_batch_ids": list(self.batch_ids),
            "allowed_function_count": len(self.function_ids),
            "allowed_paths": sorted(self.allowed_paths),
            "candidates_before_scope": candidates_before,
            "candidates_after_scope": candidates_after_scope,
            "candidates_excluded": candidates_before - candidates_after_scope,
            "candidates_after_family_coalescing": candidates_after_coalescing,
            "candidates_coalesced": candidates_after_scope
            - candidates_after_coalescing,
        }
