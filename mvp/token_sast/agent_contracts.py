"""Role prompt/schema loading and dependency-free output validation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


ROLES = (
    "security_model_generation",
    "repository_specification",
    "candidate_explorer",
    "candidate_explorer_turn",
    "path_validator",
    "judge_reporter",
)
_ROOT = Path(__file__).resolve().parent


def load_agent_contract(role: str) -> tuple[str, dict[str, Any]]:
    if role not in ROLES:
        raise ValueError(f"unknown agent role: {role}")
    instructions = (_ROOT / "prompts" / f"{role}.md").read_text(encoding="utf-8")
    schema = json.loads((_ROOT / "agent_schemas" / f"{role}.json").read_text(encoding="utf-8"))
    return instructions, schema


def validate_agent_output(role: str, output: dict[str, Any]) -> None:
    _, schema = load_agent_contract(role)
    _validate(schema, output, path=role)


def _validate(schema: dict[str, Any], value: Any, *, path: str) -> None:
    expected_type = schema.get("type")
    if isinstance(expected_type, list):
        if not any(_matches_type(item, value) for item in expected_type):
            raise ValueError(f"{path} must match one of {expected_type}")
    elif isinstance(expected_type, str) and not _matches_type(expected_type, value):
        raise ValueError(f"{path} must be {expected_type}")
    if "enum" in schema and value not in schema["enum"]:
        raise ValueError(f"{path} must be one of {schema['enum']}")
    if isinstance(expected_type, str) and expected_type in {"number", "integer"}:
        if "minimum" in schema and value < schema["minimum"]:
            raise ValueError(f"{path} must be at least {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            raise ValueError(f"{path} must be at most {schema['maximum']}")
    if expected_type == "object":
        required = set(schema.get("required", []))
        missing = sorted(required - value.keys())
        if missing:
            raise ValueError(f"{path} missing keys: {', '.join(missing)}")
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            unexpected = sorted(value.keys() - properties.keys())
            if unexpected:
                raise ValueError(f"{path} unexpected keys: {', '.join(unexpected)}")
        for key, item in value.items():
            if key in properties:
                _validate(properties[key], item, path=f"{path}.{key}")
    elif expected_type == "array":
        item_schema = schema.get("items", {})
        for index, item in enumerate(value):
            _validate(item_schema, item, path=f"{path}[{index}]")


def _matches_type(expected: str, value: Any) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "null":
        return value is None
    return True
