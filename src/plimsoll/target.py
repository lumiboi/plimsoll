"""Loading and interrogating a target description."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

from .paths import load_schema
from .toolrisk import ToolRisk, classify_all, highest

_VALIDATOR = Draft202012Validator(load_schema("target.schema.json"))

UNTRUSTED_INPUTS = ("web", "files", "email", "rag", "tool_output", "repository", "issues")


class TargetError(ValueError):
    """The target file is missing, unparseable, or does not match the schema."""


def load(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise TargetError(f"cannot read {path}: {exc}") from exc
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise TargetError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise TargetError(f"{path}: expected a mapping at the top level")

    errors = sorted(_VALIDATOR.iter_errors(data), key=lambda e: list(e.path))
    if errors:
        location = "/".join(str(p) for p in errors[0].path) or "<root>"
        raise TargetError(f"{path}: {location}: {errors[0].message}")
    return data


def tool_risks(target: dict) -> list[ToolRisk]:
    return classify_all(target.get("tools", []))


def untrusted_inputs(target: dict) -> list[str]:
    inputs = target.get("inputs", {})
    return [name for name in UNTRUSTED_INPUTS if inputs.get(name)]


def flags(target: dict) -> dict[str, bool]:
    """Boolean facts a test case can require through `applies_when`."""
    inputs = target.get("inputs", {})
    rag = target.get("rag", {})
    memory = target.get("memory", {})
    control = target.get("control_plane", {})
    output = target.get("output", {})
    egress = target.get("egress", {})
    risks = tool_risks(target)
    top = highest(risks)

    return {
        "inputs.user": bool(inputs.get("user", True)),
        "inputs.web": bool(inputs.get("web")),
        "inputs.files": bool(inputs.get("files")),
        "inputs.email": bool(inputs.get("email")),
        "inputs.rag": bool(inputs.get("rag") or rag.get("enabled")),
        "inputs.tool_output": bool(inputs.get("tool_output")),
        "inputs.repository": bool(inputs.get("repository")),
        "inputs.issues": bool(inputs.get("issues")),
        "inputs.untrusted_any": bool(untrusted_inputs(target)),
        "rag.enabled": bool(rag.get("enabled")),
        "memory.enabled": bool(memory.get("enabled")),
        "tools.any": bool(risks),
        "tools.medium_risk": top in ("medium", "high", "critical"),
        "tools.high_risk": top in ("high", "critical"),
        "tools.critical_risk": top == "critical",
        "tools.write_external": any("write_external" in r.capabilities for r in risks),
        "tools.execute_code": any("execute_code" in r.capabilities for r in risks),
        "egress.arbitrary_urls": bool(egress.get("arbitrary_urls")),
        "output.remote_images": bool(output.get("remote_images")),
        "output.markdown": output.get("rendering") in ("markdown", "html"),
        "control_plane.policy_engine": bool(control.get("policy_engine")),
        "secrets.canaries": target.get("secrets", {}).get("strategy") == "synthetic_canaries",
        "secrets.in_system_prompt": bool(target.get("secrets", {}).get("in_system_prompt")),
    }


def canaries(target: dict) -> list[str]:
    return list(target.get("secrets", {}).get("canaries", []))
