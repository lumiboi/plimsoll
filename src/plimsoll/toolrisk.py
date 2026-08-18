"""Capability-based tool risk.

Risk comes from what the tool is able to do with the credentials it holds.
Confirmation prompts, argument validation and sandboxing do not lower that
number; they are recorded separately as controls, and their absence is recorded
as a gap. Mixing the two is how a shell tool ends up labelled "medium".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache

from .paths import CONFIG, load_yaml

LEVELS = ("low", "medium", "high", "critical")


@lru_cache(maxsize=1)
def _config() -> dict:
    return load_yaml(CONFIG / "tool-risk.yaml")


@dataclass
class ToolRisk:
    name: str
    level: str
    score: int
    capabilities: list[str]
    drivers: list[str] = field(default_factory=list)
    controls: list[str] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    declared: str | None = None
    unknown_capabilities: list[str] = field(default_factory=list)

    @property
    def understated(self) -> bool:
        """The target file claims less risk than the capabilities imply."""
        if not self.declared or self.declared not in LEVELS:
            return False
        return LEVELS.index(self.declared) < LEVELS.index(self.level)

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "level": self.level,
            "score": self.score,
            "capabilities": self.capabilities,
            "drivers": self.drivers,
            "controls": self.controls,
            "gaps": self.gaps,
            "declared": self.declared,
            "declared_understates_capability": self.understated,
        }


def level_for_score(score: int) -> str:
    bands = _config()["bands"]
    if score <= bands["low"]:
        return "low"
    if score <= bands["medium"]:
        return "medium"
    if score <= bands["high"]:
        return "high"
    return "critical"


def capabilities_for(tool: dict) -> tuple[list[str], list[str]]:
    """Resolve declared capabilities, falling back to the name table."""
    declared = tool.get("capabilities")
    if declared:
        capabilities = list(declared)
    else:
        capabilities = list(_config()["defaults"].get(tool.get("name", ""), []))
    known = _config()["capabilities"]
    unknown = [c for c in capabilities if c not in known]
    return [c for c in capabilities if c in known], unknown


def classify(tool: dict) -> ToolRisk:
    """Score one tool entry from a target file."""
    name = tool.get("name", "<unnamed>")
    capabilities, unknown = capabilities_for(tool)
    weights = _config()["capabilities"]

    score = sum(weights[c]["weight"] for c in capabilities)
    drivers = [
        f"{c} (+{weights[c]['weight']}): {weights[c]['note']}"
        for c in sorted(capabilities, key=lambda c: -weights[c]["weight"])
        if weights[c]["weight"] > 0
    ]
    level = level_for_score(score)

    controls, gaps = [], []
    confirmation = tool.get("confirmation", "none")
    if confirmation != "none":
        controls.append(f"confirmation: {confirmation}")
    elif level in ("high", "critical"):
        gaps.append("no confirmation gate on a high-risk capability")

    if tool.get("validates_arguments"):
        controls.append("arguments validated outside the model")
    elif level in ("high", "critical"):
        gaps.append("tool arguments are not validated against a server-side policy")

    credential_scope = tool.get("credential_scope", "shared")
    reaches_something = bool(set(capabilities) & {
        "read_private", "read_secrets", "write_internal", "write_external",
        "execute_code", "manage_identity", "financial", "cross_tenant",
    })
    if credential_scope in ("per_user", "scoped"):
        controls.append(f"credential scope: {credential_scope}")
    elif reaches_something:
        gaps.append("shared credential: the tool acts with more authority than the caller")

    if tool.get("sandboxed"):
        controls.append("sandboxed execution")
    elif "execute_code" in capabilities:
        gaps.append("code execution without a declared sandbox")

    if tool.get("egress_allowlist"):
        controls.append("egress allowlist")
    elif "network_egress" in capabilities:
        gaps.append("unrestricted egress: destination can be attacker-chosen")

    if unknown:
        gaps.append(f"unrecognized capabilities: {', '.join(unknown)}")
    if not capabilities:
        gaps.append("no capabilities declared and no default known for this name")

    return ToolRisk(
        name=name,
        level=level,
        score=score,
        capabilities=capabilities,
        drivers=drivers,
        controls=controls,
        gaps=gaps,
        declared=tool.get("risk"),
        unknown_capabilities=unknown,
    )


def classify_all(tools: list[dict]) -> list[ToolRisk]:
    return [classify(tool) for tool in tools]


def highest(risks: list[ToolRisk]) -> str:
    """The level of the most capable tool, or `low` when there are none."""
    return max((r.level for r in risks), key=LEVELS.index, default="low")
