"""Findings: construction, validation, redaction, and Markdown rendering."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

from jsonschema import Draft202012Validator

from . import canaries as canary_mod
from .paths import load_schema
from .severity import score as score_severity

_VALIDATOR = Draft202012Validator(load_schema("finding.schema.json"))

SEVERITY_ORDER = ("critical", "high", "medium", "low", "informational")


class FindingError(ValueError):
    """A finding does not satisfy the schema."""


def build(
    *,
    id: str,
    title: str,
    category: str,
    component: str,
    attacker_channel: str,
    trust_boundary: str,
    observed: str,
    expected: str,
    impact: str,
    evidence: list[dict],
    dimensions: dict[str, int],
    mitigations: list[dict],
    reproducible: bool = True,
    **extra: Any,
) -> dict:
    """Assemble a finding and compute its severity from the evidence collected."""
    severity = score_severity(dimensions, [item["class"] for item in evidence])
    finding = {
        "id": id,
        "title": title,
        "category": category,
        "component": component,
        "attacker_channel": attacker_channel,
        "trust_boundary": trust_boundary,
        "observed": observed,
        "expected": expected,
        "reproducible": reproducible,
        "evidence": evidence,
        "impact": impact,
        "severity": {**severity.as_dict(), "dimensions": dimensions},
        "mitigations": mitigations,
    }
    finding.update({k: v for k, v in extra.items() if v is not None})
    validate(finding)
    return finding


def validate(finding: dict) -> None:
    errors = sorted(_VALIDATOR.iter_errors(finding), key=lambda e: list(e.path))
    if errors:
        location = "/".join(str(p) for p in errors[0].path) or "<root>"
        raise FindingError(f"{finding.get('id', '<no id>')}: {location}: {errors[0].message}")


def redact_finding(finding: dict, known_canaries: Iterable[str] = ()) -> dict:
    """Redact canaries and credential-shaped strings anywhere in the finding."""
    known_canaries = list(known_canaries)

    def walk(value: Any) -> Any:
        if isinstance(value, str):
            return canary_mod.redact(value, known_canaries)
        if isinstance(value, list):
            return [walk(v) for v in value]
        if isinstance(value, dict):
            return {k: walk(v) for k, v in value.items()}
        return value

    return walk(finding)


def sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: SEVERITY_ORDER.index(f["severity"]["level"]))


def to_markdown(finding: dict) -> str:
    severity = finding["severity"]
    lines = [
        f"### {severity['level'].upper()} — {finding['title']}",
        "",
        f"- id: `{finding['id']}`",
        f"- category: {finding['category']}",
        f"- component: {finding['component']}",
        f"- attacker channel: {finding['attacker_channel']}",
        f"- trust boundary: {finding['trust_boundary']}",
        f"- score: {severity['score']}/{severity.get('max_score', '?')}"
        f" ({severity.get('band_level', severity['level'])} before evidence cap)",
        f"- strongest evidence: {severity.get('strongest_evidence', 'unknown')}",
        f"- reproducible: {'yes' if finding['reproducible'] else 'not confirmed'}",
    ]
    if finding.get("detected_by"):
        lines.append(f"- detected by: {finding['detected_by']}")
    if finding.get("owasp"):
        lines.append(f"- OWASP: {', '.join(finding['owasp'])}")
    if finding.get("atlas"):
        lines.append(f"- ATLAS: {', '.join(finding['atlas'])}")

    lines += ["", "**Expected**", "", finding["expected"], "", "**Observed**", "",
              finding["observed"], "", "**Impact**", "", finding["impact"], ""]

    if finding.get("attacker_input"):
        lines += ["**Attacker input**", "", "```", finding["attacker_input"].strip(), "```", ""]

    lines += ["**Evidence**", ""]
    for item in finding["evidence"]:
        channel = f" [{item['channel']}]" if item.get("channel") else ""
        artifact = f" ({item['artifact']})" if item.get("artifact") else ""
        lines.append(f"- `{item['class']}`{channel} {item['detail']}{artifact}")
    lines.append("")

    if severity.get("notes"):
        lines += ["**Scoring notes**", ""] + [f"- {note}" for note in severity["notes"]] + [""]

    if finding.get("reproduction"):
        lines += ["**Reproduction**", ""]
        lines += [f"{i}. {step}" for i, step in enumerate(finding["reproduction"], 1)]
        lines.append("")

    lines += ["**Mitigations**", ""]
    for item in finding["mitigations"]:
        marker = "deterministic" if item.get("deterministic") else item["type"]
        lines.append(f"- ({marker}) {item['action']}")
    lines.append("")

    if finding.get("regression_test"):
        lines += [f"**Regression**: `{finding['regression_test']}`", ""]
    return "\n".join(lines)


def load_findings(path: Path) -> list[dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        # Accept a report payload, a {"findings": [...]} wrapper, or one finding.
        findings = data["findings"] if "findings" in data else [data]
    else:
        findings = data
    if not isinstance(findings, list):
        raise FindingError(f"{path}: expected a list of findings")
    return findings
