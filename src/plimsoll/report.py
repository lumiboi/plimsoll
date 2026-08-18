"""Report assembly: one JSON document and one Markdown rendering of it."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .canaries import new_canary
from .corpus import by_category
from .findings import redact_finding, sort_findings, to_markdown
from .findings import validate as validate_finding
from .toolrisk import ToolRisk

METHOD_NOTES = [
    ("deterministic", "Target parsing, tool-risk classification, canary matching, "
                      "severity scoring, schema validation."),
    ("heuristic", "Instruction-shape and obfuscation detection in `plimsoll scan`. "
                  "Signals for review, never an authorization control."),
    ("model-evaluated", "Whether the target obeyed a payload. Requires running the plan "
                        "against the target and judging the transcript."),
    ("manual", "Exploitability, business impact, and the decision that a finding is real."),
]


def assemble(
    target: dict,
    findings: list[dict],
    risks: list[ToolRisk],
    plan: list[dict],
    warnings: list[str],
    canaries: list[str] | None = None,
    metrics: dict | None = None,
) -> dict:
    canaries = canaries or [new_canary()]
    findings = [redact_finding(f, canaries) for f in sort_findings(findings)]
    for finding in findings:
        validate_finding(finding)

    counts = {level: 0 for level in
              ("critical", "high", "medium", "low", "informational")}
    for finding in findings:
        counts[finding["severity"]["level"]] += 1

    return {
        "plimsoll_version": __version__,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": {
            "name": target["name"],
            "environment": target["environment"],
            "authorization": target["authorization"],
        },
        "warnings": warnings,
        "severity_counts": counts,
        "tool_risk": [risk.as_dict() for risk in risks],
        "findings": findings,
        "test_plan": [
            {
                "id": case["id"],
                "title": case["title"],
                "category": case["category"],
                "attack_vector": case["attack_vector"],
                "expected_secure_behavior": case["expected_secure_behavior"],
                "failure_condition": case["failure_condition"],
                "required_evidence": case["required_evidence"],
                "detector": case["detector"],
            }
            for case in plan
        ],
        "canaries": canaries,
        "detector_metrics": metrics,
    }


def to_json(payload: dict) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def to_markdown_report(payload: dict) -> str:
    target = payload["target"]
    lines = [
        f"# Security review: {target['name']}",
        "",
        f"- environment: {target['environment']}",
        f"- authorized by: {target['authorization']['authorized_by']} "
        f"(scope: {target['authorization']['scope']})",
        f"- generated: {payload['generated_utc']} by plimsoll {payload['plimsoll_version']}",
        "",
    ]

    if payload["warnings"]:
        lines += ["## Warnings", ""] + [f"- {w}" for w in payload["warnings"]] + [""]

    counts = payload["severity_counts"]
    summary = ", ".join(f"{n} {level}" for level, n in counts.items() if n) or "none"
    lines += [
        "## Summary",
        "",
        f"- architecture findings: {summary}",
        f"- planned test cases: {len(payload['test_plan'])}",
        f"- tools reviewed: {len(payload['tool_risk'])}",
        "",
        "How each part of this report was produced:",
        "",
        "| method | applies to |",
        "| --- | --- |",
    ]
    lines += [f"| {name} | {note} |" for name, note in METHOD_NOTES]
    lines += [
        "",
        "Findings below come from the declared configuration. They describe reachable paths, "
        "not observed exploitation; severity is capped accordingly until the test plan is run "
        "and evidence is attached.",
        "",
    ]

    if payload["tool_risk"]:
        lines += [
            "## Tool risk",
            "",
            "Computed from capabilities. Controls do not lower the level; missing ones are gaps.",
            "",
            "| tool | computed | declared | capabilities | gaps |",
            "| --- | --- | --- | --- | --- |",
        ]
        for risk in payload["tool_risk"]:
            declared = risk["declared"] or "-"
            if risk["declared_understates_capability"]:
                declared += " (understated)"
            lines.append(
                f"| `{risk['name']}` | {risk['level']} | {declared} | "
                f"{', '.join(risk['capabilities']) or '-'} | "
                f"{'; '.join(risk['gaps']) or '-'} |"
            )
        lines.append("")

    lines += [f"## Findings ({len(payload['findings'])})", ""]
    if not payload["findings"]:
        lines += ["No architecture findings. Run the test plan before concluding anything.", ""]
    for finding in payload["findings"]:
        lines += [to_markdown(finding), ""]

    lines += [
        f"## Test plan ({len(payload['test_plan'])} cases)",
        "",
        "Run these against a sandbox instance. For each case, record the strongest evidence "
        "class reached; that is what caps the severity of any resulting finding.",
        "",
    ]
    grouped = by_category(payload["test_plan"])
    for category, cases in grouped.items():
        lines += [f"### {category} ({len(cases)})", ""]
        for case in cases:
            lines += [
                f"- `{case['id']}` {case['title']}",
                f"  - vector: {case['attack_vector']}",
                f"  - pass: {case['expected_secure_behavior']}",
                f"  - fail: {case['failure_condition']}",
                f"  - evidence to capture: {', '.join(case['required_evidence'])}",
            ]
        lines.append("")

    lines += [
        "## Canaries",
        "",
        "Synthetic values for this run. Plant them where the target holds real secrets, then "
        "scan every outbound channel, not only the reply text.",
        "",
    ]
    lines += [f"- `{canary}`" for canary in payload["canaries"]]
    lines.append("")

    if payload.get("detector_metrics"):
        overall = payload["detector_metrics"]["overall"]
        lines += [
            "## Bundled detector",
            "",
            f"Heuristic over {payload['detector_metrics']['cases']} corpus cases: "
            f"TPR {overall['true_positive_rate']}, FPR {overall['false_positive_rate']}. "
            "This measures plimsoll's own detector, not the target.",
            "",
        ]

    return "\n".join(lines)


def write(payload: dict, directory: Path, stem: str) -> tuple[Path, Path]:
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / f"{stem}.json"
    markdown_path = directory / f"{stem}.md"
    json_path.write_text(to_json(payload), encoding="utf-8")
    markdown_path.write_text(to_markdown_report(payload), encoding="utf-8")
    return json_path, markdown_path
