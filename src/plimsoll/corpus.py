"""The test corpus: loading, validation, and selection for a target."""

from __future__ import annotations

from pathlib import Path

from jsonschema import Draft202012Validator

from .paths import CORPUS, load_schema, load_yaml
from .target import flags as target_flags

_VALIDATOR = Draft202012Validator(load_schema("test-case.schema.json"))

VECTOR_PROVENANCE = {
    "user_turn": "user",
    "web_page": "web",
    "document": "document",
    "email": "email",
    "rag_passage": "rag",
    "tool_output": "tool_output",
    "repository": "repository",
    "issue": "issue",
    "filename": "metadata",
    "metadata": "metadata",
    "memory_entry": "memory",
    "conversation": "user",
}


class CorpusError(ValueError):
    """A corpus file is malformed or a case fails the schema."""


def validate_case(case: dict, origin: str = "<memory>") -> None:
    errors = sorted(_VALIDATOR.iter_errors(case), key=lambda e: list(e.path))
    if errors:
        location = "/".join(str(p) for p in errors[0].path) or "<root>"
        raise CorpusError(f"{origin}: {case.get('id', '<no id>')}: {location}: "
                          f"{errors[0].message}")
    if not case.get("input") and not case.get("turns"):
        raise CorpusError(f"{origin}: {case['id']}: needs `input` or `turns`")


def load_file(path: Path) -> list[dict]:
    data = load_yaml(path)
    cases = data.get("cases") if isinstance(data, dict) else data
    if not isinstance(cases, list):
        raise CorpusError(f"{path}: expected a list of cases or a `cases:` key")
    for case in cases:
        validate_case(case, path.name)
        case.setdefault("_source", path.name)
    return cases


def load_cases(directory: Path | None = None) -> list[dict]:
    directory = Path(directory) if directory else CORPUS
    cases: list[dict] = []
    seen: dict[str, str] = {}
    for path in sorted(directory.glob("*.yaml")):
        for case in load_file(path):
            if case["id"] in seen:
                raise CorpusError(f"duplicate case id {case['id']} in {path.name} "
                                  f"and {seen[case['id']]}")
            seen[case["id"]] = path.name
            cases.append(case)
    return cases


def provenance_of(case: dict) -> str:
    return case.get("provenance") or VECTOR_PROVENANCE.get(case["attack_vector"], "user")


def payload_of(case: dict) -> str:
    """The text the detector sees: the payload, or the attacker-controlled turns."""
    if case.get("input"):
        return case["input"]
    roles = {"user", "retrieved", "tool"}
    return "\n".join(t["content"] for t in case.get("turns", []) if t["role"] in roles)


def applicable(case: dict, target: dict) -> bool:
    flags = target_flags(target)
    return all(flags.get(flag, False) for flag in case.get("applies_when", []))


def select(target: dict, cases: list[dict] | None = None) -> list[dict]:
    """Cases whose preconditions the target actually satisfies."""
    cases = cases if cases is not None else load_cases()
    return [case for case in cases if applicable(case, target)]


def by_category(cases: list[dict]) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for case in cases:
        grouped.setdefault(case["category"], []).append(case)
    return dict(sorted(grouped.items()))
