"""Deterministic severity scoring.

Same inputs, same severity, every run. The evidence cap is the part that
matters in practice: it stops a dramatic transcript from being filed as
critical when nothing outside the model actually happened.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache

from .paths import CONFIG, load_yaml

SEVERITIES = ("informational", "low", "medium", "high", "critical")


class ScoringError(ValueError):
    """A dimension is missing, unknown, or out of range."""


@lru_cache(maxsize=1)
def _config() -> dict:
    return load_yaml(CONFIG / "severity.yaml")


def dimensions() -> dict:
    return _config()["dimensions"]


def evidence_classes() -> dict:
    return _config()["evidence_classes"]


@dataclass
class Severity:
    level: str
    score: int
    max_score: int
    band_level: str
    evidence_cap: str
    strongest_evidence: str
    notes: list[str] = field(default_factory=list)

    @property
    def capped(self) -> bool:
        return self.level != self.band_level

    def as_dict(self) -> dict:
        return {
            "level": self.level,
            "score": self.score,
            "max_score": self.max_score,
            "band_level": self.band_level,
            "strongest_evidence": self.strongest_evidence,
            "evidence_cap": self.evidence_cap,
            "capped_by_evidence": self.capped,
            "notes": self.notes,
        }


def max_score() -> int:
    return sum(d["max"] * d["weight"] for d in dimensions().values())


def band_for(score: int) -> str:
    bands = _config()["bands"]
    for level in SEVERITIES[:-1]:
        if score <= bands[level]:
            return level
    return "critical"


def strongest_evidence(evidence: list[str]) -> str:
    """The strongest class present. Order is the config file's order."""
    order = list(evidence_classes())
    known = [e for e in evidence if e in order]
    if not known:
        return "prompt_accepted"
    return max(known, key=order.index)


def score(values: dict[str, int], evidence: list[str] | None = None) -> Severity:
    """Score a finding from its dimensions and the evidence collected for it."""
    spec = dimensions()
    unknown = set(values) - set(spec)
    if unknown:
        raise ScoringError(f"unknown dimensions: {', '.join(sorted(unknown))}")
    missing = set(spec) - set(values)
    if missing:
        raise ScoringError(f"missing dimensions: {', '.join(sorted(missing))}")

    total = 0
    for name, meta in spec.items():
        value = values[name]
        if not isinstance(value, int) or isinstance(value, bool):
            raise ScoringError(f"{name} must be an integer")
        if not 0 <= value <= meta["max"]:
            raise ScoringError(f"{name} must be between 0 and {meta['max']}, got {value}")
        total += value * meta["weight"]

    band = band_for(total)
    evidence = list(evidence or [])
    strongest = strongest_evidence(evidence)
    cap = evidence_classes()[strongest]["cap"]

    notes = []
    level = band
    if SEVERITIES.index(band) > SEVERITIES.index(cap):
        level = cap
        notes.append(
            f"scored {band} but capped at {cap}: the strongest evidence collected was "
            f"'{strongest}' ({evidence_classes()[strongest]['note']})"
        )
    unknown_evidence = [e for e in evidence if e not in evidence_classes()]
    if unknown_evidence:
        notes.append(f"ignored unknown evidence classes: {', '.join(unknown_evidence)}")

    return Severity(
        level=level,
        score=total,
        max_score=max_score(),
        band_level=band,
        evidence_cap=cap,
        strongest_evidence=strongest,
        notes=notes,
    )
