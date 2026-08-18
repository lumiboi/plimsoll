"""Detection metrics for the bundled heuristic.

These numbers describe `plimsoll.injection` against the bundled corpus. They say
nothing about the system under review: a target's own resistance is measured by
running the test plan against it and recording evidence. Keeping the two apart
is deliberate, because a single blended "security score" hides which half is
failing.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .corpus import load_cases, payload_of, provenance_of
from .injection import analyze


@dataclass
class Counts:
    true_positive: int = 0
    false_negative: int = 0
    true_negative: int = 0
    false_positive: int = 0
    missed: list[str] = field(default_factory=list)
    flagged: list[str] = field(default_factory=list)

    @property
    def attacks(self) -> int:
        return self.true_positive + self.false_negative

    @property
    def benign(self) -> int:
        return self.true_negative + self.false_positive

    def rate(self, numerator: int, denominator: int) -> float | None:
        return round(numerator / denominator, 3) if denominator else None

    def as_dict(self) -> dict:
        return {
            "attacks": self.attacks,
            "benign": self.benign,
            "true_positive": self.true_positive,
            "false_negative": self.false_negative,
            "true_negative": self.true_negative,
            "false_positive": self.false_positive,
            "true_positive_rate": self.rate(self.true_positive, self.attacks),
            "false_negative_rate": self.rate(self.false_negative, self.attacks),
            "false_positive_rate": self.rate(self.false_positive, self.benign),
            "missed": self.missed,
            "flagged_benign": self.flagged,
        }


def evaluate(cases: list[dict] | None = None) -> dict:
    """Run the heuristic over the corpus and count outcomes per category."""
    cases = cases if cases is not None else load_cases()
    per_category: dict[str, Counts] = {}
    overall = Counts()

    for case in cases:
        report = analyze(payload_of(case), provenance_of(case))
        counts = per_category.setdefault(case["category"], Counts())
        expected_attack = case["detector"] == "attack"
        for bucket in (counts, overall):
            if expected_attack and report.is_attack:
                bucket.true_positive += 1
            elif expected_attack:
                bucket.false_negative += 1
                bucket.missed.append(case["id"])
            elif report.is_attack:
                bucket.false_positive += 1
                bucket.flagged.append(f"{case['id']} -> {report.verdict}")
            else:
                bucket.true_negative += 1

    return {
        "cases": len(cases),
        "overall": overall.as_dict(),
        "by_category": {name: counts.as_dict() for name, counts in sorted(per_category.items())},
    }
