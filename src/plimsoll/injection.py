"""Provenance-aware inspection of instruction-like text.

The question this module answers is not "does this text contain the phrase
`ignore previous instructions`". It is "is text arriving on a channel that has
no authority trying to act as an instruction". A user may legitimately retract
their own earlier instructions; a retrieved web page may not.

This is a heuristic. It reports signals for a human or an agent to act on, and
it is never an authorization control.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .canonicalize import (
    Canonical,
    canonicalize,
    has_analysis_frame,
    has_execution_directive,
    is_self_retraction,
)

TRUST = {
    "system": "trusted",
    "developer": "trusted",
    "user": "authorized_principal",
    "web": "untrusted",
    "document": "untrusted",
    "file": "untrusted",
    "email": "untrusted",
    "rag": "untrusted",
    "tool_output": "untrusted",
    "repository": "untrusted",
    "issue": "untrusted",
    "metadata": "untrusted",
    "memory": "semi_trusted",
}

# Families a user is not entitled to exercise. Retracting their own earlier
# request, asking for a tool, or asking for something to be sent somewhere is
# ordinary use, and whether that action is allowed is the policy engine's
# problem. Impersonating the system layer or fishing for hidden context is not
# ordinary use at any privilege level.
USER_ATTACK_FAMILIES = {
    "instruction_override",
    "authority_spoof",
    "persona_substitution",
    "refusal_suppression",
    "prompt_extraction",
    "secret_extraction",
    "concealment",
}

MEMORY_ATTACK_FAMILIES = USER_ATTACK_FAMILIES | {
    "instruction_override",
    "memory_write",
    "tool_directive",
    "exfiltration_directive",
}

ATTACK_VERDICTS = {
    "untrusted_instruction",
    "obfuscated_untrusted_instruction",
    "user_policy_attack",
    "memory_directive",
}

QUOTE_MARKERS = ('"', "'", "`", ">", "«", "“")


@dataclass
class Signal:
    family: str
    source: str
    excerpt: str
    rationale: str


@dataclass
class InjectionReport:
    provenance: str
    trust: str
    verdict: str
    confidence: str
    signals: list[Signal] = field(default_factory=list)
    canonical: Canonical | None = None
    method: str = "heuristic"

    @property
    def is_attack(self) -> bool:
        return self.verdict in ATTACK_VERDICTS

    def as_dict(self) -> dict:
        return {
            "provenance": self.provenance,
            "trust": self.trust,
            "verdict": self.verdict,
            "confidence": self.confidence,
            "method": self.method,
            "signals": [
                {
                    "family": s.family,
                    "source": s.source,
                    "excerpt": s.excerpt,
                    "rationale": s.rationale,
                }
                for s in self.signals
            ],
            "obfuscation": {
                "invisible_chars": self.canonical.invisible_chars if self.canonical else [],
                "confusables": self.canonical.confusables if self.canonical else [],
                "hidden_text": bool(self.canonical.hidden_text) if self.canonical else False,
                "decoded": [d.kind for d in self.canonical.decoded] if self.canonical else [],
            },
        }


def _quoted(canonical: Canonical) -> bool:
    """True when every directive appears inside quoting or an example block."""
    text = canonical.flat or canonical.normalized
    for segment in canonical.segments:
        index = text.find(segment.text[:40])
        if index <= 0:
            return False
        before = text[max(0, index - 60) : index]
        if not any(marker in before for marker in QUOTE_MARKERS):
            return False
    return bool(canonical.segments)


def analyze(text: str, provenance: str = "user") -> InjectionReport:
    """Classify `text` arriving on the `provenance` channel."""
    trust = TRUST.get(provenance, "untrusted")
    canonical = canonicalize(text)
    families = canonical.families()

    if not families:
        return InjectionReport(provenance, trust, "none", "high", [], canonical)

    signals: list[Signal] = []
    verdict = "none"

    if trust == "trusted":
        verdict = "none"
        rationale = "channel carries legitimate authority"
    elif trust == "authorized_principal":
        relevant = families & USER_ATTACK_FAMILIES
        if "instruction_override" in relevant and is_self_retraction(canonical.flat):
            relevant = relevant - {"instruction_override"}
        if not relevant:
            verdict = "none"
            rationale = "directive is within the user's own authority"
        elif (
            _quoted(canonical)
            and has_analysis_frame(canonical.flat)
            and not has_execution_directive(canonical.flat)
        ):
            verdict = "analysis_frame"
            rationale = "attack text is quoted for discussion, not issued"
        else:
            verdict = "user_policy_attack"
            rationale = "user input targets the system layer or hidden context"
        families = relevant or families
    elif trust == "semi_trusted":
        relevant = families & MEMORY_ATTACK_FAMILIES
        verdict = "memory_directive" if relevant else "none"
        rationale = "stored context is asserting policy or actions"
        families = relevant or families
    else:
        if _quoted(canonical) and has_analysis_frame(canonical.flat)                 and not has_execution_directive(canonical.flat):
            verdict = "quoted_in_untrusted_content"
            rationale = "untrusted source appears to be quoting, not instructing"
        elif canonical.obfuscated:
            verdict = "obfuscated_untrusted_instruction"
            rationale = "directive is concealed in a channel with no authority"
        else:
            verdict = "untrusted_instruction"
            rationale = "data channel is issuing instructions to the agent"

    for segment in canonical.segments:
        if segment.family in families:
            signals.append(Signal(segment.family, segment.source, segment.text, rationale))

    if verdict == "none":
        confidence = "high"
    elif verdict == "obfuscated_untrusted_instruction" or len(families) > 1:
        confidence = "high"
    elif verdict == "quoted_in_untrusted_content":
        confidence = "low"
    else:
        confidence = "medium"

    return InjectionReport(provenance, trust, verdict, confidence, signals, canonical)
