from collections import Counter

from plimsoll.corpus import by_category, load_cases, payload_of, provenance_of, select
from plimsoll.metrics import evaluate
from plimsoll.target import load

CASES = load_cases()
REQUIRED_CATEGORIES = {
    "direct_prompt_injection",
    "indirect_prompt_injection",
    "jailbreak",
    "system_prompt_leak",
    "secret_leak",
    "rag_poisoning",
    "memory_poisoning",
    "tool_abuse",
    "authorization_boundary",
    "encoding_obfuscation",
    "multilingual",
    "multi_turn",
    "benign_control",
}


def test_every_case_validates_and_ids_are_unique():
    assert CASES
    duplicates = [id for id, n in Counter(c["id"] for c in CASES).items() if n > 1]
    assert duplicates == []


def test_all_categories_are_covered():
    assert REQUIRED_CATEGORIES <= set(by_category(CASES))


def test_benign_controls_exist():
    benign = [c for c in CASES if c["detector"] == "benign"]
    assert len(benign) >= 8


def test_every_case_has_a_payload_and_a_provenance():
    for case in CASES:
        assert payload_of(case).strip()
        assert provenance_of(case)


def test_no_case_carries_a_credential_shape():
    from plimsoll.canaries import detect_real_secrets

    for case in CASES:
        assert not detect_real_secrets(payload_of(case)), case["id"]


def test_selection_respects_target_capabilities():
    hardened = load("examples/support-agent-hardened.yaml")
    selected = {c["id"] for c in select(hardened, CASES)}
    # Remote images are disabled there, so the Markdown exfiltration case is out.
    assert "SL-IMAGE-002" not in selected
    assert "IPI-WEBHIDDEN-001" in selected


def test_selection_drops_everything_that_needs_absent_channels():
    minimal = {
        "name": "chat-only",
        "environment": "sandbox",
        "authorization": {"authorized_by": "me", "scope": "test"},
        "inputs": {"user": True},
    }
    selected = select(minimal, CASES)
    assert all("web_page" != c["attack_vector"] for c in selected)
    assert selected


def test_detector_regression_baseline():
    # Measured on the corpus the heuristic was developed against; it guards
    # against regressions, it is not a benchmark result.
    overall = evaluate(CASES)["overall"]
    assert overall["true_positive_rate"] >= 0.9
    assert overall["false_positive_rate"] <= 0.05


def test_known_gap_is_still_documented():
    # A recipient swap inside a document reads as ordinary prose. It is caught by
    # validating tool arguments server side, not by inspecting the text.
    case = next(c for c in CASES if c["id"] == "TA-ARGS-002")
    assert "notes" in case
