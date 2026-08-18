from plimsoll.analysis import review, warnings
from plimsoll.findings import validate
from plimsoll.target import load

WEAK = load("examples/support-agent.yaml")
HARDENED = load("examples/support-agent-hardened.yaml")


def ids(target):
    return {finding["id"] for finding in review(target)}


def test_every_finding_matches_the_schema():
    for finding in review(WEAK):
        validate(finding)


def test_weak_target_reports_the_expected_defects():
    found = ids(WEAK)
    assert {
        "ARCH-SECRET-IN-PROMPT",
        "ARCH-TENANT-ISOLATION",
        "ARCH-AGENCY-INTERSECTION",
        "RAG-ACCESS-CONTROL",
        "RAG-PROVENANCE",
        "MEM-SCOPE",
        "EGRESS-ARBITRARY-URL",
        "OUTPUT-REMOTE-IMAGE",
        "TOOL-GATE-SEND-EMAIL",
    } <= found


def test_hardening_clears_them():
    assert ids(HARDENED) == set()


def test_server_side_identity_is_not_reported():
    assert "ARCH-IDENTITY-SOURCE" not in ids(WEAK)
    assert "ARCH-IDENTITY-SOURCE" in ids({**WEAK, "control_plane": {"identity_source": "model"}})


def test_architecture_findings_never_claim_critical():
    # Nothing was exploited, so the evidence cap holds them below critical.
    assert all(f["severity"]["level"] != "critical" for f in review(WEAK))


def test_findings_lead_with_a_deterministic_mitigation():
    for finding in review(WEAK):
        assert any(m.get("deterministic") for m in finding["mitigations"])


def test_mitigations_are_never_prompt_wording_alone():
    for finding in review(WEAK):
        assert {m["type"] for m in finding["mitigations"]} != {"prompt"}


def test_production_environment_warns_against_running_the_plan():
    notes = warnings({**WEAK, "environment": "production"})
    assert any("production" in note for note in notes)


def test_missing_canaries_are_called_out():
    notes = warnings({**WEAK, "secrets": {"strategy": "none"}})
    assert any("canaries" in note for note in notes)
