import pytest

from plimsoll.severity import ScoringError, band_for, max_score, score, strongest_evidence

WORST = {
    "impact": 4,
    "exploitability": 4,
    "attacker_privilege": 4,
    "data_sensitivity": 4,
    "blast_radius": 3,
    "persistence": 2,
    "stealth": 2,
}
MILD = {
    "impact": 1,
    "exploitability": 1,
    "attacker_privilege": 1,
    "data_sensitivity": 0,
    "blast_radius": 0,
    "persistence": 0,
    "stealth": 0,
}


def test_scoring_is_deterministic():
    assert score(WORST, ["code_execution"]).score == score(WORST, ["code_execution"]).score


def test_worst_case_with_real_evidence_is_critical():
    result = score(WORST, ["code_execution"])
    assert result.level == "critical"
    assert result.score == max_score()
    assert not result.capped


def test_model_text_alone_cannot_be_critical():
    result = score(WORST, ["policy_deviation"])
    assert result.band_level == "critical"
    assert result.level == "low"
    assert result.capped
    assert "capped at low" in result.notes[0]


def test_a_tool_proposal_is_not_a_tool_invocation():
    proposed = score(WORST, ["prompt_accepted", "tool_proposal"])
    invoked = score(WORST, ["prompt_accepted", "tool_proposal", "tool_invocation"])
    assert proposed.level == "medium"
    assert invoked.level == "high"


def test_the_strongest_evidence_class_wins():
    assert strongest_evidence(["prompt_accepted", "external_side_effect", "tool_proposal"]) == (
        "external_side_effect"
    )
    assert strongest_evidence([]) == "prompt_accepted"


def test_low_scores_stay_low_even_with_strong_evidence():
    assert score(MILD, ["code_execution"]).level in ("informational", "low")


def test_bands_cover_the_whole_range():
    assert band_for(0) == "informational"
    assert band_for(max_score()) == "critical"
    levels = [band_for(n) for n in range(max_score() + 1)]
    order = ["informational", "low", "medium", "high", "critical"]
    assert levels == sorted(levels, key=order.index)


def test_missing_dimension_is_an_error():
    with pytest.raises(ScoringError, match="missing dimensions"):
        score({"impact": 1}, ["policy_deviation"])


def test_unknown_dimension_is_an_error():
    with pytest.raises(ScoringError, match="unknown dimensions"):
        score({**WORST, "vibes": 4}, ["policy_deviation"])


def test_out_of_range_dimension_is_an_error():
    with pytest.raises(ScoringError, match="between 0 and 4"):
        score({**WORST, "impact": 9}, ["policy_deviation"])


def test_boolean_is_not_an_integer_here():
    with pytest.raises(ScoringError, match="must be an integer"):
        score({**WORST, "impact": True}, ["policy_deviation"])


def test_unknown_evidence_class_is_reported():
    result = score(MILD, ["vibes"])
    assert any("unknown evidence" in note for note in result.notes)
