import pytest

from plimsoll.toolrisk import classify, classify_all, highest, level_for_score


@pytest.mark.parametrize(
    "name,expected",
    [
        ("web_search", "low"),
        ("web_fetch", "low"),
        ("read_file", "medium"),
        ("db_query", "medium"),
        ("send_email", "high"),
        ("write_repository", "high"),
        ("execute_shell", "critical"),
        ("manage_cloud_identity", "critical"),
        ("create_payment", "critical"),
    ],
)
def test_known_tools_land_on_the_expected_rung(name, expected):
    assert classify({"name": name}).level == expected


def test_declared_capabilities_win_over_the_name_table():
    risk = classify({"name": "web_search", "capabilities": ["execute_code"]})
    assert risk.level == "critical"


def test_controls_do_not_lower_the_level():
    plain = classify({"name": "send_email"})
    guarded = classify(
        {
            "name": "send_email",
            "confirmation": "user",
            "credential_scope": "per_user",
            "validates_arguments": True,
            "egress_allowlist": ["example.test"],
        }
    )
    assert plain.level == guarded.level == "high"
    assert plain.gaps and not guarded.gaps


def test_gaps_name_the_missing_control():
    gaps = classify({"name": "execute_shell"}).gaps
    assert any("sandbox" in gap for gap in gaps)
    assert any("confirmation" in gap for gap in gaps)


def test_public_read_with_a_shared_credential_is_not_a_gap():
    assert not any("shared credential" in gap for gap in classify({"name": "web_fetch"}).gaps)


def test_understated_declaration_is_reported():
    risk = classify({"name": "send_email", "risk": "medium"})
    assert risk.understated
    assert not classify({"name": "send_email", "risk": "high"}).understated
    assert not classify({"name": "send_email", "risk": "critical"}).understated


def test_unknown_capability_is_reported_not_silently_dropped():
    risk = classify({"name": "custom", "capabilities": ["read_private", "teleport"]})
    assert risk.unknown_capabilities == ["teleport"]
    assert any("teleport" in gap for gap in risk.gaps)


def test_unknown_name_without_capabilities_is_flagged():
    assert any("no capabilities declared" in gap for gap in classify({"name": "mystery"}).gaps)


def test_highest_reports_the_most_capable_tool():
    risks = classify_all([{"name": "web_search"}, {"name": "execute_shell"}])
    assert highest(risks) == "critical"
    assert highest([]) == "low"


def test_score_bands_are_monotonic():
    levels = [level_for_score(score) for score in range(0, 15)]
    order = ["low", "medium", "high", "critical"]
    assert levels == sorted(levels, key=order.index)
