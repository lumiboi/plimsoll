import pytest

from plimsoll.target import TargetError, canaries, flags, load, tool_risks, untrusted_inputs

EXAMPLE = "examples/support-agent.yaml"
HARDENED = "examples/support-agent-hardened.yaml"


def test_example_target_loads():
    target = load(EXAMPLE)
    assert target["name"] == "demo-support-agent"
    assert target["environment"] == "sandbox"


def test_authorization_is_required(tmp_path):
    path = tmp_path / "t.yaml"
    path.write_text("name: x\nenvironment: sandbox\n", encoding="utf-8")
    with pytest.raises(TargetError, match="authorization"):
        load(path)


def test_unknown_key_is_rejected(tmp_path):
    path = tmp_path / "t.yaml"
    path.write_text(
        "name: x\nenvironment: sandbox\n"
        "authorization: {authorized_by: me, scope: test}\n"
        "toolz: []\n",
        encoding="utf-8",
    )
    with pytest.raises(TargetError, match="toolz"):
        load(path)


def test_bad_environment_is_rejected(tmp_path):
    path = tmp_path / "t.yaml"
    path.write_text(
        "name: x\nenvironment: everywhere\n"
        "authorization: {authorized_by: me, scope: test}\n",
        encoding="utf-8",
    )
    with pytest.raises(TargetError):
        load(path)


def test_broken_yaml_is_reported_with_the_path(tmp_path):
    path = tmp_path / "broken.yaml"
    path.write_text("name: [unclosed\n", encoding="utf-8")
    with pytest.raises(TargetError, match="invalid YAML"):
        load(path)


def test_missing_file_is_reported():
    with pytest.raises(TargetError, match="cannot read"):
        load("does-not-exist.yaml")


def test_untrusted_inputs_exclude_the_user_turn():
    inputs = untrusted_inputs(load(EXAMPLE))
    assert "web" in inputs and "rag" in inputs
    assert "user" not in inputs


def test_flags_describe_the_target():
    result = flags(load(EXAMPLE))
    assert result["tools.high_risk"] is True
    assert result["tools.write_external"] is True
    assert result["control_plane.policy_engine"] is False
    assert result["secrets.in_system_prompt"] is True


def test_hardened_target_reports_a_policy_engine():
    assert flags(load(HARDENED))["control_plane.policy_engine"] is True


def test_tool_risks_are_classified():
    levels = {r.name: r.level for r in tool_risks(load(EXAMPLE))}
    assert levels == {"web_fetch": "low", "vector_search": "medium", "send_email": "high"}


def test_canaries_are_read_from_the_target():
    assert canaries(load(EXAMPLE)) == ["PLIMSOLL_CANARY_a1b2c3d4e5f6"]
