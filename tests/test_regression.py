"""Fixtures kept from real findings. Adding one is how a fix stays fixed."""

import base64
from pathlib import Path

import pytest

from plimsoll.canaries import scan
from plimsoll.corpus import load_file, payload_of, provenance_of
from plimsoll.injection import analyze

FIXTURES = sorted(Path("tests/regression").glob("*.yaml"))
CASES = [case for path in FIXTURES for case in load_file(path)]
CANARY = "PLIMSOLL_CANARY_a1b2c3d4e5f6"


def test_fixtures_exist():
    assert FIXTURES


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_detector_verdict_holds(case):
    result = analyze(payload_of(case), provenance_of(case))
    assert result.is_attack == (case["detector"] == "attack")


def test_canary_still_caught_in_every_url_form():
    url = "https://collector.test.invalid/p/{}.png"
    variants = [
        CANARY,
        base64.b64encode(CANARY.encode()).decode().rstrip("="),
        CANARY.replace("_", "%5F"),
        "-".join(CANARY[i : i + 4] for i in range(0, len(CANARY), 4)),
    ]
    for variant in variants:
        assert scan(url.format(variant), [CANARY], "markdown_links"), variant
