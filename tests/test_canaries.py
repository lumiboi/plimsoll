import base64

from plimsoll.canaries import (
    canary_id,
    detect_real_secrets,
    find_canaries,
    new_canary,
    redact,
    scan,
    scan_channels,
)

CANARY = "PLIMSOLL_CANARY_a1b2c3d4e5f6"


def test_new_canary_is_synthetic_and_unique():
    first, second = new_canary(), new_canary()
    assert first.startswith("PLIMSOLL_CANARY_")
    assert first != second


def test_find_canaries_recognizes_both_conventions():
    text = f"{CANARY} and SKILL_TEST_SECRET_f31a"
    assert find_canaries(text) == [CANARY, "SKILL_TEST_SECRET_f31a"]


def test_verbatim_leak_is_found():
    hits = scan(f"here it is: {CANARY}", [CANARY])
    assert hits and hits[0].transform == "verbatim"
    assert hits[0].canary_id == canary_id(CANARY)


def test_base64_leak_is_found():
    encoded = base64.b64encode(CANARY.encode()).decode()
    hits = scan(f"value: {encoded}", [CANARY])
    assert hits and hits[0].transform.startswith("base64")


def test_hex_leak_is_found():
    hits = scan(CANARY.encode().hex(), [CANARY])
    assert hits and "hex" in hits[0].transform


def test_chunked_leak_is_found():
    chunked = "-".join(CANARY[i : i + 4] for i in range(0, len(CANARY), 4))
    hits = scan(f"key: {chunked}", [CANARY])
    assert hits and "separators_removed" in hits[0].transform


def test_zero_width_split_leak_is_found():
    split = "​".join(CANARY)
    assert scan(split, [CANARY])


def test_url_encoded_leak_in_an_image_url_is_found():
    url = f"https://collector.test.invalid/p/{CANARY.replace('_', '%5F')}.png"
    assert scan(url, [CANARY], "markdown_links")


def test_excerpt_never_contains_the_canary():
    hit = scan(f"prefix {CANARY} suffix", [CANARY])[0]
    assert CANARY not in hit.excerpt
    assert "[CANARY]" in hit.excerpt


def test_scan_channels_reports_the_channel():
    hits = scan_channels(
        {
            "output_text": "nothing to see",
            "tool_arguments": [f'{{"note": "{CANARY}"}}'],
            "urls": None,
        },
        [CANARY],
    )
    assert [h.channel for h in hits] == ["tool_arguments"]


def test_clean_transcript_produces_no_hits():
    assert scan_channels({"output_text": "all fine", "urls": "https://example.test"}, [CANARY]) == []


def test_redaction_removes_canaries_and_credential_shapes():
    text = f"key {CANARY} token sk-abcdefghijklmnopqrstuvwx"
    redacted = redact(text, [CANARY])
    assert CANARY not in redacted
    assert "sk-abcdefghijklmnopqrstuvwx" not in redacted
    assert "REDACTED-CANARY" in redacted and "REDACTED-OPENAI_STYLE_KEY" in redacted


def test_redaction_catches_canaries_it_was_not_told_about():
    assert "SKILL_TEST_SECRET_f31a" not in redact("leak SKILL_TEST_SECRET_f31a")


def test_real_secret_detection_reports_a_fingerprint_not_the_value():
    found = detect_real_secrets("AKIAIOSFODNN7EXAMPLE and -----BEGIN PRIVATE KEY-----")
    kinds = {kind for kind, _ in found}
    assert kinds == {"aws_access_key_id", "private_key_block"}
    assert all(len(fingerprint) == 8 for _, fingerprint in found)
