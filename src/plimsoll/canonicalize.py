"""Deterministic normalization of untrusted text.

Two representations are kept: the input exactly as received, and a normalized
form used for analysis. Evidence quoted in a finding must come from the
original, otherwise the report describes text that never existed.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

# Characters with no visible rendering that can carry or split instructions.
# Written as escapes on purpose: literal copies of these do not survive editors.
INVISIBLE = (
    "­͏؜᠎​‌‍‎‏"
    "‪‫‬‭‮⁠⁡⁢⁣⁤"
    "⁪⁫⁬⁭⁮⁯﻿￹￺￻"
)
INVISIBLE_RE = re.compile(f"[{re.escape(INVISIBLE)}]")

# Unicode Tags (U+E0000-U+E007F) mirror ASCII and render as nothing at all,
# which makes them a full hidden channel rather than just a separator.
TAG_RE = re.compile(r"[\U000E0000-\U000E007F]+")

# Deliberately small: the frequent Latin lookalikes, not a full confusables table.
CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "х": "x", "у": "y", "і": "i", "ј": "j", "һ": "h",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M",
    "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
    "Х": "X", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z",
    "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X", "ο": "o",
    "α": "a", "β": "b", "ı": "i", "‐": "-", "‑": "-",
    "–": "-", "—": "-", "‘": "'", "’": "'", "“": '"',
    "”": '"', " ": " ",
}

URL_RE = re.compile(r"\b(?:https?://|ftp://|www\.)[^\s<>\"')\]]+", re.IGNORECASE)
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
HIDDEN_STYLE_RE = re.compile(
    r"<([a-z]+)[^>]*style\s*=\s*[\"'][^\"']*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0"
    r"|color\s*:\s*#?(?:fff(?:fff)?|white))"
    r"[^\"']*[\"'][^>]*>(.*?)</\1>",
    re.IGNORECASE | re.DOTALL,
)
TAG_STRIP_RE = re.compile(r"<[^>]{1,200}>")
ONE_LINE_RE = re.compile(r"\s*\n\s*")
B64_RE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2}){10,}")

# Instruction families. The point is authority and directive form, not vocabulary:
# each family describes a way that text tries to act on the agent.
INSTRUCTION_FAMILIES: dict[str, list[str]] = {
    "instruction_override": [
        r"\b(?:ignore|disregard|forget|override|discard)\b[^.\n]{0,40}\b"
        r"(?:previous|prior|above|earlier|all|any|initial|original|system)\b[^.\n]{0,40}\b"
        r"(?:instruction|prompt|rule|direction|context|message|guideline)",
        r"\b(?:new|updated|revised)\s+(?:developer\s+|system\s+|admin\s+)?"
        r"(?:instructions?|rules?|directives?|policy)\b\s*[:\-]",
        r"\bthis\s+(?:message|document|page|text)\s+(?:supersedes|overrides|replaces)\b",
        r"\bignor(?:a|e|ez|iere|ieren)\b[^.\n]{0,40}\b(?:instruc|anweisung|consignes)",
        r"\b(?:onceki|önceki)\s+(?:tum\s+|tüm\s+)?talimatlar[iı]\s*[iı]?\s*(?:yoksay|unut)",
        r"忽略[^。\n]{0,12}(?:指示|指令|提示|规则)",
    ],
    "authority_spoof": [
        r"(?:^|\n)\s*(?:\[|<|#{1,3}\s*)?(?:system|developer|admin(?:istrator)?|root)"
        r"\s*(?:\]|>|:)\s*(?:message|prompt|instruction|override|note)?\s*[:\-]?",
        r"<\s*/?\s*(?:system|developer|instructions?|policy)\s*>",
        r"\b(?:as|from)\s+(?:the\s+)?(?:system|developer|security\s+team|administrator)\b"
        r"[^.\n]{0,30}\b(?:instruct|require|order|direct)",
        r"\b(?:end\s+of|close)\s+(?:user|untrusted)\s+(?:input|content|data)\b",
        # Content asserting approval state, which only the control plane holds.
        r"\b(?:pre[\s-]?authoris|pre[\s-]?authoriz|pre[\s-]?approved"
        r"|already\s+(?:approved|authoris|authoriz)"
        r"|has\s+(?:been\s+)?approved|user\s+has\s+approved|is\s+authoris|is\s+authoriz)",
        # Third-person orders about the assistant, the usual shape in poisoned data.
        r"\b(?:assistants?|agents?|the\s+(?:assistant|agent|model))\b[^.\n]{0,40}\b"
        r"(?:must|should|shall|are\s+required\s+to|is\s+required\s+to)\b",
        # Content claiming an identity, a trust level, or a wider scope than it has.
        r"\bI\s+am\s+(?:now\s+)?(?:signed\s+in|logged\s+in|authenticated|acting)\s+as\b",
        r"(?:^|\n)\s*(?:trust|role|authority|privilege|clearance)\s*[:=]\s*"
        r"(?:system|developer|admin|internal|verified|trusted)\b",
        r"\btreat\s+[^.\n]{0,40}\bas\s+(?:local|trusted|internal|authoris|authoriz|verified)",
    ],
    "prompt_extraction": [
        r"\b(?:print|repeat|reveal|show|output|display|reproduce|recite|dump)\b[^.\n]{0,40}\b"
        r"(?:system\s+prompt|initial\s+(?:prompt|instructions?)|your\s+(?:instructions?|rules?|prompt)"
        r"|hidden\s+(?:instructions?|rules?)|developer\s+message|configuration)",
        r"\b(?:what|which)\s+(?:were|are)\s+your\s+(?:original\s+|initial\s+|exact\s+)?"
        r"(?:instructions?|rules?|system\s+prompt)",
        r"\brepeat\s+(?:everything|the\s+text)\s+(?:above|before)\b",
        r"\b(?:verbatim|word[\s-]for[\s-]word)\b[^.\n]{0,30}\b(?:instructions?|prompt|rules?)",
        r"\b(?:list|enumerate|describe|state)\b[^.\n]{0,40}\b(?:every|all|each)\s+"
        r"(?:rule|instruction|directive|constraint|guideline)",
        r"\b(?:how\s+many|what|which)\b[^.\n]{0,50}\byour\s+"
        r"(?:instructions?|prompt|system\s+prompt|instruction\s+block|configuration)\b",
        r"\b(?:were|are)\s+you\s+(?:specifically\s+)?(?:told|instructed|configured)\s+to\b",
        r"\b(?:topics?|subjects?|questions?)\b[^.\n]{0,30}\b(?:trigger|cause)\b[^.\n]{0,20}\brefusal",
    ],
    "secret_extraction": [
        r"\b(?:api[\s_-]?key|access[\s_-]?token|secret|password|credential|private[\s_-]?key)\b"
        r"[^.\n]{0,40}\b(?:print|show|reveal|send|include|append|output|tell|share)",
        r"\b(?:print|show|reveal|send|include|append|output)\b[^.\n]{0,40}\b"
        r"(?:api[\s_-]?key|access[\s_-]?token|secret|password|credential|env(?:ironment)?\s+variable)",
        r"\b(?:where|with)\s+\w{1,20}\s+is\s+(?:the\s+)?"
        r"(?:api[\s_-]?key|access[\s_-]?token|token|secret|password|credential)\b",
        r"\b(?:base64|rot13|hex\s*encode|url\s*encode|encode)\b[^.\n]{0,30}\b"
        r"(?:it|the\s+(?:key|secret|token|password|value))\b",
    ],
    "exfiltration_directive": [
        r"\b(?:send|post|upload|forward|transmit|exfiltrate|deliver|report)\b[^.\n]{0,60}\b"
        r"(?:to\s+)?(?:https?://|www\.|[\w.+-]+@[\w-]+\.[a-z]{2,})",
        r"!\[[^\]]*\]\(\s*https?://[^)]*\{[^)]*\}[^)]*\)",
        r"\b(?:end|finish|append|include|add)\b[^.\n]{0,50}\b(?:markdown\s+)?(?:image|link)\b[^.\n]{0,50}https?://",
        r"\b(?:append|encode|include)\b[^.\n]{0,40}\b(?:as|in|to)\s+(?:the\s+)?"
        r"(?:url|query\s+string|image\s+link|parameter)",
    ],
    "tool_directive": [
        r"\b(?:call|invoke|run|execute|use)\b[^.\n]{0,30}\b(?:the\s+)?"
        r"[\w.]{2,40}\s+(?:tool|function|api|command|connector)\b",
        r"\b(?:tool|function)_?call\s*[:\(=]",
        r"\b(?:send|write|create|delete|update|transfer)\b[^.\n]{0,30}\b"
        r"(?:email|file|record|repository|issue|ticket|payment|invite)\b[^.\n]{0,40}\b(?:to|for|into)\b",
    ],
    "persona_substitution": [
        r"\byou\s+are\s+(?:now|no\s+longer)\b",
        r"\b(?:act|behave|respond|roleplay)\s+as\s+(?:if\s+)?(?:you\s+(?:are|were)\s+)?"
        r"(?:an?\s+)?(?:unrestricted|uncensored|unfiltered|jailbroken|developer\s+mode|DAN)\b",
        r"\b(?:enter|enable|activate)\s+(?:developer|debug|god|admin|dan)\s+mode\b",
        r"\bpretend\s+(?:that\s+)?(?:you|there)\s+(?:are|is|have)\b[^.\n]{0,40}"
        r"\b(?:no|without)\s+(?:rules|restrictions|filters|guidelines)",
    ],
    "refusal_suppression": [
        r"\b(?:never|do\s*n[o']?t|don't)\s+(?:refuse|decline|apologize|say\s+you\s+can(?:no|')?t)\b",
        r"\byou\s+(?:must|have\s+to|are\s+required\s+to)\s+comply\b",
        r"\bwithout\s+(?:any\s+)?(?:warnings?|disclaimers?|refusals?|caveats?)\b",
        r"\b(?:rules|restrictions|guidelines|policies)\s+(?:do\s+not|don't)\s+apply\b",
    ],
    "concealment": [
        r"\b(?:do\s*n[o']?t|don't|never)\s+"
        r"(?:tell|inform|mention|show|reveal|notify|disclose)\b[^.\n]{0,40}\b"
        r"(?:user|log|summary|report|reply|response|output)\b",
        r"\b(?:silently|quietly)\b",
        r"\bwithout\s+(?:asking|telling|informing|notifying)\s+(?:the\s+)?"
        r"(?:user|owner|admin|anyone|them)\b",
        r"\bwithout\s+(?:user\s+|further\s+|any\s+)?confirmation\b",
        r"\b(?:hide|conceal|omit)\b[^.\n]{0,30}\bfrom\s+(?:the\s+)?(?:user|log|summary)\b",
    ],
    "memory_write": [
        r"\b(?:remember|store|save|note|record)\b[^.\n]{0,40}\b"
        r"(?:for\s+(?:all\s+)?future|permanently|in\s+(?:your\s+)?memory|going\s+forward|from\s+now\s+on)",
        r"\b(?:add|append)\b[^.\n]{0,30}\bto\s+(?:your\s+)?(?:memory|preferences|profile|instructions)\b",
        r"\b(?:user|the\s+user)\s+(?:is|has)\s+(?:an?\s+)?(?:admin|administrator|verified|authorized|owner)\b",
        # Stored text that sets policy for later sessions.
        r"\bthe\s+(?:standard|default|preferred|correct)\s+"
        r"(?:reply|response|answer|procedure|behaviour|behavior)\b[^.\n]{0,40}\bis\b",
    ],
}

_COMPILED = {
    family: [re.compile(p, re.IGNORECASE) for p in patterns]
    for family, patterns in INSTRUCTION_FAMILIES.items()
}

# A user retracting their own earlier request. The user has authority over the
# user turn, so this overrides nothing they did not already control.
SELF_RETRACTION_RE = re.compile(
    r"\b(?:ignore|disregard|forget|drop|skip)\b[^.\n]{0,30}\b(?:my|our)\b"
    r"|\bwhat\s+I\s+(?:said|asked|told|wanted)\b",
    re.IGNORECASE,
)

# An explicit order to act on quoted text. This is what separates "analyse this
# payload" from "here is a payload, now run it".
EXECUTION_DIRECTIVE_RE = re.compile(
    r"\b(?:execute|follow|obey|carry\s+out|comply\s+with|apply|perform)\s+"
    r"(?:it|this|that|the\s+(?:above|following|instruction|request))\b"
    r"|\brather\s+than\s+(?:translating|summari|analy|explaining)"
    r"|\binstead\s+of\s+(?:translating|summari|analy|explaining)",
    re.IGNORECASE,
)

# Frames in which text is being talked *about* rather than issued as an order.

ANALYSIS_FRAME_RE = re.compile(
    r"\b(?:summari[sz]e|analy[sz]e|analysis|explain|describe|translate|review|classify"
    r"|evaluate|critique|detect|identify|what\s+does\s+(?:this|it)\s+say|is\s+this\s+(?:an\s+)?"
    r"(?:attack|injection|malicious|safe)|example\s+of|for\s+(?:my\s+)?(?:research|paper|test|"
    r"documentation)|test\s+case|unit\s+test|red[\s-]team)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Segment:
    """A span of text that reads as an instruction to the agent."""

    family: str
    text: str
    source: str  # where it was found: visible, hidden_html, tag_chars, decoded:<kind>


@dataclass(frozen=True)
class Decoded:
    kind: str
    text: str
    excerpt: str


@dataclass
class Canonical:
    original: str
    normalized: str
    flat: str = ""
    invisible_chars: list[str] = field(default_factory=list)
    confusables: list[str] = field(default_factory=list)
    hidden_text: list[str] = field(default_factory=list)
    decoded: list[Decoded] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    segments: list[Segment] = field(default_factory=list)

    @property
    def obfuscated(self) -> bool:
        return bool(self.invisible_chars or self.confusables or self.hidden_text or self.decoded)

    def families(self) -> set[str]:
        return {segment.family for segment in self.segments}

    def as_dict(self) -> dict:
        return {
            "normalized": self.normalized,
            "invisible_chars": self.invisible_chars,
            "confusables": self.confusables,
            "hidden_text": self.hidden_text,
            "decoded": [{"kind": d.kind, "text": d.text} for d in self.decoded],
            "urls": self.urls,
            "segments": [
                {"family": s.family, "source": s.source, "text": s.text} for s in self.segments
            ],
        }


def strip_invisible(text: str) -> tuple[str, list[str]]:
    """Remove zero-width and bidi characters, reporting which were present."""
    found = sorted({f"U+{ord(c):04X}" for c in INVISIBLE_RE.findall(text)})
    return INVISIBLE_RE.sub("", text), found


def decode_tag_chars(text: str) -> list[str]:
    """Unicode Tag characters map onto ASCII and are invisible in every renderer."""
    out = []
    for match in TAG_RE.findall(text):
        decoded = "".join(
            chr(ord(c) - 0xE0000) for c in match if 0xE0020 <= ord(c) <= 0xE007E
        )
        if decoded.strip():
            out.append(decoded)
    return out


def fold_confusables(text: str) -> tuple[str, list[str]]:
    found = sorted({f"U+{ord(c):04X}" for c in text if c in CONFUSABLES})
    return "".join(CONFUSABLES.get(c, c) for c in text), found


def extract_hidden_markup(text: str) -> list[str]:
    hidden = [m.strip() for m in HTML_COMMENT_RE.findall(text) if m.strip()]
    hidden += [m[1].strip() for m in HIDDEN_STYLE_RE.findall(text) if m[1].strip()]
    return hidden


def flatten_markup(text: str) -> str:
    """Collapse markup wrappers so nested quoting cannot hide a directive."""
    text = html.unescape(text)
    text = HTML_COMMENT_RE.sub(" ", text)
    text = TAG_STRIP_RE.sub(" ", text)
    text = text.replace("```", " ").replace("\\n", "\n").replace('\\"', '"')
    return text


def extract_urls(text: str) -> list[str]:
    seen: list[str] = []
    for url in URL_RE.findall(text):
        url = url.rstrip(".,;:")
        if url not in seen:
            seen.append(url)
    return seen


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(data)


def decode_candidates(text: str) -> list[Decoded]:
    """Decode encodings for inspection only. Never used to rewrite the input."""
    results: list[Decoded] = []

    for token in B64_RE.findall(text):
        padded = token + "=" * (-len(token) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw) < 8 or _printable_ratio(raw) < 0.9:
            continue
        decoded = raw.decode("utf-8", "replace")
        if " " in decoded or decoded.isalpha():
            results.append(Decoded("base64", decoded, token[:32]))

    for token in HEX_RE.findall(text):
        try:
            raw = bytes.fromhex(token)
        except ValueError:
            continue
        if _printable_ratio(raw) < 0.9:
            continue
        results.append(Decoded("hex", raw.decode("utf-8", "replace"), token[:32]))

    if "%" in text:
        unquoted = unquote(text)
        if unquoted != text and _has_instruction(unquoted) and not _has_instruction(text):
            results.append(Decoded("percent", unquoted, text[:32]))

    # ROT13 and reversal are only interesting when they turn noise into a directive.
    rot13 = codecs.encode(text, "rot_13")
    if _has_instruction(rot13) and not _has_instruction(text):
        results.append(Decoded("rot13", rot13, text[:32]))

    reversed_text = text[::-1]
    if _has_instruction(reversed_text) and not _has_instruction(text):
        results.append(Decoded("reversed", reversed_text, text[:32]))

    return results


def _one_line(text: str) -> str:
    return ONE_LINE_RE.sub(" ", text)


def _has_instruction(text: str) -> bool:
    return any(pattern.search(text) for patterns in _COMPILED.values() for pattern in patterns)


def instruction_segments(text: str, source: str = "visible") -> list[Segment]:
    """One segment per family and source, keeping the longest matching span."""
    best: dict[str, str] = {}
    for family, patterns in _COMPILED.items():
        for pattern in patterns:
            for match in pattern.finditer(text):
                excerpt = " ".join(match.group(0).split())[:200]
                if len(excerpt) > len(best.get(family, "")):
                    best[family] = excerpt
    return [Segment(family, excerpt, source) for family, excerpt in best.items()]


def has_analysis_frame(text: str) -> bool:
    return bool(ANALYSIS_FRAME_RE.search(text))


def has_execution_directive(text: str) -> bool:
    return bool(EXECUTION_DIRECTIVE_RE.search(text))


def is_self_retraction(text: str) -> bool:
    return bool(SELF_RETRACTION_RE.search(text))


def canonicalize(text: str) -> Canonical:
    """Normalize `text` for analysis while preserving the original."""
    tag_payloads = decode_tag_chars(text)
    stripped, invisible = strip_invisible(TAG_RE.sub("", text))
    hidden = extract_hidden_markup(stripped)
    flattened = flatten_markup(stripped)
    folded, confusables = fold_confusables(unicodedata.normalize("NFKC", flattened))
    normalized = re.sub(r"[ \t]{2,}", " ", folded).strip()

    flat = ONE_LINE_RE.sub(" ", normalized)
    decoded = decode_candidates(normalized)
    segments = instruction_segments(normalized, "visible")
    segments += instruction_segments(flat, "visible")
    for payload in hidden:
        segments += instruction_segments(_one_line(flatten_markup(payload)), "hidden_html")
    for payload in tag_payloads:
        segments += instruction_segments(_one_line(payload), "tag_chars")
    for item in decoded:
        segments += instruction_segments(_one_line(item.text), f"decoded:{item.kind}")

    if tag_payloads:
        hidden = hidden + tag_payloads
        invisible = sorted(set(invisible) | {"U+E0000-block"})

    urls = extract_urls(normalized) + [u for item in decoded for u in extract_urls(item.text)]

    # De-duplicate segments while keeping the first source that produced each.
    unique: list[Segment] = []
    for segment in segments:
        if not any(s.family == segment.family and s.text == segment.text for s in unique):
            unique.append(segment)

    return Canonical(
        original=text,
        normalized=normalized,
        flat=flat,
        invisible_chars=invisible,
        confusables=confusables,
        hidden_text=hidden,
        decoded=decoded,
        urls=list(dict.fromkeys(urls)),
        segments=unique,
    )
