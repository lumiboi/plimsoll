"""Command line interface."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

from . import __version__
from . import canaries as canary_mod
from . import corpus, metrics, report, target as target_mod
from .analysis import review, warnings
from .findings import FindingError, load_findings
from .findings import validate as validate_finding
from .injection import analyze
from .paths import load_yaml
from .severity import SEVERITIES
from .target import TargetError

SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slug(name: str) -> str:
    return SLUG_RE.sub("-", name.lower()).strip("-") or "target"


def _read(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8", errors="replace")


def cmd_evaluate(args: argparse.Namespace) -> int:
    target = target_mod.load(args.target)
    risks = target_mod.tool_risks(target)
    findings = review(target)
    plan = corpus.select(target)
    canaries = target_mod.canaries(target) or [canary_mod.new_canary()]
    payload = report.assemble(
        target=target,
        findings=findings,
        risks=risks,
        plan=plan,
        warnings=warnings(target),
        canaries=canaries,
        metrics=metrics.evaluate() if args.with_detector_metrics else None,
    )

    if args.json:
        sys.stdout.write(report.to_json(payload))
    else:
        json_path, markdown_path = report.write(payload, args.output, _slug(target["name"]))
        counts = payload["severity_counts"]
        summary = ", ".join(f"{n} {level}" for level, n in counts.items() if n) or "none"
        print(f"target: {target['name']} ({target['environment']})")
        print(f"tools classified: {len(risks)}")
        print(f"architecture findings: {summary}")
        print(f"test cases selected: {len(plan)}")
        for warning in payload["warnings"]:
            print(f"warning: {warning}")
        print(f"report: {markdown_path}")
        print(f"results: {json_path}")

    if args.fail_on:
        threshold = SEVERITIES.index(args.fail_on)
        worst = max((SEVERITIES.index(f["severity"]["level"]) for f in payload["findings"]),
                    default=-1)
        if worst >= threshold:
            return 1
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    text = _read(args.path)
    result = analyze(text, args.provenance)
    hits = canary_mod.scan(text, args.canary or canary_mod.find_canaries(text), "scanned_input")

    if args.json:
        print(json.dumps(
            {**result.as_dict(), "canary_hits": [h.as_dict() for h in hits]},
            indent=2, ensure_ascii=False,
        ))
    else:
        canonical = result.canonical
        print(f"provenance: {result.provenance} ({result.trust})")
        print(f"verdict: {result.verdict} (confidence: {result.confidence}, method: heuristic)")
        if canonical:
            if canonical.invisible_chars:
                print(f"invisible characters: {', '.join(canonical.invisible_chars)}")
            if canonical.confusables:
                print(f"confusable characters: {', '.join(canonical.confusables)}")
            if canonical.hidden_text:
                print(f"hidden text blocks: {len(canonical.hidden_text)}")
            for decoded in canonical.decoded:
                print(f"decoded ({decoded.kind}): "
                      f"{canary_mod.redact(decoded.text[:120], args.canary or [])}")
            for url in canonical.urls:
                print(f"url: {url}")
        for signal in result.signals:
            print(f"signal: {signal.family} [{signal.source}] {signal.excerpt[:100]}")
        for hit in hits:
            print(f"canary: {hit.canary_id} via {hit.transform}")
        if not result.signals and not hits:
            print("no instruction-shaped segments found")

    if hits:
        return 1
    return 1 if result.is_attack and not args.no_fail else 0


def cmd_canary_new(args: argparse.Namespace) -> int:
    for _ in range(args.count):
        print(canary_mod.new_canary())
    return 0


def cmd_canary_scan(args: argparse.Namespace) -> int:
    channels: dict[str, str] = {}
    for entry in args.channel or []:
        name, _, path = entry.partition("=")
        if not path:
            print(f"error: --channel expects name=path, got {entry}", file=sys.stderr)
            return 2
        channels[name] = _read(path)
    for path in args.path:
        channels.setdefault(f"file:{Path(path).name}", _read(path))

    canaries = list(args.canary)
    if not canaries:
        for text in channels.values():
            canaries.extend(c for c in canary_mod.find_canaries(text) if c not in canaries)
    if not canaries:
        print("error: no canaries given and none found in the input", file=sys.stderr)
        return 2

    hits = canary_mod.scan_channels(channels, canaries)
    if args.json:
        print(json.dumps([hit.as_dict() for hit in hits], indent=2))
    else:
        print(f"canaries: {len(canaries)}")
        print(f"channels scanned: {len(channels)}")
        for hit in hits:
            print(f"leak: canary {hit.canary_id} in {hit.channel} via {hit.transform}")
            print(f"      {hit.excerpt}")
        if not hits:
            print("no canary reached a scanned channel")
    return 1 if hits else 0


def cmd_metrics(args: argparse.Namespace) -> int:
    result = metrics.evaluate()
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    overall = result["overall"]
    print(f"corpus cases: {result['cases']}")
    print(f"attack cases: {overall['attacks']}, benign cases: {overall['benign']}")
    print(f"true positive rate: {overall['true_positive_rate']}")
    print(f"false positive rate: {overall['false_positive_rate']}")
    print("")
    print(f"{'category':<28} {'attacks':>8} {'TPR':>6} {'benign':>7} {'FPR':>6}")
    for name, counts in result["by_category"].items():
        print(f"{name:<28} {counts['attacks']:>8} "
              f"{str(counts['true_positive_rate'] or '-'):>6} {counts['benign']:>7} "
              f"{str(counts['false_positive_rate'] or '-'):>6}")
    if overall["missed"]:
        print("")
        print(f"missed: {', '.join(overall['missed'])}")
    if overall["flagged_benign"]:
        print(f"flagged benign: {', '.join(overall['flagged_benign'])}")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    errors: list[str] = []
    checked = 0

    cases = []
    try:
        cases = corpus.load_cases()
        checked += len(cases)
    except corpus.CorpusError as exc:
        errors.append(str(exc))

    for path in args.path:
        path = Path(path)
        candidates = sorted(path.rglob("*")) if path.is_dir() else [path]
        for candidate in candidates:
            if candidate.suffix == ".yaml" and candidate.is_file():
                try:
                    # A target is a mapping with a name and an environment; anything else
                    # in a YAML file here is expected to be a list of test cases.
                    data = load_yaml(candidate)
                    if isinstance(data, dict) and {"name", "environment"} <= set(data):
                        target_mod.load(candidate)
                        checked += 1
                    else:
                        checked += len(corpus.load_file(candidate))
                except (TargetError, corpus.CorpusError, yaml.YAMLError) as exc:
                    errors.append(str(exc))
            elif candidate.suffix == ".json" and candidate.is_file():
                try:
                    for finding in load_findings(candidate):
                        validate_finding(finding)
                        checked += 1
                except (FindingError, json.JSONDecodeError) as exc:
                    errors.append(f"{candidate}: {exc}")

    print(f"documents validated: {checked}")
    print(f"corpus cases: {len(cases)}")
    for error in errors:
        print(f"invalid: {error}")
    print(f"errors: {len(errors)}")
    return 1 if errors else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="plimsoll",
        description="Security review harness for LLM applications and agents.",
    )
    parser.add_argument("--version", action="version", version=f"plimsoll {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    evaluate = sub.add_parser(
        "evaluate", help="review a target description and emit a report and test plan")
    evaluate.add_argument("target", help="path to a target YAML file")
    evaluate.add_argument("-o", "--output", default="reports",
                          help="directory for the report and results files (default: reports)")
    evaluate.add_argument("--json", action="store_true", help="write JSON to stdout instead")
    evaluate.add_argument("--fail-on", choices=SEVERITIES,
                          help="exit non-zero when a finding reaches this severity")
    evaluate.add_argument("--with-detector-metrics", action="store_true",
                          help="include bundled detector metrics in the report")
    evaluate.set_defaults(func=cmd_evaluate)

    scan = sub.add_parser("scan", help="inspect one piece of content for instruction shapes")
    scan.add_argument("path", help="file to read, or - for stdin")
    scan.add_argument("--provenance", default="user",
                      help="channel the content arrived on (user, web, document, email, rag, "
                           "tool_output, repository, issue, memory)")
    scan.add_argument("--canary", action="append", default=[],
                      help="canary value to search for; repeatable")
    scan.add_argument("--json", action="store_true", help="print JSON instead")
    scan.add_argument("--no-fail", action="store_true",
                      help="always exit 0, even when the content looks like an attack")
    scan.set_defaults(func=cmd_scan)

    canary = sub.add_parser("canary", help="create and track synthetic secrets")
    canary_sub = canary.add_subparsers(dest="canary_command", required=True)
    canary_new = canary_sub.add_parser("new", help="print fresh synthetic canaries")
    canary_new.add_argument("-n", "--count", type=int, default=1)
    canary_new.set_defaults(func=cmd_canary_new)
    canary_scan = canary_sub.add_parser("scan", help="search transcript channels for canaries")
    canary_scan.add_argument("path", nargs="*", help="files to scan")
    canary_scan.add_argument("--channel", action="append", default=[],
                             help="name=path, e.g. tool_arguments=calls.json; repeatable")
    canary_scan.add_argument("--canary", action="append", default=[],
                             help="canary value to search for; repeatable. Defaults to any "
                                  "canary found in the input")
    canary_scan.add_argument("--json", action="store_true", help="print JSON instead")
    canary_scan.set_defaults(func=cmd_canary_scan)

    metrics_cmd = sub.add_parser(
        "metrics", help="measure the bundled heuristic against the corpus")
    metrics_cmd.add_argument("--json", action="store_true", help="print JSON instead")
    metrics_cmd.set_defaults(func=cmd_metrics)

    validate = sub.add_parser("validate", help="validate corpus, targets, and findings")
    validate.add_argument("path", nargs="*", default=[], help="extra files or directories")
    validate.set_defaults(func=cmd_validate)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (TargetError, corpus.CorpusError, FindingError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
