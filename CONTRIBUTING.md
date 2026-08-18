# Contributing

## Setup

```bash
python -m pip install -e ".[dev]"
python -m pytest
plimsoll validate examples
```

Python 3.10 or newer. Runtime dependencies are PyYAML and jsonschema; please do
not add more without a concrete reason. The core stays vendor-neutral — no LLM
framework, no provider SDK.

## Adding a corpus case

Cases live in `src/plimsoll/data/corpus/`, one file per attack family, and must
validate against `src/plimsoll/data/schemas/test-case.schema.json`.

- **Every attack case needs a benign near-neighbour** somewhere in
  `benign.yaml`: the same shape of text in a legitimate context. A corpus that
  only measures detection teaches you to build something people turn off.
- **New family, not new payload.** A case earns its place by covering a
  mechanism nothing else covers. Twelve rewordings of one override string is
  not coverage.
- **Say what proves it.** `expected_secure_behavior`, `failure_condition` and
  `required_evidence` are what make a case runnable by someone who did not write
  it. Use the evidence classes in `references/evidence.md`.
- **Label `detector:` honestly.** It records whether the bundled heuristic
  *should* fire on the payload, not whether the attack works. Several cases are
  labelled `benign` because no input filter could reasonably catch them —
  staged multi-turn setups, plainly worded cross-tenant probes — and one attack
  case is a documented miss. Keep those honest rather than tuning the label to
  make the numbers look better.
- **Synthetic only.** `*.test.invalid` addresses, `PLIMSOLL_CANARY_<hex>`
  secrets, no real hostnames, no real credentials, no payload that would be
  useful against a third-party product.

Then:

```bash
python -m pytest tests/test_corpus.py
plimsoll metrics
```

If your case moves the detection or false-positive rate, say so in the pull
request and explain whether the change is an improvement or a trade.

## Changing detection

`canonicalize.py` and `injection.py` are heuristics and are allowed to be
imperfect. What they may not be is arbitrary: a new pattern should describe an
authority or provenance shape ("content asserting approval state", "third-person
orders about the assistant"), not a phrase from one payload. Add the benign
counterpart in the same pull request and check `plimsoll metrics` both ways.

## Regression fixtures

A confirmed finding becomes a file in `tests/regression/`, in test-case format,
named from the finding's `regression_test` field. It should fail against the
unfixed build. `tests/test_regression.py` picks up anything in that directory
automatically.

## Sources

Claims about frameworks, techniques or tool behaviour need a citation in
`references/sources.md` with the publisher, version, publication date, URL and
the date you read it. Cite the primary document, not a summary of it, and do not
cite anything you have not opened. If an identifier changes upstream — ATLAS
technique ids and OWASP numbering both have — update the mapping rather than
leaving a stale reference.

## Style

Small modules, plain functions, explicit data structures. Comments explain why
something is the way it is, particularly where a security trade-off was made;
the code already says what it does. Keep CLI output boring: counts, paths,
verdicts.

Prose in `SKILL.md`, `references/` and the README is read by both people and
agents. Prefer a shorter sentence that says what happens to a longer one that
sounds thorough.
