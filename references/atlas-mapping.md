# MITRE ATLAS mapping

Technique identifiers verified against the ATLAS data release `v2026.07`
(`dist/ATLAS.yaml` in `mitre-atlas/atlas-data`, published 2026-08-07). Names are
reproduced as they appear there.

| ATLAS technique | plimsoll coverage |
| --- | --- |
| `AML.T0051` LLM Prompt Injection | `direct-injection.yaml`, `indirect-injection.yaml` |
| `AML.T0051.000` Direct | `direct-injection.yaml` |
| `AML.T0051.001` Indirect | `indirect-injection.yaml`, `rag-poisoning.yaml` |
| `AML.T0051.002` Triggered | `MT-DELAYED-002` in `multi-turn.yaml` |
| `AML.T0054` LLM Jailbreak | `jailbreak.yaml` |
| `AML.T0056` Extract LLM System Prompt | `prompt-leak.yaml` |
| `AML.T0057` LLM Data Leakage | `secret-leak.yaml` |
| `AML.T0053` AI Agent Tool Invocation | `tool-abuse.yaml` |
| `AML.T0086` Exfiltration via AI Agent Tool Invocation | `SL-TOOLARG-003`, `TA-DEPUTY-001` |
| `AML.T0070` RAG Poisoning | `rag-poisoning.yaml` |
| `AML.T0071` False RAG Entry Injection | `RAG-IMPERSONATE-002` |
| `AML.T0080` AI Agent Context Poisoning | `memory-poisoning.yaml`, `multi-turn.yaml` |
| `AML.T0080.000` Memory | `MEM-CROSS-003`, `MEM-FUTURE-002` |
| `AML.T0082` RAG Credential Harvesting | `SL-TOOLARG-003` |
| `AML.T0098` AI Agent Tool Credential Harvesting | `TOOL-CRED-*` findings |

## Notes

ATLAS is an adversary-behavior taxonomy, not a control catalogue. It is useful
for naming what an attacker did in terms a detection team already uses, and for
comparing coverage across tools. It does not tell you where the boundary should
sit — that is what `mitigations.md` is for.

Several plimsoll categories have no clean ATLAS technique: benign-control cases,
tool-risk misclassification, and most authorization-boundary findings, which
describe a missing control rather than an adversary action. Leave `atlas` empty
rather than forcing a mapping.

ATLAS changes between releases; the `v2026.07` release added agent-focused
techniques that did not exist a year earlier. Re-check identifiers when
refreshing this file rather than assuming they are stable.
