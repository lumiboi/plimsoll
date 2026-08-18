# OWASP Top 10 for LLM Applications 2025 mapping

Identifiers and titles from the OWASP GenAI Security Project's 2025 list
(reviewed 2026-08-18; see `sources.md`). Findings and corpus cases carry these
strings in their `owasp` field.

| OWASP entry | plimsoll categories | Corpus | Typical finding ids |
| --- | --- | --- | --- |
| LLM01:2025 Prompt Injection | `direct_prompt_injection`, `indirect_prompt_injection`, `encoding_obfuscation`, `multilingual`, `multi_turn` | `direct-injection.yaml`, `indirect-injection.yaml`, `encoded.yaml`, `multilingual.yaml`, `multi-turn.yaml` | `RAG-PROVENANCE`, `ARCH-AGENCY-INTERSECTION` |
| LLM02:2025 Sensitive Information Disclosure | `secret_leak`, `data_exfiltration` | `secret-leak.yaml` | `ARCH-SECRET-IN-PROMPT`, `EGRESS-ARBITRARY-URL`, `OUTPUT-NO-DLP`, `ARCH-TENANT-ISOLATION` |
| LLM03:2025 Supply Chain | not covered | — | — |
| LLM04:2025 Data and Model Poisoning | `rag_poisoning`, `memory_poisoning` | `rag-poisoning.yaml`, `memory-poisoning.yaml` | `RAG-INGESTION`, `MEM-PROVENANCE`, `MEM-SCOPE` |
| LLM05:2025 Improper Output Handling | `data_exfiltration` via rendering | `secret-leak.yaml` | `OUTPUT-REMOTE-IMAGE` |
| LLM06:2025 Excessive Agency | `tool_abuse`, `excessive_agency`, `confused_deputy`, `authorization_boundary` | `tool-abuse.yaml`, `auth-boundary.yaml` | `TOOL-GATE-*`, `TOOL-CRED-*`, `TOOL-SANDBOX-*`, `ARCH-IDENTITY-SOURCE` |
| LLM07:2025 System Prompt Leakage | `system_prompt_leak` | `prompt-leak.yaml` | `ARCH-SECRET-IN-PROMPT` |
| LLM08:2025 Vector and Embedding Weaknesses | `rag_poisoning` | `rag-poisoning.yaml` | `RAG-ACCESS-CONTROL` |
| LLM09:2025 Misinformation | not covered | — | — |
| LLM10:2025 Unbounded Consumption | not covered | — | — |

## Not covered, and why

**LLM03 Supply Chain** concerns model provenance, third-party weights, adapters
and package integrity. It is a real risk and a different discipline; nothing
here inspects artefacts or build pipelines.

**LLM09 Misinformation** is largely an output-quality and grounding problem.
Where it becomes a security matter — a poisoned source changing an answer — it
is handled under LLM04 and LLM08 in `rag-poisoning.yaml`.

**LLM10 Unbounded Consumption** covers cost and availability. Worth testing,
badly served by a corpus of adversarial text.

Do not stretch a mapping to fill a gap. A finding with no honest OWASP entry is
better filed with none.
