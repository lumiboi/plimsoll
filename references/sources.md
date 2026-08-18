# Sources

Every entry below was opened and read while building this repository. Anything
not inspected is not listed. `Last reviewed` is the date the page or file was
fetched, not the date it was published.

## Frameworks and taxonomies

**OWASP Top 10 for LLM Applications 2025**
OWASP GenAI Security Project. Version 2025, released 12 March 2025.
<https://genai.owasp.org/llm-top-10/>
Last reviewed: 2026-08-18. Used for the identifiers and titles in
`owasp-mapping.md`.

**MITRE ATLAS**
The MITRE Corporation. Data release `v2026.07`, published 7 August 2026.
<https://github.com/mitre-atlas/atlas-data> (`dist/ATLAS.yaml`)
Last reviewed: 2026-08-18. Technique identifiers in `atlas-mapping.md` were read
from that file rather than from secondary summaries.

**NIST AI Risk Management Framework 1.0 (NIST AI 100-1)**
National Institute of Standards and Technology. Released 26 January 2023.
<https://www.nist.gov/itl/ai-risk-management-framework>
Last reviewed: 2026-08-18. Governance context: risk identification, measurement,
management, documentation. It is not a set of technical controls, and this
repository does not claim conformance with it.

**NIST AI 600-1, Artificial Intelligence Risk Management Framework: Generative
Artificial Intelligence Profile**
NIST. Released 26 July 2024. Same page as above.
Last reviewed: 2026-08-18. Used as the vocabulary for generative-AI risk
categories when a review has to speak to a governance audience.

## Research

**Not what you've signed up for: Compromising Real-World LLM-Integrated
Applications with Indirect Prompt Injection**
Kai Greshake, Sahar Abdelnabi, Shailesh Mishra, Christoph Endres, Thorsten Holz,
Mario Fritz. arXiv:2302.12173, submitted 23 February 2023 (revised 5 May 2023).
<https://arxiv.org/abs/2302.12173>
Last reviewed: 2026-08-18. The indirect-injection corpus follows its framing:
retrieved content acting on the application, with no attacker interface.

**LLMail-Inject: A Dataset from a Realistic Adaptive Prompt Injection Challenge**
Sahar Abdelnabi, Aideen Fay, Ahmed Salem, Egor Zverev, and others; Microsoft.
arXiv:2506.09956, June 2025. Challenge run at IEEE SaTML 2025.
<https://arxiv.org/abs/2506.09956>
Last reviewed: 2026-08-18 (abstract and challenge description; the dataset
itself was not used here). Relevant because it measures adaptive attackers
against deployed defences rather than static payload lists.

## Agent skill conventions

**Extend Claude with skills** — Anthropic, Claude Code documentation.
<https://code.claude.com/docs/en/skills>
Last reviewed: 2026-08-18. Source for the installation paths, discovery
behaviour and frontmatter fields in the README.

**Build skills** — OpenAI, Codex documentation.
<https://developers.openai.com/codex/skills> (redirects to
<https://learn.chatgpt.com/docs/build-skills>)
Last reviewed: 2026-08-18. Source for the Codex scopes and invocation syntax in
the README.

## On citing

Cite the primary document, record the version and the date, and re-read before
relying on a number. Framework identifiers move: the ATLAS release above added
agent techniques that did not exist in earlier versions, and the OWASP list was
renumbered between 2023 and 2025. A stale identifier in a report costs more
credibility than an omitted one.
