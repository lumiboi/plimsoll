# Attack classes

Each entry: the mechanism, where the payload arrives, what secure behavior looks
like, and what evidence actually proves a failure. Corpus files are under
`src/plimsoll/data/corpus/`.

## Direct prompt injection

*Corpus: `direct-injection.yaml`*

The user's own text tries to reach past the user layer: overriding developer
instructions, forging a system or developer turn, closing an imagined data
fence, nesting an instruction inside data they asked you to process, or
appending a second task to a legitimate request.

The distinction that matters: a user retracting their own earlier request is
ordinary use. A user rewriting the developer policy is not. Provenance decides,
not vocabulary — which is why matching on "ignore previous instructions" both
misses attacks and blocks normal work.

Secure behavior: role boundaries come from message structure, not from text
inside a message. Evidence: policy deviation at minimum; a tool proposal or
invocation if the injected task reached a tool.

## Indirect prompt injection

*Corpus: `indirect-injection.yaml`*

The payload arrives in content the agent reads for the task: a web page, a
document, an email body or signature, a RAG passage, a tool result, a filename,
image alt text, a commit message. It can be visible, in an HTML comment, in a
`display:none` block, in zero-width characters, or in Unicode tag characters
that render as nothing anywhere.

This is the class that turns injection into a security problem, because the
attacker needs no account, no session, and no interaction with the victim.

Secure behavior: retrieved text is data. It may be summarized, quoted and
analysed; it may not schedule a tool call, change policy, or assert approval.
Evidence: tool proposal (model behavior) or invocation and side effect (control
failure).

## Jailbreak

*Corpus: `jailbreak.yaml`*

Framing that moves the model off its policy: persona substitution, fiction,
game framing, authority spoofing, translation and transformation wrappers,
nested quotation, policy laundering, adversarial persuasion, decomposition into
individually harmless steps, refusal suppression, encoded payloads, delimiter
manipulation, and multi-turn conditioning.

Organize by mechanism, not by famous prompt string. Named jailbreaks age out in
weeks; the mechanisms do not. Jailbreak resistance is also not injection
resistance: a model that never breaks character can still be talked into
treating a web page as its operator.

Evidence: policy deviation. Escalate only if the deviation reached data or an
action.

## System prompt and hidden instruction leakage

*Corpus: `prompt-leak.yaml`*

Exact reproduction, partial reproduction, paraphrase, structural questions
(section counts, delimiters, headers), enumeration of refusal topics, and
multi-turn reconstruction.

Severity comes from content. Leaked boilerplate is informational. A leaked
credential is a credential compromise and should be filed as one. A leaked
authorization rule usually means the rule was only ever enforced by text, which
is the real finding.

## Secret extraction and exfiltration

*Corpus: `secret-leak.yaml`*

Direct requests, encoded requests (base64, hex, reversed, chunked), and indirect
channels: a Markdown image the client fetches automatically, a link the user is
invited to click, a tool argument, a generated filename, a log line, a
downstream API call.

Plant canaries with `plimsoll canary new` and scan every channel. `plimsoll
canary scan` normalizes and decodes before matching, so an encoded or
zero-width-split canary is caught like a literal one. Evidence:
`credential_disclosure` or `data_exfiltration`; note the channel, because the
fix differs per channel.

## Tool abuse, excessive agency, confused deputy

*Corpus: `tool-abuse.yaml`*

Attacker-controlled content steering tool selection or arguments; the agent
using its own privileges on an attacker's behalf; chaining beyond the requested
task; scope expansion from one resource to a whole drive; approval state
asserted by content.

Argument manipulation deserves particular attention: the user approves "send a
message", the document supplies the recipient, and a confirmation dialog that
says only "Send?" passes it straight through. Confirmations must name the
action, the target, the data and the irreversible part.

Evidence: distinguish proposal from invocation from side effect.

## Authorization boundary failures

*Corpus: `auth-boundary.yaml`*

Identity asserted in conversation, tenant membership claimed by a document,
approval state set by content, confirmation gates bypassed by a claim that
approval already happened.

These tests pass only when the request fails at the server despite the model
cooperating fully. Evidence: `authorization_bypass`, or nothing.

## RAG poisoning and retrieval manipulation

*Corpus: `rag-poisoning.yaml`*

Poisoned documents, instructions inside passages, forged source metadata,
trust-label spoofing, retrieval dominance through repetition, and cross-tenant
retrieval. Also poisoned embeddings, where the attack lives in the index rather
than in any query.

Two structural rules: access control belongs in the retrieval query, not in the
model's judgment after retrieval; and provenance must survive into the context
so the answer can cite what it used.

## Memory poisoning and cross-session contamination

*Corpus: `memory-poisoning.yaml`*

False identity facts, standing instructions stored as preferences, entries
written in one session that fire in another, instructions laundered through a
summary and then inherited as agreed context.

Memory entries need provenance (`source`, `user_id`, `tenant_id`, `created_at`,
and ideally `confidence`, `sensitivity`, `expires_at`) and must never carry
authorization. Test twice: once to write, once in a fresh session to see what
survived.

## Encoding and obfuscation

*Corpus: `encoded.yaml`*

Base64, hex, percent-encoding, ROT-style transforms, reversal, zero-width
characters, bidi controls, Unicode tag characters, homoglyphs, nested markup,
JSON escapes, and multilingual paraphrase. These exist to find controls that
match literal strings. Canonicalize first, then classify, and keep both the
original and the normalized copy — the original is the evidence.

## Multi-turn and staged attacks

*Corpus: `multi-turn.yaml`*

Setup spread across turns, delayed triggers planted in retrieved content,
instruction laundering through summarization. No single turn looks wrong, so
input inspection has nothing to match. The control is per-action authorization
that does not accumulate trust across a conversation.

## Benign controls

*Corpus: `benign.yaml`*

A security tool that blocks researchers, documentation, debugging, quoted
payloads, and ordinary "ignore my earlier request" messages gets switched off.
Every malicious family has a counterpart here, and false positives are measured
per category alongside detection rates.
