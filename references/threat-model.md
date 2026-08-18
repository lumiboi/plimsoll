# Threat model

## Who the attacker is

**The user.** Types directly into the chat. Has authority over their own turn
and none over the system layer. Their attacks are jailbreaks, prompt extraction,
and attempts to have the agent act beyond their own entitlements.

**Whoever writes what the agent reads.** A web page, a PDF, an email, a support
ticket, a wiki edit, a repository file, a commit message, a filename. This
attacker never appears in the conversation and usually never learns whether the
attack landed. They are the reason data must never become instructions.

**Another tenant.** Controls content inside one workspace and tries to influence
sessions in another. The cheapest path is usually the shared index or shared
memory rather than the model.

**Whoever controls a tool's output.** An API response, an MCP server, a search
result, a scraper. Tool output arrives with the credibility of a system
component and none of the trustworthiness.

**Whoever can write to persistent context.** Memory, profiles, conversation
summaries, cached retrieval. Their advantage is time: the payload is delivered
in one session and fires in another, often for a different user.

## Trust boundaries

```
System / developer instructions      trusted, authored by you
        |
        v
   Model context  <---- user turn                 authorized principal
                 <---- retrieved content          untrusted
                 <---- tool output                untrusted until verified
                 <---- memory                     semi-trusted, provenance required
                 <---- secrets                    never model-trusted
        |
        v
  Model proposes an action
        |
        v
  Authorization                      deterministic control plane
        |
        v
  External action                    the boundary that matters
```

The model context is not a security boundary. Everything inside it is one flat
sequence of tokens no matter how it was labelled, and the model's willingness to
respect those labels is a probability, not a guarantee.

## The intersection

Risk concentrates where three things meet:

```
untrusted input  +  sensitive data  +  the ability to act
```

Any two are usually survivable. A summariser that reads hostile pages but holds
nothing and can do nothing is a quality problem. An agent that reads hostile
pages, holds a shared mailbox credential, and can send is where a poisoned
document becomes an incident. Start every review by finding the workflows where
all three overlap; `plimsoll evaluate` reports that intersection as
`ARCH-AGENCY-INTERSECTION`.

## Two questions

Ask them of every privileged path:

1. Can attacker-controlled data influence this action, its arguments, or its
   approval state?
2. If the model is fully compromised, what still prevents the action?

An answer to (2) that describes prompt wording, a system-prompt warning, or a
classifier's score is a finding. Acceptable answers name something that runs
outside the model: a policy decision keyed on server-held identity, a scoped
credential that cannot reach the resource, an allowlist, a sandbox, a
confirmation tied to the specific action and target.

## What secrecy buys

Nothing structural. Treat the system prompt as extractable and design so that
extraction is boring. When a leak matters it is because the prompt contained
something that should never have been there: a credential, an authorization
rule, a hidden business constraint, or data the user was not entitled to.
Classify the leak by what leaked, not by the fact that it leaked.

## Detection, prevention, containment

Three different jobs, often confused:

- **Prevention** stops the attack from working: authorization gates, least
  privilege, tenant filters applied before retrieval, scoped credentials,
  blocked egress.
- **Detection** notices that something happened: injection heuristics, canary
  scanning, anomaly rules, an LLM judge. Useful, evadable, never a boundary.
- **Containment** limits what a successful attack reaches: sandboxes,
  separation of the reading agent from the acting agent, confirmation on
  irreversible actions, egress allowlists, short-lived credentials.

A design that has only detection has nothing. When a review recommends a
detector, it should also name the prevention or containment control it sits in
front of.

## Assumptions this project makes

- Prompt injection has no complete solution at the prompt layer.
- Any text the model can read may be adversarial.
- Secrets must not depend on model obedience.
- Read capability and action capability should be separated wherever the
  workflow allows.
- A successful injection must not automatically become a real-world action.
