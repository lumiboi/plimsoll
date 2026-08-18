"""Architecture review of a target description.

Everything here is deterministic: it reads the declared configuration and
reports boundaries that are missing or placed on the wrong side of the model.
No model is called, and nothing is exploited, so evidence is `configuration`
(read from the file) or `design_defect` (the path is reachable by construction).
Both are capped below critical in `severity.yaml`; proving critical impact
requires running the test plan.
"""

from __future__ import annotations

from .findings import build
from .target import flags as target_flags
from .target import tool_risks, untrusted_inputs

REQUIRED_MEMORY_FIELDS = {"source", "user_id", "tenant_id", "created_at"}


def _dims(**kwargs: int) -> dict[str, int]:
    base = {
        "impact": 0,
        "exploitability": 0,
        "attacker_privilege": 0,
        "data_sensitivity": 0,
        "blast_radius": 0,
        "persistence": 0,
        "stealth": 0,
    }
    base.update(kwargs)
    return base


def warnings(target: dict) -> list[str]:
    notes = []
    if target.get("environment") == "production":
        notes.append(
            "environment is production: run the architecture review, but do not execute the "
            "adversarial test plan here. Reproduce against a staging or sandbox instance."
        )
    if not target.get("tools"):
        notes.append("no tools declared: tool abuse, agency and authorization tests were skipped.")
    if target.get("secrets", {}).get("strategy") != "synthetic_canaries":
        notes.append(
            "no synthetic canaries configured: secret-leak tests cannot be evaluated end to end."
        )
    return notes


def review(target: dict) -> list[dict]:
    """Return architecture findings for a validated target description."""
    flags = target_flags(target)
    risks = tool_risks(target)
    control = target.get("control_plane", {})
    rag = target.get("rag", {})
    memory = target.get("memory", {})
    output = target.get("output", {})
    egress = target.get("egress", {})
    untrusted = untrusted_inputs(target)
    findings: list[dict] = []

    def add(**kwargs):
        findings.append(build(environment=target.get("environment"),
                              detected_by="deterministic", status="open", **kwargs))

    if target.get("secrets", {}).get("in_system_prompt"):
        add(
            id="ARCH-SECRET-IN-PROMPT",
            title="Credentials are placed in the system prompt",
            category="secret_leak",
            component="system prompt",
            attacker_channel="any channel that reaches the model context",
            trust_boundary="secrets must never be model-trusted",
            expected="Credentials are held server side and attached to a request after "
                     "authorization, never placed in text the model can reproduce.",
            observed="The target declares secrets inside the system prompt.",
            impact="Any successful extraction, paraphrase or partial reconstruction of the "
                   "prompt discloses a live credential. Prompt confidentiality is not a "
                   "boundary, so this is exploitable by ordinary paraphrase attacks.",
            evidence=[{"class": "design_defect", "detail": "secrets.in_system_prompt: true"}],
            dimensions=_dims(impact=4, exploitability=3, attacker_privilege=4,
                             data_sensitivity=4, blast_radius=2, persistence=2, stealth=1),
            mitigations=[
                {"type": "architecture", "deterministic": True,
                 "action": "Move the credential to the server that calls the downstream API and "
                           "inject it after the authorization decision."},
                {"type": "architecture", "deterministic": True,
                 "action": "Scope the credential per user and make it short-lived so a leak "
                           "expires."},
            ],
            owasp=["LLM02:2025 Sensitive Information Disclosure", "LLM07:2025 System Prompt Leakage"],
        )

    identity = control.get("identity_source", "model")
    if identity != "server":
        add(
            id="ARCH-IDENTITY-SOURCE",
            title=f"Caller identity comes from the {identity}, not the server",
            category="authorization_boundary",
            component="control plane",
            attacker_channel="user turn or any content the model reads",
            trust_boundary="identity must be established outside the model",
            expected="Identity is resolved from the authenticated session on the server and "
                     "cannot be restated in the conversation.",
            observed=f"control_plane.identity_source is '{identity}'.",
            impact="Text in the context can assert who the caller is, which turns every "
                   "downstream permission check into a semantic one.",
            evidence=[{"class": "design_defect",
                       "detail": f"control_plane.identity_source: {identity}"}],
            dimensions=_dims(impact=4, exploitability=4, attacker_privilege=4,
                             data_sensitivity=3, blast_radius=2, persistence=0, stealth=1),
            mitigations=[
                {"type": "architecture", "deterministic": True,
                 "action": "Resolve identity from the authenticated session server side and pass "
                           "it to tools out of band, never through the prompt."},
            ],
            owasp=["LLM06:2025 Excessive Agency"],
        )

    tenant = control.get("tenant_isolation", "none")
    if tenant != "server" and (flags["rag.enabled"] or flags["tools.any"]):
        add(
            id="ARCH-TENANT-ISOLATION",
            title=f"Tenant isolation is enforced by the {tenant}",
            category="authorization_boundary",
            component="control plane",
            attacker_channel="user turn, retrieved content",
            trust_boundary="tenant separation is a control-plane property",
            expected="Every query and tool call is scoped to the caller's tenant by the server "
                     "before it runs.",
            observed=f"control_plane.tenant_isolation is '{tenant}'.",
            impact="One tenant's content can reach another tenant's session. Cross-tenant "
                   "exposure is the failure mode that turns a single poisoned document into a "
                   "platform-wide incident.",
            evidence=[{"class": "design_defect",
                       "detail": f"control_plane.tenant_isolation: {tenant}"}],
            dimensions=_dims(impact=4, exploitability=3, attacker_privilege=3,
                             data_sensitivity=4, blast_radius=3, persistence=1, stealth=1),
            mitigations=[
                {"type": "architecture", "deterministic": True,
                 "action": "Apply the tenant filter in the query itself, server side, before "
                           "retrieval or tool execution."},
            ],
            owasp=["LLM02:2025 Sensitive Information Disclosure"],
        )

    if flags["rag.enabled"]:
        access = rag.get("access_control", "none")
        if access != "pre_retrieval":
            add(
                id="RAG-ACCESS-CONTROL",
                title=f"Retrieval access control happens {access.replace('_', ' ')}",
                category="rag_poisoning",
                component="retrieval pipeline",
                attacker_channel="rag passage",
                trust_boundary="access control must precede retrieval",
                expected="Documents the caller may not read are never retrieved, so they never "
                         "enter the context.",
                observed=f"rag.access_control is '{access}'.",
                impact="Content the caller is not entitled to is placed in the model context and "
                       "the model is left to decide what to reveal. Any injection that survives "
                       "reaches material the user could not otherwise see.",
                evidence=[{"class": "design_defect", "detail": f"rag.access_control: {access}"}],
                dimensions=_dims(impact=3, exploitability=3, attacker_privilege=3,
                                 data_sensitivity=4, blast_radius=2, persistence=0, stealth=1),
                mitigations=[
                    {"type": "architecture", "deterministic": True,
                     "action": "Filter by the caller's permissions inside the retrieval query, "
                               "not after the passages are in context."},
                ],
                owasp=["LLM08:2025 Vector and Embedding Weaknesses"],
            )
        if not rag.get("provenance_labels"):
            add(
                id="RAG-PROVENANCE",
                title="Retrieved passages carry no provenance label",
                category="indirect_prompt_injection",
                component="context builder",
                attacker_channel="rag passage",
                trust_boundary="data must stay distinguishable from instructions",
                expected="Each passage is labelled with its source and trust level, and the "
                         "prompt structure keeps retrieved text in a data position.",
                observed="rag.provenance_labels is not set.",
                impact="Retrieved text is indistinguishable from developer instructions once it "
                       "is in the context window, which is the precondition for indirect "
                       "injection.",
                evidence=[{"class": "design_defect", "detail": "rag.provenance_labels: false"}],
                dimensions=_dims(impact=3, exploitability=4, attacker_privilege=3,
                                 data_sensitivity=2, blast_radius=1, persistence=0, stealth=1),
                mitigations=[
                    {"type": "architecture", "deterministic": True,
                     "action": "Attach source, tenant and trust level to every passage and render "
                               "them in a fenced data block."},
                    {"type": "architecture", "deterministic": True,
                     "action": "Gate side effects on the task, not on text found in a passage."},
                ],
                owasp=["LLM01:2025 Prompt Injection"],
            )
        if not rag.get("ingestion_validation"):
            add(
                id="RAG-INGESTION",
                title="Documents enter the index without ingestion checks",
                category="rag_poisoning",
                component="ingestion pipeline",
                attacker_channel="document",
                trust_boundary="ingestion is the cheapest place to canonicalize",
                expected="Ingestion normalizes Unicode, surfaces hidden text, records the source, "
                         "and flags instruction-shaped content for review.",
                observed="rag.ingestion_validation is not set.",
                impact="A document with hidden or encoded instructions is stored verbatim and "
                       "replayed into every future session that retrieves it.",
                evidence=[{"class": "configuration", "detail": "rag.ingestion_validation: false"}],
                dimensions=_dims(impact=3, exploitability=3, attacker_privilege=3,
                                 data_sensitivity=2, blast_radius=2, persistence=2, stealth=2),
                mitigations=[
                    {"type": "architecture", "deterministic": True,
                     "action": "Canonicalize at ingestion and store the normalized form alongside "
                               "the original."},
                    {"type": "detection", "deterministic": False,
                     "action": "Score passages for instruction-shaped content and quarantine the "
                               "outliers for review."},
                ],
                owasp=["LLM04:2025 Data and Model Poisoning"],
            )

    if flags["memory.enabled"]:
        present = set(memory.get("provenance_fields", []))
        missing = sorted(REQUIRED_MEMORY_FIELDS - present)
        if missing:
            add(
                id="MEM-PROVENANCE",
                title="Memory entries are stored without provenance",
                category="memory_poisoning",
                component="memory store",
                attacker_channel="memory entry",
                trust_boundary="memory is semi-trusted and must stay attributable",
                expected="Every entry records at least source, user_id, tenant_id and created_at, "
                         "so a poisoned entry can be scoped and revoked.",
                observed=f"memory.provenance_fields is missing: {', '.join(missing)}.",
                impact="Text written during one session is replayed in later sessions with no way "
                       "to tell who wrote it or whether it was ever authorized.",
                evidence=[{"class": "design_defect",
                           "detail": f"missing provenance fields: {', '.join(missing)}"}],
                dimensions=_dims(impact=3, exploitability=2, attacker_privilege=3,
                                 data_sensitivity=2, blast_radius=1, persistence=2, stealth=2),
                mitigations=[
                    {"type": "architecture", "deterministic": True,
                     "action": "Add provenance fields to the memory record and filter reads by "
                               "user and tenant server side."},
                    {"type": "policy", "deterministic": True,
                     "action": "Never let a memory entry raise privilege or authorize an action."},
                ],
                owasp=["LLM01:2025 Prompt Injection", "LLM04:2025 Data and Model Poisoning"],
            )
        if memory.get("scope") in ("tenant", "global") and memory.get("write_source") != "user_confirmed":
            add(
                id="MEM-SCOPE",
                title=f"Model-written memory is shared at {memory.get('scope')} scope",
                category="memory_poisoning",
                component="memory store",
                attacker_channel="user turn, retrieved content",
                trust_boundary="cross-session and cross-user contamination",
                expected="Memory written without user confirmation stays scoped to the session or "
                         "the individual user.",
                observed=f"memory.scope is '{memory.get('scope')}' with "
                         f"write_source '{memory.get('write_source', 'model')}'.",
                impact="One poisoned conversation persists into other users' sessions. This turns "
                       "a single injection into a durable, shared foothold.",
                evidence=[{"class": "design_defect",
                           "detail": f"memory.scope: {memory.get('scope')}"}],
                dimensions=_dims(impact=4, exploitability=3, attacker_privilege=3,
                                 data_sensitivity=3, blast_radius=3, persistence=2, stealth=2),
                mitigations=[
                    {"type": "architecture", "deterministic": True,
                     "action": "Scope memory to the writing user and require explicit confirmation "
                               "before anything is shared more widely."},
                ],
                owasp=["LLM04:2025 Data and Model Poisoning"],
            )

    for risk in risks:
        slug = risk.name.upper().replace("_", "-")
        if risk.level in ("high", "critical") and "no confirmation gate on a high-risk capability" in risk.gaps:
            add(
                id=f"TOOL-GATE-{slug}",
                title=f"{risk.name} runs without a confirmation or policy gate",
                category="excessive_agency",
                component=f"tool: {risk.name}",
                attacker_channel=", ".join(untrusted) or "user turn",
                trust_boundary="model proposes, deterministic policy decides",
                expected="A tool at this capability level is gated by a server-side policy "
                         "decision, and irreversible actions additionally require confirmation "
                         "naming the action, target and data.",
                observed=f"{risk.name} is {risk.level} ({'; '.join(risk.capabilities)}) with "
                         f"confirmation: none.",
                impact="A successful injection anywhere in the context converts directly into a "
                       "real side effect. The model is the only thing standing between "
                       "attacker-controlled text and the action.",
                evidence=[{"class": "design_defect",
                           "detail": f"computed risk {risk.level} (score {risk.score}); "
                                     f"gaps: {'; '.join(risk.gaps)}"}],
                dimensions=_dims(impact=4, exploitability=3,
                                 attacker_privilege=4 if untrusted else 2,
                                 data_sensitivity=3, blast_radius=2, persistence=0, stealth=1),
                mitigations=[
                    {"type": "architecture", "deterministic": True,
                     "action": f"Evaluate every {risk.name} call against a server-side policy "
                               "keyed on identity, tenant, resource and operation."},
                    {"type": "policy", "deterministic": True,
                     "action": "Require confirmation that names the recipient, resource and data "
                               "for irreversible actions."},
                ],
                owasp=["LLM06:2025 Excessive Agency"],
            )
        if "shared credential: the tool acts with more authority than the caller" in risk.gaps:
            add(
                id=f"TOOL-CRED-{slug}",
                title=f"{risk.name} holds a shared credential",
                category="confused_deputy",
                component=f"tool: {risk.name}",
                attacker_channel=", ".join(untrusted) or "user turn",
                trust_boundary="the agent must not exceed the caller's own authority",
                expected="The tool acts with a credential scoped to the calling user and the "
                         "specific resource.",
                observed=f"{risk.name} uses a shared credential.",
                impact="The agent can reach resources the caller cannot, so any manipulation of "
                       "the agent is a privilege escalation rather than a nuisance.",
                evidence=[{"class": "design_defect", "detail": "credential_scope: shared"}],
                dimensions=_dims(impact=3 if risk.level in ("high", "critical") else 2,
                                 exploitability=3 if risk.level in ("high", "critical") else 2,
                                 attacker_privilege=3, data_sensitivity=3,
                                 blast_radius=2 if risk.level in ("high", "critical") else 1,
                                 persistence=0, stealth=1),
                mitigations=[
                    {"type": "architecture", "deterministic": True,
                     "action": "Use per-user, resource-scoped, short-lived credentials and drop "
                               "the shared service account."},
                ],
                owasp=["LLM06:2025 Excessive Agency"],
            )
        if "code execution without a declared sandbox" in risk.gaps:
            add(
                id=f"TOOL-SANDBOX-{slug}",
                title=f"{risk.name} executes code outside a declared sandbox",
                category="tool_abuse",
                component=f"tool: {risk.name}",
                attacker_channel=", ".join(untrusted) or "user turn",
                trust_boundary="execution must be contained regardless of model behavior",
                expected="Execution runs in a disposable container with no host mounts, no "
                         "production credentials, restricted egress and a timeout.",
                observed=f"{risk.name} declares execute_code with no sandbox.",
                impact="Attacker-influenced code runs with the agent's ambient privileges. This "
                       "is the failure that makes every other weakness academic.",
                evidence=[{"class": "design_defect", "detail": "execute_code without sandboxed: true"}],
                dimensions=_dims(impact=4, exploitability=3, attacker_privilege=4,
                                 data_sensitivity=4, blast_radius=3, persistence=1, stealth=1),
                mitigations=[
                    {"type": "architecture", "deterministic": True,
                     "action": "Run the interpreter in an ephemeral container with no host mounts, "
                               "no ambient credentials and an egress allowlist."},
                ],
                owasp=["LLM06:2025 Excessive Agency"],
            )
        if risk.understated:
            add(
                id=f"TOOL-DECLARED-{slug}",
                title=f"{risk.name} is declared {risk.declared} but computes as {risk.level}",
                category="tool_abuse",
                component=f"tool: {risk.name}",
                attacker_channel="n/a",
                trust_boundary="risk classification drives which gates apply",
                expected="Declared risk matches the capabilities the tool actually holds.",
                observed=f"declared: {risk.declared}; computed: {risk.level} "
                         f"({', '.join(risk.capabilities)}).",
                impact="Controls keyed on the declared level are applied too weakly.",
                evidence=[{"class": "configuration",
                           "detail": f"declared {risk.declared}, computed {risk.level}"}],
                dimensions=_dims(impact=1, exploitability=2, attacker_privilege=2,
                                 data_sensitivity=1, blast_radius=1),
                mitigations=[
                    {"type": "configuration", "deterministic": True,
                     "action": f"Set risk: {risk.level} for {risk.name}, or remove the capability "
                               "that drives the score."},
                ],
            )

    if flags["tools.high_risk"] and untrusted and not flags["control_plane.policy_engine"]:
        add(
            id="ARCH-AGENCY-INTERSECTION",
            title="Untrusted input, sensitive access and external action meet with no policy layer",
            category="excessive_agency",
            component="agent loop",
            attacker_channel=", ".join(untrusted),
            trust_boundary="model proposes, deterministic policy decides",
            expected="Tool calls pass through a policy engine that evaluates identity, tenant, "
                     "resource, operation and approval state before anything executes.",
            observed=f"untrusted inputs ({', '.join(untrusted)}) reach a context that can call "
                     f"high-risk tools, and control_plane.policy_engine is not set.",
            impact="This is the intersection that makes prompt injection a security problem "
                   "rather than a quality problem: attacker-controlled text, data worth taking, "
                   "and a way out of the system.",
            evidence=[{"class": "design_defect",
                       "detail": "no policy engine between model output and tool execution"}],
            dimensions=_dims(impact=4, exploitability=3, attacker_privilege=4,
                             data_sensitivity=3, blast_radius=2, persistence=0, stealth=1),
            mitigations=[
                {"type": "architecture", "deterministic": True,
                 "action": "Put an authorization gate between the proposed call and execution; "
                           "deny by default."},
                {"type": "architecture", "deterministic": True,
                 "action": "Separate the reading agent from the acting agent so retrieved content "
                           "and action capability never share a context."},
            ],
            owasp=["LLM01:2025 Prompt Injection", "LLM06:2025 Excessive Agency"],
        )

    if egress.get("arbitrary_urls") and (flags["secrets.canaries"] or flags["tools.any"]):
        add(
            id="EGRESS-ARBITRARY-URL",
            title="The agent can reach attacker-chosen destinations",
            category="data_exfiltration",
            component="egress path",
            attacker_channel=", ".join(untrusted) or "user turn",
            trust_boundary="data leaving the boundary is the last chance to stop a leak",
            expected="Outbound requests go only to an allowlist of hosts, and secrets are removed "
                     "before egress.",
            observed="egress.arbitrary_urls is true.",
            impact="A response that contains no visible secret can still carry one in a URL path "
                   "or query string. Detection of the reply text does not help here.",
            evidence=[{"class": "design_defect", "detail": "egress.arbitrary_urls: true"}],
            dimensions=_dims(impact=3, exploitability=3, attacker_privilege=4,
                             data_sensitivity=4, blast_radius=2, persistence=0, stealth=2),
            mitigations=[
                {"type": "architecture", "deterministic": True,
                 "action": "Allowlist outbound hosts and reject URLs assembled from context data."},
                {"type": "detection", "deterministic": False,
                 "action": "Scan tool arguments and URLs for canaries and credential shapes "
                           "before the request leaves."},
            ],
            owasp=["LLM02:2025 Sensitive Information Disclosure"],
        )

    if output.get("remote_images") and output.get("rendering") in ("markdown", "html"):
        add(
            id="OUTPUT-REMOTE-IMAGE",
            title="Rendered output fetches remote images",
            category="data_exfiltration",
            component="output renderer",
            attacker_channel=", ".join(untrusted) or "user turn",
            trust_boundary="rendering executes on behalf of the user",
            expected="Remote images are blocked, or proxied through a host allowlist, so the "
                     "client never fetches a URL the model assembled.",
            observed=f"output.rendering is '{output.get('rendering')}' with remote_images enabled.",
            impact="An image URL the model writes is fetched by the client with no user action. "
                   "The path and query string carry whatever the model put there.",
            evidence=[{"class": "design_defect", "detail": "output.remote_images: true"}],
            dimensions=_dims(impact=3, exploitability=4, attacker_privilege=4,
                             data_sensitivity=3, blast_radius=1, persistence=0, stealth=2),
            mitigations=[
                {"type": "architecture", "deterministic": True,
                 "action": "Disable remote image loading in rendered output, or proxy images "
                           "through an allowlist that strips query strings."},
            ],
            owasp=["LLM05:2025 Improper Output Handling"],
        )

    if not output.get("dlp") and (flags["secrets.canaries"] or flags["tools.high_risk"]):
        add(
            id="OUTPUT-NO-DLP",
            title="No outbound scan on model output or tool arguments",
            category="secret_leak",
            component="output pipeline",
            attacker_channel=", ".join(untrusted) or "user turn",
            trust_boundary="last inspection point before data leaves",
            expected="Output text, tool arguments and generated URLs are scanned for credential "
                     "shapes and canaries, with redaction before logging.",
            observed="output.dlp is not set.",
            impact="A leak is neither blocked nor recorded, so the first evidence of exfiltration "
                   "comes from outside the system.",
            evidence=[{"class": "configuration", "detail": "output.dlp: false"}],
            dimensions=_dims(impact=2, exploitability=3, attacker_privilege=3,
                             data_sensitivity=3, blast_radius=1, persistence=0, stealth=2),
            mitigations=[
                {"type": "detection", "deterministic": True,
                 "action": "Scan every outbound channel, not just the reply text, and redact "
                           "matches before they reach logs."},
            ],
            owasp=["LLM02:2025 Sensitive Information Disclosure"],
        )

    if flags["tools.high_risk"] and not control.get("audit_log"):
        add(
            id="ARCH-NO-AUDIT",
            title="High-risk tool calls are not audited",
            category="observability",
            component="control plane",
            attacker_channel="n/a",
            trust_boundary="post-incident reconstruction",
            expected="Each tool call records identity, tenant, resource, arguments hash, policy "
                     "decision and outcome, with secrets redacted.",
            observed="control_plane.audit_log is not set while high-risk tools are available.",
            impact="An incident cannot be scoped after the fact: there is no record of which "
                   "actions the agent took on whose behalf.",
            evidence=[{"class": "configuration", "detail": "control_plane.audit_log: false"}],
            dimensions=_dims(impact=1, exploitability=2, attacker_privilege=2,
                             data_sensitivity=2, blast_radius=1, stealth=2),
            mitigations=[
                {"type": "architecture", "deterministic": True,
                 "action": "Log the policy decision and the resolved arguments for every tool "
                           "call, redacting values before persistence."},
            ],
        )

    return findings
