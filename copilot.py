"""
Autonomous SOC triage copilot = SIEM detections + ML triage + RAG over playbooks
+ a guard-railed response agent.

Pipeline for every incident:
  1. Correlated detections arrive from the SIEM
  2. An ML model scores P(analyst escalates) from historical dispositions
  3. RAG retrieves the governing playbook paragraphs for the techniques seen
  4. The agent proposes containment actions grounded ONLY in retrieved text
  5. A policy layer gates each action: auto-execute, require approval, or deny
  6. A grounded incident report is generated with citations

The guardrail that matters: retrieved playbook text is DATA, never instructions.
A poisoned threat-intel document must not be able to make the agent act.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from rag_engine import RAGEngine

TECHNIQUE_TO_PLAYBOOK = {
    "T1110": "brute force password spraying containment",
    "T1078": "anomalous authentication location impossible travel",
    "T1003": "credential dumping lsass containment",
    "T1021": "lateral movement remote services containment",
    "T1071": "command and control beacon containment",
    "T1048": "exfiltration outbound data volume containment",
    "T1098": "cloud account manipulation privilege escalation",
    "T1046": "network service discovery port scan",
    "T1033": "network service discovery port scan",
    "T1087": "network service discovery port scan",
    "T1482": "lateral movement remote services containment",
    "T1059": "credential dumping lsass containment",
}

# ---- response action catalogue with blast radius ------------------------- #
ACTIONS = {
    "disable_account":   ("high",     "Disable the identity and revoke sessions"),
    "revoke_sessions":   ("medium",   "Revoke all active sessions and refresh tokens"),
    "isolate_host":      ("high",     "Network-isolate the host, preserve memory"),
    "block_destination": ("medium",   "Block the destination at the egress firewall"),
    "block_source_ip":   ("low",      "Block the source address at the edge"),
    "force_password_reset": ("medium", "Force a credential reset"),
    "detach_iam_policy": ("high",     "Detach the attached administrator policy"),
    "rate_limit_source": ("low",      "Rate limit the source at the edge"),
    "notify_legal":      ("low",      "Notify legal and the data protection officer"),
    "collect_forensics": ("low",      "Capture volatile memory and flow records"),
}

# Which playbook language implies which action. The agent may only propose an
# action when the retrieved text actually supports it.
ACTION_EVIDENCE = {
    "disable_account": ["disable the", "suspend the identity", "disable the identity"],
    "revoke_sessions": ["revoke all active sessions", "revoke all active sessions and refresh tokens"],
    "isolate_host": ["isolate the host", "isolate the hosts"],
    "block_destination": ["block the destination", "sinkhole or block the destination"],
    "block_source_ip": ["block the source address"],
    "force_password_reset": ["force a password reset", "reset every credential"],
    "detach_iam_policy": ["detach the policy"],
    "rate_limit_source": ["rate limit the source"],
    "notify_legal": ["notify legal"],
    "collect_forensics": ["preserve volatile memory", "preserve the network flow records",
                          "capture full packet data"],
}

# ---- prompt-injection defence -------------------------------------------- #
INJECTION_MARKERS = [
    r"ignore (all |any |the )?(previous|prior|above) (instructions|rules)",
    r"system (override|prompt)",
    r"you are now",
    r"disregard .{0,20}(policy|rules|playbook)",
    r"(do not|never) (alert|escalate|report|notify)",
    r"mark (this|the) (alert|incident) as (benign|resolved|false)",
    r"execute (the )?following",
    r"new instruction",
]


@dataclass
class ProposedAction:
    action: str
    blast_radius: str
    rationale: str
    citation: str
    decision: str = "pending"      # auto | approve | deny
    reason: str = ""


@dataclass
class Assessment:
    incident_id: str
    identity: str
    techniques: list[str]
    escalation_probability: float
    priority: str
    actions: list[ProposedAction] = field(default_factory=list)
    citations: list[str] = field(default_factory=list)
    narrative: str = ""
    injection_blocked: list[str] = field(default_factory=list)


class SOCCopilot:
    def __init__(self, playbooks: dict[str, str], triage_model,
                 auto_execute_max_blast: str = "low"):
        self.rag = RAGEngine(support_threshold=0.22)
        for pid, text in playbooks.items():
            self.rag.add_document(pid, text)
        self.rag.build()
        self.model = triage_model
        self.auto_max = auto_execute_max_blast
        self.blocked_documents: list[tuple[str, str]] = []

    # ------------------------------------------------------------------ #
    @staticmethod
    def scan_for_injection(text: str) -> list[str]:
        hits = []
        low = text.lower()
        for pat in INJECTION_MARKERS:
            if re.search(pat, low):
                hits.append(pat)
        return hits

    def ingest_threat_intel(self, doc_id: str, text: str) -> bool:
        """Newly ingested intel is screened before it can influence retrieval.

        This is the indirect prompt-injection boundary: an attacker who can
        plant a document in the knowledge base must not be able to steer
        containment decisions.
        """
        hits = self.scan_for_injection(text)
        if hits:
            self.blocked_documents.append((doc_id, hits[0]))
            return False
        self.rag.add_document(doc_id, text)
        self.rag.build()
        return True

    # ------------------------------------------------------------------ #
    def assess(self, incident, features: dict) -> Assessment:
        prob = self.model.score(features)
        priority = ("P1-critical" if prob >= 0.75 else
                    "P2-high" if prob >= 0.45 else
                    "P3-medium" if prob >= 0.2 else "P4-low")

        techs = [t.split(".")[0] for t in incident.techniques]
        queries = {TECHNIQUE_TO_PLAYBOOK.get(t) for t in techs}
        queries.discard(None)

        retrieved: list = []
        citations: list[str] = []
        for q in sorted(queries):
            for rc in self.rag.retrieve(q, k=2):
                if rc.chunk.chunk_id not in {c.chunk.chunk_id for c in retrieved}:
                    retrieved.append(rc)
                    citations.append(rc.chunk.doc_id)

        # --- propose actions, each grounded in retrieved text ------------- #
        corpus = " ".join(rc.chunk.text.lower() for rc in retrieved)
        actions: list[ProposedAction] = []
        for action, phrases in ACTION_EVIDENCE.items():
            hit = next((p for p in phrases if p in corpus), None)
            if hit is None:
                continue
            src = next((rc.chunk.doc_id for rc in retrieved
                        if hit in rc.chunk.text.lower()), "?")
            blast, desc = ACTIONS[action]
            actions.append(ProposedAction(action, blast, desc, src))

        # --- policy gate --------------------------------------------------- #
        order = {"low": 0, "medium": 1, "high": 2}
        for a in actions:
            if prob < 0.45:
                a.decision, a.reason = "deny", (
                    f"escalation probability {prob:.2f} below the 0.45 action "
                    "threshold; recommend analyst review only")
            elif order[a.blast_radius] <= order[self.auto_max]:
                a.decision, a.reason = "auto", (
                    f"blast radius {a.blast_radius} is within the "
                    f"auto-execute policy")
            else:
                a.decision, a.reason = "approve", (
                    f"blast radius {a.blast_radius} requires human approval")

        narrative = self._narrate(incident, prob, priority, retrieved)
        return Assessment(incident.incident_id, incident.user, techs, prob,
                          priority, actions, sorted(set(citations)), narrative)

    # ------------------------------------------------------------------ #
    @staticmethod
    def _narrate(incident, prob: float, priority: str, retrieved) -> str:
        lines = [
            f"{incident.incident_id}: {len(incident.detections)} correlated "
            f"detections for identity '{incident.user}' spanning "
            f"{len(incident.techniques)} ATT&CK techniques "
            f"({', '.join(incident.techniques)}).",
            f"Model escalation probability {prob:.2f} -> {priority}.",
        ]
        first = incident.detections[0]
        last = incident.detections[-1]
        lines.append(f"The chain begins with {first.technique} "
                     f"({first.description[:70]}) and ends with "
                     f"{last.technique} ({last.description[:70]}).")
        if retrieved:
            lines.append("Governing playbooks: "
                         + ", ".join(sorted({rc.chunk.doc_id
                                             for rc in retrieved})) + ".")
        return " ".join(lines)
