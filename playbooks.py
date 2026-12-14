"""Threat-intelligence and response playbook corpus (the RAG knowledge base)."""

PLAYBOOKS = {
"PB-BRUTE-FORCE": """
Playbook for credential brute force and password spraying, MITRE T1110.
Trigger: more than twenty failed authentications for one account within fifteen minutes, or a single source address failing against many accounts.
Containment: disable the targeted account session, force a password reset, and block the source address at the edge firewall.
Escalate to severity critical when a successful authentication follows the failure burst from the same source address, because the credential is now compromised.
Always verify whether multi factor authentication was satisfied before declaring compromise.
""",

"PB-IMPOSSIBLE-TRAVEL": """
Playbook for anomalous authentication location, MITRE T1078 valid accounts.
Trigger: two successful authentications for one identity separated by a distance that cannot be travelled in the elapsed time.
Common benign cause is a corporate virtual private network or a cloud desktop, so confirm the autonomous system number before acting.
Containment: revoke all active sessions and refresh tokens for the identity, then require step up authentication.
Severity is high, and critical when combined with a connection from a Tor exit node or a hosting provider.
""",

"PB-CREDENTIAL-DUMPING": """
Playbook for operating system credential dumping, MITRE T1003.
Trigger: execution of known dumping tools, access to the local security authority subsystem process memory, or registry hive export.
This is a confirmed intrusion indicator and is never benign on a workstation.
Containment: isolate the host from the network immediately, preserve volatile memory for forensics, and reset every credential that was cached on that host.
Severity is critical. Assume lateral movement has already begun and hunt for it.
""",

"PB-LATERAL-MOVEMENT": """
Playbook for lateral movement using remote services, MITRE T1021.
Trigger: one identity authenticating to an unusual number of distinct hosts within a short window compared with its own baseline.
Containment: disable the identity, isolate the hosts it reached, and review for scheduled tasks or services created on each one.
Legitimate causes include configuration management and vulnerability scanning service accounts, so check whether the account is a service account before isolating.
Severity is critical when it follows a credential access alert for the same identity.
""",

"PB-C2-BEACON": """
Playbook for command and control over web protocols, MITRE T1071.
Trigger: repeated outbound connections to one destination at a near constant interval with low jitter, typically small and regular payloads.
Containment: sinkhole or block the destination address, capture full packet data for the host, and isolate the host.
Benign look alikes include monitoring agents and software update pollers, so compare the destination against the approved egress allow list first.
Severity is critical because an active channel means an operator is present.
""",

"PB-EXFILTRATION": """
Playbook for exfiltration over an alternative protocol, MITRE T1048.
Trigger: outbound data volume far above the identity or host baseline, especially to a destination that is not an approved service.
Containment: block the destination, suspend the identity, and begin data loss assessment to determine what left the environment.
Severity is critical, and this stage carries regulatory reporting obligations under data protection law, so notify legal and the data protection officer.
Preserve the network flow records as evidence.
""",

"PB-PRIV-ESC-CLOUD": """
Playbook for cloud account manipulation and privilege escalation, MITRE T1098.
Trigger: creation of a new identity, attachment of an administrator policy, or creation of a long lived access key outside the change management process.
Containment: detach the policy, delete the created identity and keys, and review the cloud trail for everything that identity touched.
Severity is critical because persistence has been established at the control plane and survives host remediation.
""",

"PB-PORT-SCAN": """
Playbook for network service discovery, MITRE T1046.
Trigger: a single source contacting many distinct ports or hosts in a short period, typically with very small flows and reset responses.
Most scans are reconnaissance noise from the internet and do not warrant escalation on their own.
Containment: rate limit the source at the edge. Only escalate when the scan originates from inside the network or is followed by an authentication attempt.
Severity is medium.
""",

"PB-FALSE-POSITIVE-GUIDE": """
Guidance on common false positives in security operations.
Vulnerability scanners operated by the security team generate port scan and brute force patterns on a schedule, and should be allow listed by source address.
Backup jobs generate very large outbound transfers at night that resemble exfiltration, so check the destination against the backup provider before escalating.
Monitoring agents poll at fixed intervals and resemble command and control beacons, so compare the destination with the approved egress allow list.
Service accounts legitimately authenticate to many hosts, so baseline them separately from human identities.
""",

"PB-SEVERITY-MATRIX": """
Severity and response time guidance.
Critical incidents require containment within fifteen minutes and immediate escalation to the incident commander.
High incidents require triage within one hour.
Medium incidents are handled within one business day.
An incident covering three or more distinct attack techniques for the same identity is always treated as critical regardless of individual alert severity, because breadth across the kill chain indicates a real operator rather than a noisy rule.
""",
}
