# Threat Correlation and Incident Workflow

HunterAI's sensor pipeline correlates observed metadata into investigation signals. Rules are deterministic and explainable; they are not machine-learning verdicts and do not establish malicious intent.

## Correlation rules

| Rule | Trigger | Priority | Interpretation |
|---|---|---|---|
| RANSOMWARE_FILE_CHANGE_BURST | At least 80 file-create/change events on one host in 60 seconds | High | Possible mass file rewrite activity; can also be legitimate bulk processing |
| RANSOMWARE_MULTI_SIGNAL | At least 80 file events in five minutes plus a backup or security-control change on the same host | Critical | Stronger multi-signal ransomware-like pattern; still requires human verification |
| PROCESS_START_NETWORK_ACTIVITY | Same process ID and name starts, then makes a network connection within 120 seconds | Low | Common application behavior; review only when process or destination is unusual |
| PERIODIC_PUBLIC_NETWORK_CONNECTION | At least six connections to one public IP in 15 minutes, with regular 30–300 second intervals | Medium | Possible beaconing pattern; monitoring and synchronization clients can behave similarly |
| IDENTITY_SECURITY_CHANGE_CHAIN | Identity database and security configuration changes on one host within ten minutes | High | May indicate coordinated account/persistence changes; can also be planned administration |
| LINUX_IDENTITY_FILE_CHANGE | A monitored account/group database path changes | Medium | Verify against approved account-management activity |
| BACKUP_TAMPERING_SIGNAL | A monitored backup path reports a write or attribute change | High | Can be routine backup activity; do not treat as proof of tampering |
| SECURITY_CONTROL_CHANGE | A monitored security configuration or control changes | Medium | Verify change owner and maintenance context |

## Incident lifecycle

Authorized administrators and reviewers can move incidents through:
- Open
- Investigating
- Contained
- Resolved
- False positive

Every status change is written to the audit log with the actor, incident ID, previous status, and new status. Marking an incident as contained is an operator declaration only; HunterAI does not automatically isolate hosts or modify firewall rules.

The dashboard can filter incidents by status. Correlated incident records retain related sensor event IDs as evidence references. Raw event payloads, command lines, credentials, and file contents are not included in the correlation layer.

## Limitations

- Correlation uses host, event time, process ID/name, and event type. PID reuse, clock skew, missing events, or collector gaps can reduce confidence.
- The process/network rule is intentionally low priority because ordinary applications frequently connect after launch.
- The ransomware multi-signal rule is not a ransomware classifier and can produce false positives during backup, software deployment, or bulk file operations.
- Rules are transparent and fixed thresholds. They should be tuned against real endpoint telemetry and operational baselines before use as a production SOC alert policy.
