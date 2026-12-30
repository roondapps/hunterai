# Network Threat Detection

HunterAI analyzes destination IP metadata from Windows Sysmon network events and Linux auditd SOCKADDR records.

## Periodic public destination signal

The current rule \`PERIODIC_PUBLIC_NETWORK_CONNECTION\` requires:
- At least six network connection events from the same endpoint to the same IP.
- Events within a rolling 15-minute window.
- A median connection interval between 30 and 300 seconds.
- An interval coefficient of variation no greater than 0.20.
- The destination IP must be globally routable according to Python's IP address classification.

This pattern may be consistent with beaconing, but it is also common for legitimate monitoring agents, synchronization clients, messaging tools, and other applications. The rule is therefore medium priority and must be reviewed with process identity, destination ownership, endpoint role, and network context.

## Coverage boundaries

- Private, loopback, link-local, multicast, and reserved IP destinations are excluded from the public-IP periodic rule.
- Domain-only destinations are displayed but are not resolved by the server. HunterAI does not perform DNS lookups as part of this correlation.
- Linux destination IP parsing depends on the auditd SOCKADDR record being present for the connect event.
- Windows network events depend on Sysmon Event ID 3 being enabled; Microsoft documents that event as disabled by default.
- No packet capture, TLS interception, payload inspection, or credential collection is performed.
- A missing network event or endpoint clock skew can prevent correlation. This feature is metadata-based, not a full network detection and response (NDR) sensor.
