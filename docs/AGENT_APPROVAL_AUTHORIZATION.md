# Agent Approval Authorization Revalidation

HunterAI agent tasks remain planning and approval records; approving a task does
not execute a scan or launch a tool.

Before a pending approval is accepted, the service now re-reads the associated
program and checks that:

- The program still exists.
- Explicit authorization is still confirmed.
- The current in-scope and out-of-scope entries parse successfully.
- The current scope is non-empty and contains no invalid entries.

If authorization has been revoked or the scope has become invalid, the
approval remains pending and the decision is rejected. The operator must
resolve the program authorization and create a fresh task if work is still
authorized.

Approval decisions are serialized with a SQLite write transaction and use
conditional state updates. This prevents two concurrent reviewers from
silently overwriting one another's decision or advancing a task that is no
longer pending.

This is a lifecycle integrity control, not an execution authorization grant.
Any future executor must independently revalidate authorization and scope
immediately before active work, and must retain the existing audit trail.
