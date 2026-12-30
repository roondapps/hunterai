# Finding Evidence Workflow

APK and Source Code Audit reports can promote an individual static signal into the central Findings register.

## Promotion behavior

- Only administrators and analysts with the findings.write permission can promote.
- The source report must belong to a program whose authorization is still confirmed.
- Each report finding is promoted at most once. Repeated requests return the existing finding.
- The new finding starts with verification_status = unverified. Its severity is inherited from the static signal, but this does not mean the vulnerability is confirmed.
- An evidence record stores the report type/ID, report filename and SHA-256, rule ID, confidence, file/line or manifest evidence, and remediation metadata.
- The original APK or source archive is not copied into the Findings register.
- The promotion actor and source identifiers are recorded in the audit log.

## Human verification

Promotion is a workflow transition from a static report signal into a trackable finding, not a validation action. Reviewers must inspect the evidence, reproduce the behavior safely within the authorized program scope, assess impact, and explicitly update the finding's verification status. HunterAI does not automatically mark static signals as confirmed.
