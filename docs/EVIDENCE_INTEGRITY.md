# Evidence Integrity and Provenance

Phase 43 adds SHA-256 fingerprints to evidence records attached to central Findings.

## Behavior

- New evidence content is fingerprinted with SHA-256 when it is stored.
- The digest is returned by the evidence API and recorded in the metadata-only audit event.
- The Findings dashboard can display the evidence content, digest, and integrity status.
- The report generator includes each evidence digest and its current integrity status.
- Evidence rows created before this migration have no digest and are labelled \`legacy_unverified\`; HunterAI does not invent a historical digest or claim that legacy evidence was verified.

## Integrity statuses

- \`verified\`: the stored content currently hashes to the stored SHA-256 digest.
- \`mismatch\`: the current content does not match the stored digest.
- \`legacy_unverified\`: the evidence predates digest storage or has no digest.

A mismatch is a signal to preserve the record and investigate the database or storage history. It must not be silently rewritten.

## Security boundary

SHA-256 is an integrity fingerprint, not a digital signature or proof of who originally collected the evidence. An attacker with write access to both the database content and digest could replace both. Protect the database, backups, host, and audit logs with separate access controls. Stronger tamper evidence would require an independently protected signing key or an external append-only evidence store.

The migration is backward-compatible: existing evidence rows remain available and are labelled unverified until an analyst re-collects or independently validates them.
