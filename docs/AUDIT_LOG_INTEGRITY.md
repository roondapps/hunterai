# Audit Log Integrity

HunterAI appends audit events through a shared integrity helper. New entries
store a SHA-256 digest over the row identifier, actor, action, details,
timestamp, and previous entry digest. Verification walks the chain in order
and reports `verified`, `mismatch`, or `legacy_unverified`.

Existing records are preserved during migration and remain
`legacy_unverified`; the migration does not fabricate historical hashes.
The audit-log API includes an integrity status for each returned entry.

## Security boundary

This is tamper-evidence, not a digital signature or immutable external ledger.
A party with write access to the database can rewrite rows and recompute the
chain, and deleting the newest row cannot be detected without an independently
anchored chain head. Protect the database, host, backups, and audit exports
with separate access controls. For stronger assurance, periodically export
and sign a chain-head checkpoint to an independently controlled system.

The feature does not store passwords, bearer tokens, or raw authentication
credentials in audit metadata.
