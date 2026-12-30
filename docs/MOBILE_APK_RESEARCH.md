# Mobile / APK Research Workflow

The dashboard's Mobile / APK Research page uses the existing static APK analyzer and persists its report for later review.

## Workflow

1. Create a program in HunterAI and confirm that you have authorization to analyze the APK.
2. Open **Mobile / APK Research** and select that authorized program.
3. Upload the APK (maximum 200 MiB).
4. Optionally enable OSV.dev lookup. This sends only versioned Maven package identifiers from the generated SBOM to OSV.dev; the APK bytes are not transmitted.
5. Review the report and its unverified signals. Reports are retained in HunterAI; the original APK binary is not stored.
6. Open prior reports from the report history. Every analysis is recorded in the audit log.

## What is inspected

The static analyzer examines AndroidManifest.xml, permissions, exported components, browsable deep links, network security configuration, selected DEX security indicators, embedded secret-like patterns, native library inventory, and dependency metadata retained inside the package. It can optionally query OSV.dev for versioned Maven components.

The analyzer never installs, launches, emulates, instruments, or executes the APK. It does not perform dynamic traffic inspection or reverse engineer every native library. Findings are heuristics and dependency matches are candidate advisories, not proof of exploitability.

## Data retention

HunterAI stores the report JSON, package name, filename, SHA-256, summary, and audit metadata. It does not store the uploaded APK. Reports are linked to the authorized program and are removed when that program is deleted. Restrict access to the HunterAI database because reports may contain package inventory and security-relevant metadata.

## Review expectations

- A requested permission is not proof of misuse.
- An exported component is not necessarily exploitable; inspect its behavior and access controls.
- Static strings can be false positives and can miss obfuscated/native code.
- OSV results require validation against the exact package identity, affected version range, platform reachability, and vendor backports.
- Mark a vulnerability confirmed only after a human verifies the behavior and evidence.
