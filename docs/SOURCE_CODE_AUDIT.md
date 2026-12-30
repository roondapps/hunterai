# Source Code Audit

HunterAI Source Code Audit accepts a ZIP archive of source files from a program with confirmed authorization. The archive is inspected in memory; files are not extracted to disk, built, installed, or executed.

## Supported file types

Python, JavaScript/TypeScript, Java/Kotlin, Go, Rust, PHP, Ruby, Shell/PowerShell, SQL, YAML, JSON, XML, properties, TOML, INI, common config formats, Terraform/HCL, environment files, PEM, and key files.

The scanner uses Python AST inspection for selected Python call patterns and bounded line-level patterns across supported text files. It also extracts exact, version-pinned dependencies from requirements/pyproject, npm package manifests and lockfiles, Maven POMs, Go modules, Cargo, RubyGems, Composer, and Gradle lockfiles. It reports rule ID, severity, confidence, file, line, a non-secret signal label, explanation, and remediation. It never includes matched credential values or source-code snippets in the report.

## Current rule families

- Dynamic code execution and unsafe object deserialization in Python.
- Shell command execution and subprocess calls with shell interpretation.
- Dynamic SQL construction indicators.
- TLS certificate verification bypass indicators.
- Legacy cryptographic algorithm references.
- WebView JavaScript bridge and JavaScript-enabled indicators.
- Unsafe HTML insertion indicators.
- Hard-coded credential-like assignments and private-key material.
- Sensitive .env, PEM, and key files included in the archive.

## Limits and safety

- ZIP upload is limited to 50 MiB, 5,000 entries, 200 MiB total uncompressed size, and 1 MiB per scanned source file.
- Unsafe archive paths and symbolic links are rejected. Common vendored/build directories are skipped.
- This is a heuristic static analyzer, not full taint analysis, compiler analysis, SAST coverage, or proof of exploitability.
- Framework semantics, aliases, interprocedural dataflow, generated/minified code, native binaries, and obfuscated source can be missed.
- No source is executed, built, installed, or sent to an external service. Optional OSV.dev lookup transmits only versioned package URLs; it never transmits source code or the ZIP archive.
- The original ZIP archive is not retained. HunterAI stores the static report, filename, hash, and audit metadata under the authorized program.
- Findings remain unverified until reviewed by a human.
