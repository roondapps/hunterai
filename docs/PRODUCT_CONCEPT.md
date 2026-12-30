# HunterAI — Product Concept & Architecture

**Product identity:** AI-Powered Cybersecurity Research & Vulnerability Intelligence Platform.

HunterAI is a defensive cybersecurity research platform for authorized assessments, secure code review, asset intelligence, vulnerability triage, and remediation research. It is not a WhatsApp automation product, general business assistant, or unrestricted attack agent.

## Product principles

1. **Authorization first:** every active assessment must be tied to a program with explicit authorization and a validated in-scope target. Out-of-scope targets are blocked. Passive discovery must be labelled as unverified.
2. **Evidence before claims:** scanner output is a signal, not proof. Findings retain evidence, provenance, confidence, and human verification status.
3. **Human control:** agents may analyze and prepare recommendations. Sensitive or active actions require explicit approval and must be auditable.
4. **Research over automation:** prioritize understanding root causes, correlating evidence, explaining impact, and recommending fixes.
5. **Honest AI capability:** rule-based local analysis must never be described as a generative LLM. Model-backed analysis is enabled only when a provider is configured.
6. **Modular architecture:** each research capability is a separate service with bounded inputs, explicit permissions, and tests.

## Target architecture

- **HunterAI Core:** FastAPI API, authentication, RBAC, SQLite persistence, configuration, audit log, and task orchestration.
- **AI Research Brain:** provider abstraction, LLM integration, retrieval-augmented generation (RAG), knowledge retrieval, evidence correlation, and structured output validation.
- **Recon Intelligence:** authorized program scope, passive asset discovery, asset inventory, and provenance tracking.
- **Web Security Research:** bounded web assessment, security-header analysis, safe crawling, and evidence capture.
- **Mobile Research:** static APK analysis, manifest and component review, permission analysis, secret-pattern detection, and dependency intelligence.
- **Source Code Auditor:** initial non-executing ZIP source analysis with Python AST and cross-language security patterns; deeper dataflow, compiler, and dependency analysis remain planned.
- **Fuzzing Laboratory:** planned controlled fuzzing against explicitly authorized targets or local test fixtures, with strict request and resource limits.
- **Vulnerability Triage:** deduplication, severity support, confidence, false-positive review, and human verification.
- **Research Reports:** reproducible technical reports with evidence, scope, timestamps, limitations, and remediation.
- **Specialized Agents:** Recon, Web, Mobile, Code, Fuzzing, Research, Triage, and Report agents operating through approved tools.

## Research modules and maturity

| Module | Current status | Direction |
|---|---|---|
| Core API, authentication, RBAC, audit | Existing foundation | Harden and test |
| Scope-bound scanning | Existing foundation | Improve coverage and result accuracy |
| Asset inventory | Existing foundation | Add provenance and correlation |
| Web security analysis | Existing foundation | Expand passive and safe checks |
| APK static analysis | Existing foundation | Improve analysis and validation |
| AI provider orchestration | Existing foundation | Add structured research workflows |
| Generative AI Brain | Not complete | LLM + RAG + grounded citations |
| Source code auditor | Not complete | Language-aware static analysis |
| Fuzzing laboratory | Partial research utilities | Safe harnesses and reproducible test cases |
| Zero-day research | Research objective only | Defensive root-cause analysis in isolated labs |
| Specialized autonomous agents | Not complete | Approval-gated, auditable orchestration |

## Zero-day research boundaries

Zero-day research means defensive discovery, root-cause analysis, responsible validation in isolated environments, and coordinated remediation. HunterAI must not turn an unverified hypothesis into a confirmed exploit, or run tests against third-party systems without explicit authorization. Proof-of-concept work should use local fixtures, intentionally vulnerable labs, or assets explicitly covered by written permission.

## Removed from the product direction

- WhatsApp Web pairing, WhatsApp login, and WhatsApp chatbot.
- WhatsApp Business automation and business messaging workflows.
- Generic business automation unrelated to cybersecurity research.

WhatsApp is not a core HunterAI dependency. Any future notification channel would be a separately scoped optional integration and must not influence scanner authorization or execution.

## Dashboard information architecture

- Research Overview
- Programs & Scope
- Recon Intelligence
- Web Security
- Mobile / APK Research
- Source Code Audit
- Fuzzing Laboratory
- AI Research Assistant
- AI Agents & Approvals
- Assets
- Vulnerability Findings
- Evidence & Verification
- Research Reports
- Knowledge Base
- Settings
- Audit Logs

A dashboard item must not imply that a capability is implemented when it is only planned. Planned modules should be labelled as roadmap until a working backend, tests, and user workflow exist.

## Delivery sequence

1. Stabilize core, authorization, scope enforcement, scan result persistence, and audit.
2. Improve recon and asset provenance/correlation.
3. Strengthen web security research and evidence capture.
4. Extend APK/mobile static analysis.
5. Expand the initial source-code audit module with language-aware dataflow, compiler-aware analysis, and dependency intelligence.
6. Build controlled fuzzing harnesses and local lab fixtures.
7. Implement AI Research Brain with provider abstraction, RAG, citations, and validated structured output.
8. Add specialized agents with approval gates and audit trails.
9. Build isolated defensive zero-day research workflows.
10. Run end-to-end, regression, security, and usability validation.

## Definition of done

A feature is complete only when its backend behavior, dashboard workflow, authorization rules, tests, documentation, and CI checks agree. A passing build is not proof of production readiness. No live third-party scan is part of routine development validation.
