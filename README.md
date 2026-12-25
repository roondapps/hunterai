# RONDAPPS HunterAI

Enterprise-oriented cybersecurity research assistant for **authorized** bug bounty and defensive security work.

## Architecture direction

HunterAI is being evolved in phases while retaining its existing FastAPI backend, SQLite data, browser dashboard, AI provider integration, and C++ research utilities.

- **Core:** API, configuration, database, and automated tests.
- **Intelligence:** unified provider orchestration, local rule fallback, optional OpenAI/OpenAI-compatible models, safe errors, and validated AI finding output.
- **Agent orchestration:** task planning, approval gates, and auditable execution (roadmap).
- **Research:** scope-bound asset discovery and security assessment.
- **Operations:** findings, evidence, reports, and dashboard.
- **Production security:** authentication, authorization, secrets management, monitoring, and deployment hardening.

## Current capabilities

- FastAPI backend and browser dashboard.
- SQLite storage for programs, scan jobs, findings, evidence, reports, and audit data.
- Rule-based local program analysis and a local chat fallback that clearly identifies itself as non-generative.
- Unified AI service for program analysis, chat, and finding review.
- Optional OpenAI/OpenAI-compatible providers with configuration validation and masked secrets.
- AI finding output validation; local mode never invents CVSS scores or false-positive conclusions.
- Existing C++ research utilities and an isolated XSS teaching lab.
- Initial fail-closed scope policy and unit tests.
- GitHub Actions checks for Python tests and C++ compilation.

## Authorization and scope safety

HunterAI is a research assistant, not an authorization service. Obtain written permission and verify the official program policy before any active assessment.

- Exact in-scope hosts are accepted.
- Wildcard entries such as `*.example.com` are used only to discover subdomains passively; the apex/root is not actively scanned unless separately listed.
- Discovered subdomains are actively assessed only when the scope policy explicitly allows them.
- Out-of-scope entries take precedence and block the named host and its descendants.
- Invalid scope entries cause the policy to fail closed.
- Crawler redirects are not followed.
- Standalone scanner endpoints are temporarily disabled; use the authorized program workflow.
- The XSS teaching helper is restricted to loopback/localhost.

Scanner signals are **unverified** and require human review. AI output is advisory and must never be treated as proof of a vulnerability.

## Setup

Use Python 3.10 or newer.

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
cp .env.example .env
uvicorn main:app --host 127.0.0.1 --port 8000
```

- Dashboard: http://127.0.0.1:8000/dashboard
- API documentation: http://127.0.0.1:8000/docs

Keep the service bound to localhost unless you have explicitly configured a strong API token and hardened the deployment. API routes under `/api/v1/` require `HUNTERAI_API_TOKEN` when configured. If no token is configured, remote clients are rejected (503); loopback-only access remains available for local development. When a token is configured, every API client—including localhost—must send it using `X-HunterAI-Token` or `Authorization: Bearer`. Keep the token secret and use HTTPS for any remote deployment. This is a single shared-token gate, not multi-user authentication or role-based access control; those remain future hardening work.

## RBAC foundation (Phase 7)

The repository now includes a persistent `users` table and tested role-policy primitives for `admin`, `analyst`, `reviewer`, and `viewer`. Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes (never plaintext); inactive users cannot authenticate; user creation and activation changes are audited. The role matrix is deny-by-default for unknown roles.

**Important:** this is the RBAC foundation only. User login/session issuance and enforcement on every API route are not yet connected to HTTP middleware, so the existing shared `HUNTERAI_API_TOKEN` remains the actual API access gate. Do not treat the role definitions as active multi-user protection until the integration phase is complete.

## Tests

```bash
pytest -q
```

## Configuration

Copy `.env.example` to `.env`. Never commit API keys, tokens, database files, or private evidence. External AI providers may receive the data included in analysis requests; review provider privacy and retention policies first.

## Roadmap

1. Core architecture, dependency management, scope-policy tests, and CI.
2. Provider abstraction, model configuration, and safe AI orchestration (**implemented on the Phase 2 branch; CI validation pending**).
3. Approval-gated agent task lifecycle and audit trail (**implemented on the Phase 3 branch; CI validation pending**).
4. Scope-bound asset inventory (**merged to main; CI passed**); manual and passive-import records are rechecked against authorized scope, with no active network probing in inventory APIs.
5. Human-reviewed findings, evidence records, audit events, and persisted draft reports (**implemented on the Phase 5 branch; CI validation pending**).
6. Initial fail-closed API token gate and remote-access protection (**merged; CI passed**); multi-user identity, role-based access control, rate limiting, and production deployment hardening remain outstanding.
7. RBAC foundation: persistent user schema, salted password hashing, role-permission matrix, inactive-user checks, and audit events (**implemented; HTTP login and route enforcement still pending**).
