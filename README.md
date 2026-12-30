# RONDAPPS HunterAI

> Product direction: **AI-Powered Cybersecurity Research & Vulnerability Intelligence Platform**. See [docs/PRODUCT_CONCEPT.md](docs/PRODUCT_CONCEPT.md) for the canonical architecture, module maturity, safety principles, and delivery sequence. WhatsApp and business automation are not part of HunterAI's core product.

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
- API documentation is disabled by default. Enable it locally with `HUNTERAI_ENABLE_DOCS=true` in `.env`, then open http://127.0.0.1:8000/docs.

Keep the service bound to localhost unless you have explicitly configured a strong API token and hardened the deployment. API routes under `/api/v1/` require `HUNTERAI_API_TOKEN` when configured. If no token is configured, remote clients are rejected (503); loopback-only access remains available for local development. When a token is configured, every API client—including localhost—must send it using `X-HunterAI-Token` or `Authorization: Bearer`. Keep the token secret and use HTTPS for any remote deployment.

After the first administrator is bootstrapped, requests also require a valid user session and the permission assigned to that user's role. Login attempts are throttled per normalized username and client IP: five failed attempts in a 15-minute window trigger a 15-minute lockout. A successful login clears that key's failed-attempt record. CORS origins are configured through the comma-separated `HUNTERAI_CORS_ORIGINS` variable; the default only permits localhost development origins. Set this to the exact trusted frontend origins for your deployment. API docs, ReDoc, and the OpenAPI schema remain disabled unless `HUNTERAI_ENABLE_DOCS=true`.

## User authentication and RBAC (Phase 7)

The API now supports named users, login sessions, and route-level role checks.

- Bootstrap the first administrator once, on the server, before exposing the API:

```bash
read -rp "Admin username: " HUNTERAI_BOOTSTRAP_USERNAME
read -rsp "Admin password: " HUNTERAI_BOOTSTRAP_PASSWORD; echo
export HUNTERAI_BOOTSTRAP_USERNAME HUNTERAI_BOOTSTRAP_PASSWORD
python bootstrap_admin.py
unset HUNTERAI_BOOTSTRAP_USERNAME HUNTERAI_BOOTSTRAP_PASSWORD
```

The bootstrap command refuses to run after any account exists. Do not put the bootstrap password in source control, shell history, or a shared log. Keep the existing `HUNTERAI_API_TOKEN` configured for remote deployments and use HTTPS.

- `POST /api/v1/auth/login` accepts username/password and returns an opaque bearer session (maximum lifetime 24 hours).
- `GET /api/v1/auth/me` returns the authenticated account; `POST /api/v1/auth/logout` revokes the current session.
- Send the shared API token in `X-HunterAI-Token` and the user session in `Authorization: Bearer <session>` after accounts have been provisioned.
- `GET/POST /api/v1/users` and `PATCH /api/v1/users/{id}/active` are restricted to admins.
- Session tokens are random and only their SHA-256 digests are stored. Inactive accounts cannot use existing sessions.
- Successful and failed login attempts are recorded in the audit log using truncated SHA-256 fingerprints for usernames and client addresses; raw usernames, IP addresses, passwords, and session tokens are not stored in these event details.
- Route permissions are mapped explicitly; unknown API routes are denied for authenticated users.
- Roles: admin manages users and all capabilities; analyst manages programs/assets/findings and can start scoped tasks; reviewer reads records and decides approvals; viewer has read-only access.

Before the first user account exists, the previous shared-token/local-loopback access behavior remains available for initial setup. After the first account is created, all API routes except login require both the shared API gate and a valid user session.

## Production deployment with Docker and automatic HTTPS

This deployment template keeps the FastAPI app private on an internal Docker network and exposes only Caddy on ports 80/443. Caddy obtains and renews TLS certificates automatically when the domain DNS points to the server and those ports are reachable.

1. Install Docker Engine and the Docker Compose plugin on a Linux server.
2. Point a DNS A/AAAA record for your domain to the server. Allow inbound TCP 80 and 443 (and UDP 443 for HTTP/3 if desired).
3. Create a deployment-only `.env` file beside `docker-compose.yml`. Do not commit it:

```dotenv
APP_DOMAIN=hunterai.example.com
HUNTERAI_API_TOKEN=replace-with-a-long-random-secret
HUNTERAI_CORS_ORIGINS=
AI_PROVIDER=local
AI_API_KEY=
AI_MODEL=
AI_BASE_URL=
```

Generate the API token securely on the server (for example, `openssl rand -hex 32`) and put the result in the private `.env` file. Restrict its permissions (for example, `chmod 600 .env`). If a separate frontend origin is used, set `HUNTERAI_CORS_ORIGINS` to its exact HTTPS origin(s), comma-separated; do not use a wildcard with credentials.

4. Build and start the stack:

```bash
docker compose up -d --build
docker compose ps
docker compose logs --tail=100 caddy app
```

5. Create the first administrator inside the app container. Do this before giving users access:

```bash
docker compose exec -it app sh
read -rp "Admin username: " HUNTERAI_BOOTSTRAP_USERNAME
read -rsp "Admin password: " HUNTERAI_BOOTSTRAP_PASSWORD; echo
export HUNTERAI_BOOTSTRAP_USERNAME HUNTERAI_BOOTSTRAP_PASSWORD
python bootstrap_admin.py
unset HUNTERAI_BOOTSTRAP_USERNAME HUNTERAI_BOOTSTRAP_PASSWORD
exit
```

Open `https://APP_DOMAIN/dashboard` after replacing APP_DOMAIN with the configured domain. The app container is not published to the host; Caddy is the only public entry point. SQLite data and runtime AI provider settings are persisted in the `hunterai_data` Docker volume at `/data`.

The provider settings API writes its configuration to `/data/.env` in Docker deployments (selected by `HUNTERAI_ENV_PATH`); the file is restricted to owner read/write permissions where supported. Protect the Docker volume and its backups as secrets because it may contain provider API credentials. Compose environment variables provide initial defaults; settings saved through the dashboard are retained across container recreation.

### Operational safeguards

- Do not expose port 8000 directly or bypass Caddy. The app trusts forwarded client headers only from the fixed Caddy address on its private Docker network.
- Keep the API token and AI provider keys out of Git, images, issue comments, and logs. Use a host secret manager for higher-assurance deployments.
- Create a consistent, integrity-checked, encrypted SQLite backup and upload it to configured S3-compatible storage with the maintenance profile. The service mounts application data read-only and retains local backups for 14 days by default:

```bash
docker compose --profile maintenance run --rm offsite-backup
```

- Verify a specific backup before recovery:

```bash
docker compose --profile maintenance run --rm --entrypoint python restore backup_restore.py verify --source /backups/hunterai-YYYYMMDDTHHMMSSZ.sqlite3
```

- Restore only during a maintenance window. Stop the app first, then restore the selected verified backup. The `--force` flag is required to replace an existing database:

```bash
docker compose stop app
docker compose --profile maintenance run --rm --entrypoint python restore backup_restore.py restore --source /backups/hunterai-YYYYMMDDTHHMMSSZ.sqlite3 --destination /data/hunterai.db --force
docker compose start app
```

- Schedule the backup command daily using the host's scheduler (for example, cron). The encrypted off-site workflow is documented in the section below. Configure provider credentials and host scheduling before relying on it. Test restore procedures periodically. The backup may contain sensitive security evidence and account data; protect it like production data. Never commit database or backup files.
- Apply OS and Docker security updates, monitor authentication failures and service logs, and review firewall rules.
- The `/health` endpoint performs a database readiness check and returns HTTP 503 when SQLite is unavailable; it does not expose internal exception details. Docker uses this endpoint to gate container health.
- Administrators can query `GET /api/v1/admin/operational-status` for SQLite quick-check integrity, required-table presence, aggregate record counts, and the last-24-hour login-event count. The endpoint requires an admin session and never returns usernames, IP addresses, tokens, evidence, or raw audit records.
- This template is a deployment baseline, not a completed security certification. Perform a deployment-specific review, backup/restore drill, and incident-response plan before production use.


### Encrypted off-site backups (Phase 7.10)

The maintenance-only `offsite-backup` service creates a consistent SQLite backup, encrypts it locally with AES-256-GCM (authenticated encryption), and uploads the ciphertext to an S3-compatible object store over TLS. S3 server-side AES-256 encryption is also requested. The database volume is mounted read-only in the maintenance container; only the backup volume is writable. Plaintext and temporary encrypted files are removed after a successful upload. If upload fails, the local backup is retained for recovery.

1. Configure the following values in the private deployment `.env` file (never commit it):
   - `HUNTERAI_BACKUP_ENCRYPTION_KEY`: a randomly generated 32-byte key encoded as 64 hex characters. Keep a separate secure copy; losing it makes encrypted backups unrecoverable.
   - `HUNTERAI_S3_BUCKET`, optional `HUNTERAI_S3_PREFIX`, `HUNTERAI_S3_REGION`, and `HUNTERAI_S3_ENDPOINT_URL` for your provider.
   - `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` with permission to upload only to the designated backup bucket/prefix. Prefer short-lived credentials or an instance role where your hosting platform supports it.
2. Generate the encryption key on a trusted machine and place it in the secret store, not in Git:
   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
3. Build the current image and run a one-time encrypted off-site backup:
   ```bash
   docker compose build app
   docker compose --profile maintenance run --rm offsite-backup
   ```
4. Schedule that command daily using the host scheduler. Monitor its exit status and alert on failures; the repository does not silently claim a scheduled backup until the host scheduler is configured.
5. For recovery, download the encrypted object from the bucket to a trusted maintenance host, then decrypt it with the same key:
   ```bash
   python offsite_backup.py --decrypt ./hunterai-YYYYMMDDTHHMMSSZ.sqlite3.enc ./recovered.sqlite3
   python backup_restore.py verify --source ./recovered.sqlite3
   ```
   Stop the app and use the guarded restore procedure above with the verified plaintext file. Keep the encryption key separately from the backup bucket and test recovery periodically.

The encryption key is not stored in the database, image, repository, or object metadata. The S3 upload uses HTTPS through the provider SDK and requests server-side encryption; confirm your provider's endpoint and bucket policy enforce TLS and encryption at rest. This feature is provider-agnostic at the S3 API level, but actual provider credentials, bucket policy, lifecycle retention, and host scheduling must be configured by the operator. The encrypted backup is not restorable without the key.

## Tests

```bash
pytest -q
```

## Configuration

Copy `.env.example` to `.env`. Never commit API keys, tokens, database files, or private evidence. External AI providers may receive the data included in analysis requests; review provider privacy and retention policies first.

## Roadmap

1. Core architecture, dependency management, scope-policy tests, and CI.
2. Provider abstraction, model configuration, and safe AI orchestration (**merged; CI passed**).
3. Approval-gated agent task lifecycle and audit trail (**merged; CI passed**).
4. Scope-bound asset inventory (**merged; CI passed**).
5. Human-reviewed findings, evidence records, audit events, and persisted draft reports (**merged; CI passed**).
6. Initial fail-closed API token gate and remote-access protection (**merged; CI passed**).
7. RBAC foundation, revocable sessions, login/logout, admin user management, and route-level permission checks (**merged; CI passed**).
8. Authentication hardening: database-backed login throttling, middleware integration tests, configurable CORS, and disabled-by-default API docs (**merged; CI passed**).
9. Docker deployment baseline: non-root app container, private app network, Caddy HTTPS reverse proxy, persistent SQLite volume, and container build CI (**merged; CI passed**).
10. Persistent runtime AI provider configuration for read-only Docker deployments (**merged; CI passed**).
11. Verified SQLite backup/restore utility, isolated maintenance services, and retention controls (**merged; CI passed**).
12. Privacy-conscious authentication audit events for successful and failed logins (**merged; CI passed**).
13. Read-only, admin-only operational diagnostics with SQLite integrity checks, schema checks, aggregate counts, and privacy-safe authentication activity (**in review**).
14. Encrypted off-site backup uploader with authenticated encryption and S3-compatible storage (**implemented; configure provider credentials and host schedule before use**).\n15. Remaining production work: secret-manager integration, external monitoring/alerting, and deployment-specific security review.


## Android APK static analysis (Phase 8 foundation)

HunterAI now provides an authorized, static-only APK analysis endpoint. It does not install, launch, emulate, or execute the uploaded package.

1. Create a program and confirm that you have written authorization to assess the APK.
2. Upload the APK as the raw request body to `POST /api/v1/apk/analyze?program_id=PROGRAM_ID`.
3. Send `Content-Type: application/vnd.android.package-archive`, the shared API token header, and a valid analyst/admin session. Optionally send `X-APK-Filename` for the display name.
4. The endpoint returns a structured JSON report and records an audit event containing only the program ID, APK SHA-256, analysis mode, and finding count.

Example using a local authorized APK:

```bash
curl --fail-with-body -X POST \
  -H "X-HunterAI-Token: $HUNTERAI_API_TOKEN" \
  -H "Authorization: Bearer $HUNTERAI_SESSION" \
  -H "Content-Type: application/vnd.android.package-archive" \
  -H "X-APK-Filename: my-app.apk" \
  --data-binary "@my-app.apk" \
  "https://YOUR-HUNTERAI-DOMAIN/api/v1/apk/analyze?program_id=1"
```

The initial analyzer inspects the Android manifest, sensitive permissions, exported components, debuggable/backup/cleartext settings, target SDK, DEX and selected resource strings for credential patterns, WebView bridges, certificate-validation indicators, and weak cryptography indicators. It uses bounded archive size/entry limits, rejects unsafe archive paths, never extracts files, and deliberately redacts possible secret values from results.

**Important limits:** every result is an unverified static signal, not a confirmed vulnerability. This first version does not yet perform dynamic testing, runtime instrumentation, full Java/Kotlin decompilation, native-code reverse engineering, dependency CVE matching, or automated exploit validation. Those require separate controlled modules and explicit human approval. Never upload an APK unless you own it or have permission to assess it.


## Web security configuration intelligence (Phase 9 foundation)

The authorized web scan workflow now performs one low-impact HTTP GET for each in-scope assessment URL before running the existing research utility. The request does not follow redirects, sends no exploit payload, and does not download the response body. A test Origin value is used to identify servers that reflect arbitrary CORS origins. Out-of-scope URLs are filtered by the existing fail-closed program scope policy before this check.

The response analyzer reports unverified signals for:
- HTTPS/HSTS configuration and HSTS max-age.
- Content Security Policy presence and unsafe script directives.
- MIME sniffing and clickjacking protections.
- Referrer-Policy and Permissions-Policy.
- CORS origin reflection and inconsistent wildcard/credential configuration.
- Cookie Secure, HttpOnly, and SameSite attributes (cookie values are never stored).
- Informational Server and X-Powered-By disclosure.

Signals are saved in the program findings list with verification status `unverified`; the scanner does not assert exploitability. A missing header is not automatically a vulnerability: application behavior, endpoint sensitivity, browser context, reverse proxies, and intended deployment policy must be reviewed. Active vulnerability validation and authenticated business-logic testing remain separate, approval-gated work.


### Deeper APK network-security checks (Phase 10 foundation)

The APK analyzer also inspects packaged `res/xml/*.xml` network security resources (including decoded Android binary XML when supported) for:
- Explicit cleartext traffic allowances and legacy target-SDK defaults that may permit HTTP.
- Trust in user-installed certificate authorities.
- Debug-only certificate trust overrides in the packaged artifact.
- Exported activities/services/receivers inferred from intent filters on older target SDKs when the exported attribute is omitted.

These are static configuration signals. A user CA trust anchor or debug override may be intentional in a managed/debug build; confirm the exact release variant and runtime behavior before treating it as a vulnerability.


### APK Software Composition Analysis and CycloneDX SBOM (Phase 11)

APK reports now include a CycloneDX 1.5 SBOM generated locally from dependency metadata that is actually embedded in the APK:
- Maven `META-INF/maven/**/pom.properties` entries with complete group, artifact, and version fields.
- Version marker files under `META-INF/*.version`.
- Native `.so` files inventoried by filename and archive path, without guessing package identity or version.

The SBOM is returned in the existing authorized APK analysis JSON response under `sbom`; component counts are summarized under `archive.dependency_inventory`. It is deterministic for a given APK hash and does not upload the APK or dependency metadata to a third party.

**Coverage limitation:** Android build pipelines often strip dependency metadata. Missing metadata does not mean the APK has no third-party dependencies. The SBOM can therefore be incomplete. This phase inventories components; it does not yet claim CVE matches. A later vulnerability-feed integration must match ecosystem, package identity, and affected version ranges, report feed timestamps, and preserve human verification.


### Opt-in OSV.dev vulnerability correlation (Phase 12)

The APK analysis endpoint supports an explicit external vulnerability lookup:

`POST /api/v1/apk/analyze?program_id=PROGRAM_ID&lookup_osv=true`

When `lookup_osv=true`, HunterAI sends only versioned Maven package URLs and versions found in the generated SBOM to the public OSV.dev batch query API. The APK file, DEX contents, manifest, secrets, filenames, and app data are not uploaded. The lookup is disabled by default and is skipped when no eligible Maven components were identified.

The report adds an `osv_lookup` object with provider, check timestamp, number of components checked/omitted, advisory IDs, CVE aliases, summaries, dates, and references. Batches are capped at 200 components. Network failures return `status: unavailable`; this must never be interpreted as a clean scan. Large inventories return `status: partial` when components were omitted.

OSV matches remain unverified candidates. Review the exact package identity, affected version ranges, platform reachability, vendor backports, and advisory status before assigning severity or confirming a vulnerability. This lookup is an optional online service and may disclose the package names and versions to OSV.dev; keep it disabled when that disclosure is not acceptable.


### DEX code-level static analysis (Phase 13)

APK analysis now attempts Androguard-based parsing of each DEX file within explicit size limits. It inventories DEX string and selected API-reference signals for:
- WebView universal file URL access, file access, and mixed-content configuration APIs.
- Mutable PendingIntent indicators.
- Embedded HTTP URL literals, excluding common local emulator/loopback endpoints.

Each signal is unverified. An API reference or URL string does not prove that the code path is reachable, that a risky setting is enabled, or that traffic is sent. DEX parsing failures are reported per file and do not silently become a clean result. Obfuscation, reflection, native code, dynamic loading, and unsupported DEX structures can still hide behavior.


## Risk correlation and prioritization (Phase 16)

The read-only endpoint `GET /api/v1/risk/findings` (optionally `?program_id=ID`) returns deterministic triage priorities for existing findings. It uses the higher of a documented severity baseline and a valid CVSS score from 0.0–10.0. Invalid or out-of-range CVSS values are ignored. Human verification status is displayed separately; an unverified critical-looking signal remains unverified and still requires human review. Findings marked false positive are excluded from actionable priority counts.

Potential correlations are deliberately conservative: only exact normalized title matches within the same program are grouped. These groups are low-confidence duplicate candidates, not proof of a common root cause; records are never merged or modified. The endpoint uses no external service and performs no writes. It is available to roles with `findings.read`.

This is triage assistance, not a CVSS re-calculation, exploitability assessment, or security certification. Validate technical impact and evidence within written authorization before confirming a finding.


### Android deep-link and URI handler analysis (Phase 17)

APK static analysis now inventories manifest intent filters that combine `ACTION_VIEW` and `CATEGORY_BROWSABLE`, including declared schemes, hosts, paths, MIME types, and `android:autoVerify`. It reports low-confidence, unverified review signals for custom URI schemes and HTTP(S) links without automatic verification.

A custom scheme can potentially be registered by another installed application, but its presence alone does not prove interception, sensitive actions, or exploitability. Verified HTTPS Android App Links are preferable for sensitive navigation. The app must still validate every incoming parameter and enforce authorization independently of the link caller. The analyzer does not install apps, resolve links, or test runtime routing.


## Network safety hardening (Phase 18)

Active HTTP assessment now performs a DNS preflight and rejects targets that resolve
to loopback, private, link-local, reserved, or otherwise non-global IP addresses.
HTTP requests do not follow redirects, do not inherit proxy settings from the process
environment, and crawler response bodies are capped at 2 MiB. The same public-address
preflight is applied before the authorized scan workflow launches target-specific
scanner tools.

**Important limitation:** DNS preflight followed by a separate client connection is
not a complete DNS-rebinding defense because the hostname may be resolved again at
connect time. Production deployments must also enforce outbound firewall/container
egress rules that deny private, loopback, link-local, and cloud-metadata networks.


## Scanner reliability and safe request limits (Phase 19)

The C++ HTTP tools share conservative libcurl defaults: TLS peer and hostname
verification are enabled, redirects are disabled, HTTP(S) protocols are restricted,
connection and total request timeouts are set, and decompressed response bodies are
limited to 1 MiB. Path discovery is GET-only, capped at 250 candidates, and uses
small bounded worker batches; methods that can change server state
(such as PUT, DELETE, POST, and TRACE) are not sent by the recon tool.

The web reflection review now sends only a harmless inert marker and reports a
manual-review signal rather than a vulnerability finding. It no longer sends
XSS, SQL injection, local-file, SSRF, command-injection, or open-redirect payloads.
Port scanners use bounded concurrency and non-blocking connections with timeouts.
The application passes a previously validated public IPv4 address to the port
scanner instead of passing a hostname that the IPv4-only scanner could misinterpret.

All scanner output remains triage evidence, not proof of exploitability. Only
explicitly authorized in-scope assets may be assessed, and human verification
remains required. Network-level egress filtering is still required to mitigate
DNS rebinding between Python preflight and native client connection.


## C++ HTTP safety regression tests (Phase 20)

CI now compiles and runs a standalone C++ test for the shared libcurl response
callback. The test checks exact-cap acceptance, oversized response rejection,
incremental overflow handling, multiplication-overflow protection, and empty
callback input. It performs no network requests and validates the 1 MiB memory
bound used by the C++ HTTP tools.

These regression tests validate the response-buffer helper only; they do not
replace integration testing, deployment egress controls, or authorized human
review of scanner results.


## Container egress firewall policy (Phase 20)

The optional host-side script `scripts/apply-hunterai-egress-firewall.sh` applies an IPv4 egress policy to the HunterAI app container (`172.30.0.3`) through Docker's iptables `DOCKER-USER` chain.

- Allows replies to established or related connections.
- Blocks private, loopback, link-local, shared-address, documentation, benchmarking, multicast, and reserved IPv4 destinations. This includes the private Compose subnet, so the app cannot initiate connections to Caddy or the maintenance container.
- Allows new outbound TCP connections only to public web destinations on ports 80 and 443.
- Denies all other new IPv4 egress from the app container.

Preview without changing host firewall state:

```bash
bash scripts/apply-hunterai-egress-firewall.sh --dry-run
```

Apply manually on a Linux Docker host after reviewing the script:

```bash
sudo bash scripts/apply-hunterai-egress-firewall.sh
```

This requires rootful Docker with the iptables `DOCKER-USER` chain. It is not applied automatically by CI and does not install firewall persistence. Reapply after Docker restarts if the host firewall manager does not preserve the rules. Validate Docker embedded DNS and all required public provider endpoints on the target host before rollout. Local/private AI model endpoints, nonstandard ports, and direct external DNS resolvers will be blocked. The Compose network currently does not enable IPv6; if IPv6 is enabled separately, configure an equivalent IPv6 policy. This is defense in depth, not a substitute for deployment-specific network testing.

### Egress policy ordering hardening (Phase 21)

The firewall policy evaluates private and special-use destination denies before
the conntrack established/related allowance. This prevents an already-existing
connection to a private or special-use destination from bypassing the deny list
when the policy is first applied. Established public web connections remain
eligible for the stateful allowance. The dry-run regression test asserts this
ordering; it does not replace validation against a real Docker host.


## Scan type dispatch (Phase 27)

`POST /api/v1/scans/start` accepts only three explicit scan types. The worker reads the persisted type from the queued job and executes the corresponding plan; unsupported values are rejected before a job is inserted.

| `scan_type` | Behavior |
| --- | --- |
| `passive_recon` | Passive certificate-transparency subdomain discovery only. Candidates are filtered against the latest authorized scope and stored as unverified assets. No target HTTP, crawler, or port probes are performed. |
| `web_headers` | One low-impact HTTP response-header request per exact in-scope target. No port scan, crawler, path discovery, or reflection check. |
| `full_authorized` | Existing bounded authorized workflow: port assessment, passive subdomain discovery, shallow crawl, bounded path discovery, response-header review, and inert reflection review. |

Fetch `GET /api/v1/scans/types` for the supported types and their execution flags. All active modes still require a program with confirmed written authorization and a valid in-scope target. Worker-side authorization and scope are re-read during execution; results remain unverified signals for human review.


## Advanced Threat Sensor Core (Phase 34)

The sensor backend accepts authenticated endpoint telemetry at POST /api/v1/sensors/events. Event metadata is validated, deduplicated by SHA-256 fingerprint, persisted, and correlated into behavior-based incidents. Read access is available through GET /api/v1/sensors/events, GET /api/v1/sensors/incidents, and GET /api/v1/sensors/summary.

Supported event classes are process start, file change, network connection, security-control change, and backup change. Current behavior rules flag a high-volume file-change burst, backup tampering signals, and security-control changes. These are investigation signals—not proof of ransomware or attribution. The dashboard displays only events actually received by the backend; no sample telemetry is inserted.

The ingestion contract intentionally excludes file contents, credentials, and arbitrary command lines. A production endpoint collector must be installed and enrolled separately for each operating system; this phase provides the authenticated backend event pipeline and correlation foundation, not an installed endpoint agent. Remediation is not automatic.


## Windows Endpoint Sensor (Phase 35)

HunterAI now includes a Windows PowerShell collector for selected Sysmon and Windows Security Event Log metadata. Per-endpoint credentials are enrolled by an administrator, stored server-side as SHA-256 hashes, and can be revoked or re-enrolled. The collector uses HTTPS, a DPAPI-protected per-user configuration, bounded Event Log batches, and local record-ID checkpoints. It does not transmit command lines, raw event XML, credentials, or file contents and does not automatically remediate endpoints.

See [Windows Endpoint Sensor setup](sensors/windows/README.md) for enrollment, Sysmon configuration, account permissions, and Task Scheduler instructions. Sysmon event coverage depends on the endpoint's installed version and configuration; notably, network connection event 3 is disabled by default and must be explicitly enabled if desired. The collector is not full EDR coverage and does not inspect every file write or kernel event.


## Linux Endpoint Sensor (Phase 36)

HunterAI includes a Linux auditd collector that consumes completed audit events with `ausearch --checkpoint`, maintains a root-only local delivery spool, and forwards selected metadata over HTTPS. The supplied audit rules cover interactive user process execution and network connections plus changes to identity, security configuration, and backup paths. This is intentionally scoped telemetry, not complete Linux EDR coverage.

See [Linux Endpoint Sensor setup](sensors/linux/README.md). Review audit rules and expected event volume before enabling them on production systems.


## Threat Correlation and Incident Workflow (Phase 37)

HunterAI now correlates endpoint events into explainable multi-signal incidents, including process-start/network sequences, identity/security configuration chains, and ransomware-like mass file changes combined with backup/security-control changes. The dashboard supports incident status filtering and audited reviewer/admin workflow. Correlation outputs are investigative signals with explicit limitations, not confirmed malware verdicts. See [Threat Correlation](docs/THREAT_CORRELATION.md).


## Network Threat Detection (Phase 38)

The correlation engine now evaluates repeated connections to the same public IP for regular intervals over a 15-minute window. This is a medium-priority beaconing candidate, not proof of command-and-control. The Linux audit collector decodes IPv4/IPv6 socket addresses from audit SOCKADDR records; Windows Sysmon network telemetry already provides destination IP/hostname metadata. Private, loopback, and reserved IP ranges are excluded from this periodic-public-destination rule.


## Mobile / APK Research Workflow (Phase 39)

The dashboard now provides an authorized APK upload workflow, report history, and persistent static-analysis reports. The APK is never installed or executed and the original binary is not stored; only the static report and metadata are retained. OSV.dev lookup remains opt-in and sends only versioned Maven package identifiers from the SBOM, not APK bytes. See [Mobile / APK Research](docs/MOBILE_APK_RESEARCH.md).


## Source Code Audit (Phase 40)

HunterAI now accepts bounded ZIP source archives from authorized programs and performs non-executing static analysis. The analyzer uses Python AST checks plus language-aware pattern indicators for dynamic execution, unsafe deserialization, shell execution, SQL construction, TLS bypass, WebView bridges, unsafe HTML insertion, weak crypto, and possible embedded secrets. Reports are persisted for review; the source archive itself is not retained. See [Source Code Audit](docs/SOURCE_CODE_AUDIT.md).


## Dependency Intelligence (Phase 41)

Source Code Audit now extracts exact, version-pinned dependency components from common Python, npm, Maven, Go, Rust, RubyGems, Composer, and Gradle manifests/lockfiles. OSV.dev lookup is opt-in and sends only versioned package URLs, not source code or archives. Full advisory details are fetched under bounded limits. See [Dependency Intelligence](docs/DEPENDENCY_INTELLIGENCE.md).


## Finding Evidence Workflow (Phase 42)

Analysts can promote an individual APK or source-code static signal into the central Findings register. Promotion is idempotent, preserves report provenance and SHA-256 evidence metadata, and always creates an unverified finding. Human review is required before any signal can be marked confirmed. See [Finding Evidence Workflow](docs/FINDING_EVIDENCE_WORKFLOW.md).


## Evidence Integrity (Phase 43)

New finding evidence is stored with a SHA-256 content fingerprint. The evidence view and generated reports show whether the current content matches its recorded digest. Historical evidence without a digest is labelled `legacy_unverified`, not silently treated as verified. SHA-256 is an integrity fingerprint, not a digital signature; protect the database and backups independently. See [Evidence Integrity](docs/EVIDENCE_INTEGRITY.md).
