# HunterAI Windows Endpoint Sensor

This collector runs on an enrolled Windows 10/11 endpoint and forwards selected Windows Event Log metadata to HunterAI over HTTPS.

## Data sources

- Sysmon Operational Event ID 1: process creation.
- Sysmon Operational Event ID 3: network connection (Sysmon documents this event as disabled by default; enable it only if required and tune its volume).
- Sysmon Operational Event ID 11: file create/overwrite.
- Sysmon Operational Event ID 4: Sysmon service state change.
- Windows Security Event IDs 1102 and 4719: audit log cleared and audit policy changed.

Sysmon is a telemetry source, not an antivirus engine or an alerting engine. Event 11 means file create/overwrite; it does not represent every file write. Event 3 requires Sysmon network connection logging to be enabled. Consult Microsoft's current Sysmon documentation and use the schema reported by \`Sysmon64.exe -s\` when preparing a Sysmon configuration.

## Enrollment and setup

1. In HunterAI, sign in as an administrator and open **Threat Sensors**.
2. Under **Daftarkan endpoint Windows**, create a unique sensor ID and enter the Windows computer hostname. Copy the sensor token immediately; it is shown only once.
3. On the Windows endpoint, install Sysmon from Microsoft's official Sysinternals distribution. Start with the official documentation and review/tune the configuration for your environment. Confirm that the Sysmon Operational log exists.
4. Use a dedicated Windows account with read access to the required Event Logs. Add it to **Event Log Readers** only if required by your Windows policy, then verify that the account can read both the Sysmon Operational and Security logs.
5. Copy the two PowerShell scripts in this directory to a protected local folder. Run the configuration helper as the same Windows account that will run the collector:

   \`\`\`powershell
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\Configure-HunterAI-WindowsSensor.ps1
   \`\`\`

   Enter the HunterAI HTTPS base URL, sensor ID, shared API token, and one-time sensor token. The helper stores token values encrypted with Windows DPAPI for the current user account. Do not copy the configuration file to another Windows account or machine.
6. Start the collector under that same Windows account:

   \`\`\`powershell
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\Run-HunterAI-WindowsSensor.ps1
   \`\`\`

7. For continuous collection, create a Windows Task Scheduler task that starts the collector at system startup or user logon, running as the same account that created the DPAPI configuration. Protect access to that account and its profile. Do not put tokens in task command-line arguments or source control.
8. Confirm the endpoint appears as active in **Threat Sensors** after it has sent events. The collector establishes a checkpoint on first run and intentionally does not upload historical events.

## Operational behavior and limitations

- The collector polls every 15 seconds and reads event records in bounded batches, preserving a local record-ID checkpoint after successful transmission.
- The API token and sensor token are sent in HTTPS headers. Plain HTTP is accepted only for localhost/loopback development.
- Each sensor token is unique, stored server-side only as a SHA-256 hash, can be revoked by an administrator, and is returned only once at enrollment.
- The server checks that sensor ID, platform, and hostname in every event match the enrolled credential.
- Only selected metadata is sent. Command lines, credentials, raw event XML, and file contents are never transmitted.
- File paths, process paths, process names, remote IP addresses, and remote hostnames can still be sensitive operational metadata. Restrict access to the HunterAI database and dashboard.
- No process termination, file deletion, host isolation, or other automatic remediation is performed.
- This is a collector for selected Sysmon and Security log events, not full endpoint detection coverage. It does not monitor every file modification, kernel event, memory operation, or all Defender telemetry.
- If a sensor token is exposed, revoke it immediately in the dashboard and enroll a replacement. Re-enrollment after revocation is supported.
