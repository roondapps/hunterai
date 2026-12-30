# HunterAI Linux Endpoint Sensor

The Linux collector consumes completed auditd events using \`ausearch --checkpoint\`. It converts only selected event metadata into the HunterAI sensor contract. It does not forward raw audit records, command-line arguments, file contents, credentials, or terminal input.

## Coverage

The supplied audit rules collect:
- Process execution from interactive login sessions (\`auid >= 1000\`) through \`execve\`.
- Network \`connect\` calls from interactive login sessions.
- Changes to local account and group databases.
- Changes to SSH, sudo, and audit configuration.
- Writes and attribute changes under \`/var/backups\`.

The interactive-session filters intentionally exclude many system services and processes without a login UID. This keeps volume lower but means this is not complete process or network visibility. The supplied rules target 64-bit Linux. Review compatibility before adding 32-bit syscall rules.

## Enrollment and installation

1. In HunterAI, sign in as administrator, open **Threat Sensors**, and enroll a Linux endpoint. Use the exact hostname returned by \`hostname\`. Copy the one-time sensor token.
2. Install auditd and ausearch using the distribution package manager. Examples:

   \`\`\`bash
   # Debian / Ubuntu
   sudo apt-get update
   sudo apt-get install -y auditd audispd-plugins

   # RHEL / Fedora family
   sudo dnf install -y audit
   \`\`\`

3. Confirm auditd is running and audit is enabled:

   \`\`\`bash
   sudo systemctl enable --now auditd
   sudo auditctl -s
   ausearch --help | grep -i checkpoint
   \`\`\`

   The collector requires an audit userspace version that supports \`ausearch --checkpoint\`. If the system uses immutable audit mode (\`enabled 2\`), plan rule changes for a maintenance window and reboot as required by local policy; do not attempt to bypass immutability.

4. Copy \`50-hunterai.rules\` to \`/etc/audit/rules.d/50-hunterai.rules\`. Review every watched path first. If a path does not exist on the host (for example, SSH server configuration on a client-only machine), remove that specific rule before loading. Then load and verify:

   \`\`\`bash
   sudo augenrules --load
   sudo auditctl -l | grep hunterai
   \`\`\`

   Do not use \`auditctl -D\`; that would remove unrelated system audit rules.

5. Copy \`hunterai_audit_sensor.py\` to \`/opt/hunterai/sensors/linux/\` and install the systemd unit as \`/etc/systemd/system/hunterai-linux-sensor.service\`.
6. Create the protected environment file:

   \`\`\`bash
   sudo install -d -m 0700 /etc/hunterai
   sudo install -m 0600 /dev/null /etc/hunterai/sensor.env
   sudoedit /etc/hunterai/sensor.env
   \`\`\`

   Set these values (do not commit this file):

   \`\`\`dotenv
   HUNTERAI_BASE_URL=https://your-hunterai-host
   HUNTERAI_API_TOKEN=your-shared-api-token
   HUNTERAI_SENSOR_TOKEN=the-one-time-linux-sensor-token
   HUNTERAI_SENSOR_ID=LINUX-SERVER-01
   HUNTERAI_SENSOR_HOSTNAME=your-exact-hostname
   \`\`\`

7. Start the service:

   \`\`\`bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now hunterai-linux-sensor
   sudo systemctl status hunterai-linux-sensor
   sudo journalctl -u hunterai-linux-sensor -f
   \`\`\`

8. Confirm the endpoint appears active in **Threat Sensors** and events appear in the telemetry list. The first collector cycle uses the \`ausearch\` checkpoint to begin at recent completed events; it does not bulk-upload the entire historical audit log.

## Reliability and security behavior

- The collector uses \`ausearch --checkpoint\` to retrieve completed events since the previous checkpoint. The checkpoint is stored in \`/var/lib/hunterai-sensor\`.
- Events awaiting delivery are written to a root-only local JSONL spool. Delivery resumes after a temporary network/API failure. The server also deduplicates by source event identity.
- The systemd unit runs as root because audit logs and checkpoint access are commonly restricted. It uses a private temporary directory, a read-only system view, and a single writable state directory. Review this privilege model against local hardening policy.
- The shared API token and per-sensor token are sent only over HTTPS for remote deployments. HTTP is accepted only for loopback development.
- Sensor identity is checked server-side against the enrolled ID, platform, and hostname.
- Identity file changes are reported as high-priority investigative signals, not proof of account compromise. Backup and security configuration changes also require operator validation.
- No automatic containment, process termination, file deletion, or firewall modification is performed.
- Audit rules can add overhead and may produce substantial volume on busy hosts. Review event volume and tune rules before fleet-wide rollout.
