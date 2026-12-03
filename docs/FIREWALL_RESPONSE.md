# Nexus SIEM firewall response

## Access and execution

One pfSense integration is supported per workspace. Workspace administrators manage settings, test connectivity, read the live table and view the last 100 responses. Administrators and analysts can request incident-scoped manual responses. Viewers retain their existing read-only incident access. Manual blocks target the incident source IPv4 address. Manual unblocks require a verified SIEM block for that IP from the same incident. Unblocking a contained active incident returns it to Investigating. Finalized incidents retain their historical status when unblocked.

A platform operator assigns the SSH endpoint, identity file, pinned Ed25519 host key, permanent protected IPs and trusted Windows collector device IDs. Workspace administrators can add protected IPs. Use a dedicated pfSense appliance or isolated pfSense VM per workspace, with independently enforced management and traffic boundaries. The registry rejects duplicate management IPs, host keys and identity paths. Separate SSH endpoints on an appliance with a shared packet filter do not provide isolation. Use a dedicated management route and egress policy that permits this service to reach only its provisioned SSH destinations, in addition to its existing approved dependencies.

A response is recorded as PENDING before SSH. Acknowledged operations require a fresh exact membership read to report SUCCESS. Initial read failure or acknowledged state mismatch reports FAILED. A missing command acknowledgement or failed post-change read may leave the result UNCERTAIN. Pending and uncertain records stop subsequent writes to the integration until reconciled. Duplicate requests produce an auditable SKIPPED result. An existing external block does not establish SIEM ownership. Validation and authorization errors return before the execution journal.

PfSense table membership and actual packet enforcement are separate. Confirm that the blocking rule uses this table, matches the intended direction and interface, and applies before any pass rule. Existing states may continue to pass traffic. The adapter does not flush states. Alias reloads, appliance restarts and operator changes can change membership independently of SIEM records. The administration page reads the live table on demand. The journal records the outcome observed at execution time. Investigate drift before enabling unattended response.

Automatic writes require the platform switch, an enabled integration, its automatic response toggle, an enabled administrator-approved HIGH BRUTE_FORCE block playbook, and five distinct recent Windows 4625 records from an allowlisted collector. DDoS automatic response stays disabled. Other detections retain their existing alerting and incident workflows. The collector needs the updated build to supply the event source address. Source integrity depends on the trusted collector, its device API key and authenticated transport. Rotate keys and use HTTPS outside an isolated lab. Detection counters and record deduplication are process-local and time-bounded. Existing incident correlation may absorb a detection without running a new playbook. This release deliberately limits automatic response to the Windows failed-logon detector and supports IPv4 host entries only.

## Ubuntu backend deployment

Deploy the backend before the frontend after approving and merging both coordinated pull requests. Run the following in Bash on the Ubuntu backend. The service WorkingDirectory must be the Git checkout. Use the existing service environment and checkout owner. Before deployment, confirm the existing migration baseline and take an operator-managed PostgreSQL backup. Keep unrelated pending migrations out of the maintenance window.

```bash
set -euo pipefail
service=enterprise-siem.service
checkout=$(systemctl show "$service" --property=WorkingDirectory --value)
service_user=$(systemctl show "$service" --property=User --value)
test -n "$checkout" && test -n "$service_user"
sudo -u "$service_user" git -C "$checkout" status --short
sudo -u "$service_user" git -C "$checkout" rev-parse HEAD
sudo -u "$service_user" git -C "$checkout" fetch origin feature/pdf-security-reports
sudo -u "$service_user" git -C "$checkout" switch feature/pdf-security-reports
sudo -u "$service_user" git -C "$checkout" merge --ff-only origin/feature/pdf-security-reports
cd "$checkout"
sudo -u "$service_user" npm ci --cache /tmp/nexus-backend-npm
# The migration CLI reads the checkout .env. If the service receives DB settings
# from an external secret provider, supply the same settings to the CLI securely.
sudo -u "$service_user" npx --no-install sequelize-cli db:migrate:status
sudo systemctl stop "$service"
sudo -u "$service_user" npx --no-install sequelize-cli db:migrate --to 20261203000000-add-firewall-integrations.js
sudo systemctl start "$service"
sudo systemctl is-active "$service"
sudo journalctl -u "$service" -n 40 --no-pager
```

The transactional migration creates `FirewallIntegrations`, adds `ResponseActions.firewallIntegrationId` and a composite workspace foreign key, adds a history index, and defaults `ResponsePlaybooks.firewallApproved` to false. Existing incident and response rows stay in place. The down migration removes the added schema and firewall linkage.

## Legacy workspace lab provisioning

1. Confirm the lab appliance and its traffic domain are dedicated to Legacy. Confirm that the private management endpoint is reachable from the Ubuntu service over the approved management segment. Use the read-only connection test before qualifying the response identity for writes.
2. Provision a separate restricted SSH identity. Keep the private file outside the checkout, mode 0600, readable by the service account only. Use an operator-controlled SSH configuration on the appliance that survives configuration reloads. Install `services/pfSenseFirewallCommand.sh` as a root-owned, non-writable forced command and use a key restricted to the SIEM management source with port, agent, X11 and Unix socket forwarding and PTY disabled. The endpoint must permit only this key and fixed command for the response identity. If the appliance requires elevated PF access, grant only the fixed wrapper through an appliance-supported mechanism. If this cannot be enforced on the installed pfSense version, leave writes disabled.
3. Provision the dedicated `SIEM_BLOCKLIST` table and correctly ordered block rule through the pfSense configuration. Use only canonical IPv4 host entries. Verify the remote identity can read the table through the forced command and that attempts to run an unrelated command or open a forwarding channel fail. Test SSH changes with console recovery available. Obtain the Ed25519 server public key from the trusted console, compare its fingerprint out of band and use the complete key in the registry.
4. Edit the existing protected server environment. Begin with the platform write switch off. Use your dedicated account and identity file in place of the examples. The UUID and RFC 5737 documentation addresses below are examples. Substitute the real values only in the protected server environment. Keep the approved collector array empty until ready to test automation.

```env
SIEM_FIREWALL_WRITE_ENABLED=false
SIEM_FIREWALL_PROVISIONING='[{"workspaceId":"<LEGACY_WORKSPACE_UUID>","host":"192.0.2.2","port":22,"user":"nexus_response","credentialRef":"legacy-pfsense-response","identityFile":"/path/to/dedicated-response-key","hostKey":"ssh-ed25519 REPLACE_WITH_VERIFIED_PUBLIC_HOST_KEY","protectedIPs":["192.0.2.1","192.0.2.10","192.0.2.40","192.0.2.100"],"automaticDeviceIds":[]}]'
```

5. Restart the backend. Sign in as Legacy workspace Administrator, open Firewall Integrations, save a named configuration with both toggles off, then choose **Test connection and read table**. Confirm the observed entries match the appliance console. A changed destination or pinned host key stops response for an existing integration. Coordinate rotation or rebinding offline after reconciling outstanding blocks and preserving the audit trail.
6. For an approved live test window only, set `SIEM_FIREWALL_WRITE_ENABLED=true`, restart the service and enable the integration. Keep automatic response off until manual paths and traffic enforcement have been validated.

## Live lab acceptance

Use only an authorized test client and traffic path on the dedicated lab firewall. Keep management and the Windows target protected, and keep console access and an operator available throughout the change window.

1. **Baseline**. From the test client, connect to a known lab service across the specific pfSense interface and rule. Confirm the source IPv4 seen by PF and confirm that the target address is absent from the table. Traffic that bypasses pfSense cannot validate this rule.
2. **Manual block**. Create or select a lab incident whose source is that test client. As an Analyst, select Block IP, enter the reason and execute. Verify SUCCESS and PRESENT, a response-linked timeline entry, and CONTAINED for the active incident. Confirm the IP independently on the appliance. Open a fresh test connection and check firewall logs for the matching drop. Repeat the block and confirm SKIPPED with one table entry.
3. **Manual unblock**. On that same incident select Unblock IP and give a reason. Confirm SUCCESS and ABSENT in Nexus and at the appliance. Verify a fresh test connection succeeds. Confirm the active incident returns to INVESTIGATING. A different incident cannot unblock that entry.
4. **Automatic block**. Install the updated collector, register it as a Windows device, and add its numeric device ID to Legacy provisioning. Restart the service. Approve and enable a HIGH BRUTE_FORCE Block IP playbook and turn on the integration's automatic toggle. Use an isolated Windows test account and an authorized test client with a fresh source or no matching active incident. Generate five distinct ordinary failed sign-ins within two minutes using an approved lab account policy. Confirm Security log event 4625 includes the client's actual address. Check for the new incident, AUTOMATION_ENGINE, SUCCESS and PRESENT. Independently verify the rule with a fresh connection, then unblock using the owning incident. Repeat with the automatic toggle off to confirm detection continues without a firewall write. Use the existing DDoS regression test to confirm the automatic guard.
5. **Workspace isolation**. Use a second workspace with independent management and traffic boundaries. Verify its administrator cannot read Legacy connection details or history by changing `X-Workspace-Id`, even with the integration UUID. Try Legacy integration and incident IDs through the second workspace's own session and confirm rejection. Confirm each live table is unchanged by requests to the other workspace. Verify analysts cannot change integrations or approve firewall playbooks and viewers cannot execute actions. Try protected IPs and an invalid IPv4 value and confirm rejection before SSH.

## Remote customer connector design

A remote management IP needs a separately provisioned route. A private routed deployment may use an operator-controlled VPN with a dedicated route and per-tenant egress enforcement. Never publish pfSense SSH on the public Internet for this integration. For sites with overlapping address space or no private routed path, deploy a customer-side connector in that tenant's management segment. The connector would make an outbound mutual-TLS connection with a certificate bound to one workspace and integration, and poll only that queue. Each job would carry a short-lived operation ID, action, canonical IPv4, expiry and operator-approved policy version. The connector would keep the firewall credential locally, pin the appliance host key, enforce its local protected IPs, process each operation ID once and return the before/after membership and acknowledgement. Bind connector identity to audit results and deny stale, replayed or wrong-workspace jobs. Use separate network policy for its broker and appliance traffic. The outbound connector protocol and worker are a design for a subsequent release.

## Recovery and rollback

For an unresolved response, disable the integration and the platform write switch, stop every SIEM instance with access to the appliance and confirm no remote operation remains in flight. Inspect the audit and console. Restore the prior state through the appliance console only after review. For a block this is absence, and for an unblock this is presence. Then verify recovery using the command below from the checkout. It keeps the original uncertainty in the record and does not change incident status.

```bash
service_user=$(systemctl show enterprise-siem.service --property=User --value)
test -n "$service_user"
sudo -u "$service_user" env SIEM_FIREWALL_WRITE_ENABLED=false node scripts/reconcile-firewall-response.js \
  "$WORKSPACE_ID" "$RESPONSE_ACTION_ID" "$OPERATOR_ID" "$RECOVERY_NOTE"
```

To roll back the release, first turn off writes and record the deployed revisions. Reconcile or remove only approved SIEM-owned entries independently on the appliance. Deploy the previous frontend artifact. On Ubuntu, pin the service to the previously recorded revision and retain the additive schema to preserve the audit history.

```bash
service_user=$(systemctl show enterprise-siem.service --property=User --value)
checkout=$(systemctl show enterprise-siem.service --property=WorkingDirectory --value)
test -n "$checkout" && test -n "$service_user"
sudo systemctl stop enterprise-siem.service
sudo -u "$service_user" git -C "$checkout" switch --detach "$PREVIOUS_BACKEND_COMMIT"
cd "$checkout"
sudo -u "$service_user" npm ci --cache /tmp/nexus-backend-npm
sudo systemctl start enterprise-siem.service
sudo systemctl is-active enterprise-siem.service
```

If schema rollback is required, export the firewall integration and response audit first, including linkage and playbook approvals. With the backend stopped, use the release checkout's migration code against the same database and run `npx --no-install sequelize-cli db:migrate:undo --name 20261203000000-add-firewall-integrations.js`. Restart the prior application afterward. Database rollback does not undo a firewall change.

## Automated checks

The default `npm test` runs the SIEM suite and offline firewall tests. To include HTTP, migration and concurrency checks, create an empty disposable PostgreSQL database named `nexus_firewall_test_<unique_suffix>` on localhost, then set `SIEM_FIREWALL_TEST_DATABASE_URL` and run `npm test`. The test refuses a nonempty database and mocks the SSH process. Never point this suite at a deployed database.
