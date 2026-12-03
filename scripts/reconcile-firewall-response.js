// Run offline, after restoring the table to its pre-request state.
require("dotenv").config({ quiet: true });
const { sequelize } = require("../config/database");
const FirewallIntegration = require("../models/FirewallIntegration");
const ResponseAction = require("../models/ResponseAction");
const { uuid } = require("../services/firewallProvisioning");
const { approvedDestination, scope } = require("../services/firewallResponse");
const firewall = require("../services/pfSenseFirewall");

async function reconcile() {
    const [workspaceId, rawId, operator, note] = process.argv.slice(2);
    const id = Number(rawId);
    if (process.env.SIEM_FIREWALL_WRITE_ENABLED === "true" || !uuid.test(workspaceId) ||
        !Number.isSafeInteger(id) || id <= 0 || !operator?.trim() || !note?.trim() ||
        operator.length > 120 || note.length > 1000) {
        throw new Error("Provide workspace UUID, response ID, operator identity, and reconciliation note with writes disabled");
    }
    await sequelize.transaction(async transaction => {
        const integration = await FirewallIntegration.findOne({
            where: { workspaceId }, transaction, lock: transaction.LOCK.UPDATE
        });
        if (!integration || integration.enabled) throw new Error("Disable the workspace firewall first");
        const response = await ResponseAction.findOne({
            where: { ...scope(integration), id, status: ["PENDING", "UNCERTAIN"] },
            transaction, lock: transaction.LOCK.UPDATE
        });
        if (!response) throw new Error("No matching unresolved response");
        let table;
        try {
            table = await firewall.list(approvedDestination(integration));
        } catch {
            throw new Error("Could not read the operator-provisioned firewall table");
        }
        const expected = response.action === "UNBLOCK_IP";
        if (table.has(response.target) !== expected) throw new Error("Restore the expected pre-response table state first");
        await response.update({
            status: "RECONCILED",
            details: { ...response.details, reconciliation: {
                previousStatus: response.status, operator, note,
                verification: expected ? "PRESENT" : "ABSENT", time: new Date().toISOString()
            } }
        }, { transaction });
    });
    console.log("Firewall response reconciled");
}

reconcile().catch(error => {
    console.error(error.name === "Error" ? error.message : "Firewall reconciliation failed");
    process.exitCode = 1;
}).finally(() => sequelize.close());
