const { sequelize } = require("../config/database");
const FirewallIntegration = require("../models/FirewallIntegration");
const Incident = require("../models/Incident");
const ResponseAction = require("../models/ResponseAction");
const ResponsePlaybook = require("../models/ResponsePlaybook");
const { bindingFor, destinationFor, deviceTelemetry, validateTarget } = require("./firewallProvisioning");
const firewall = require("./pfSenseFirewall");

const FIREWALL_ACTIONS = new Set(["BLOCK_IP", "UNBLOCK_IP"]);
const FINAL = new Set(["RESOLVED", "CLOSED"]);

function reject(statusCode, message) {
    return Object.assign(new Error(message), { statusCode });
}

function scope(integration) {
    return { workspaceId: integration.workspaceId, firewallIntegrationId: integration.id };
}

function blockedExecution(integration, transaction) {
    return ResponseAction.findOne({ where: { ...scope(integration), status: ["PENDING", "UNCERTAIN"] }, transaction });
}

function approvedDestination(integration) {
    const destination = destinationFor(integration.workspaceId);
    if (!destination || bindingFor(destination) !== integration.destinationBinding) {
        throw reject(409, "Firewall destination is unavailable or its provisioning changed");
    }
    return destination;
}

async function scopedIncident(workspaceId, incidentId, transaction) {
    const incident = await Incident.findOne({
        where: { id: incidentId, workspaceId }, transaction, lock: transaction.LOCK.UPDATE
    });
    if (!incident) throw reject(404, "Incident not found");
    return incident;
}

async function executeFirewallResponse({ workspaceId, incidentId, integrationId, action, target, actorId, reason, playbookId }) {
    const automatic = playbookId !== undefined;
    if (!FIREWALL_ACTIONS.has(action)) throw reject(400, "Unsupported firewall action");
    if (!automatic && (!Number.isSafeInteger(actorId) || actorId <= 0 ||
        typeof reason !== "string" || !reason.trim() || reason.length > 1000)) {
        throw reject(400, "A response reason of 1 to 1000 characters is required");
    }

    const claim = await sequelize.transaction(async transaction => {
        const integration = await FirewallIntegration.findOne({
            where: { workspaceId, ...(integrationId ? { id: integrationId } : {}) },
            transaction, lock: transaction.LOCK.UPDATE
        });
        if (!integration) throw reject(404, "Firewall integration not found");
        const incident = await scopedIncident(workspaceId, incidentId, transaction);
        const destination = approvedDestination(integration);
        if (!integration.enabled) throw reject(409, "Firewall integration is disabled");
        if (process.env.SIEM_FIREWALL_WRITE_ENABLED !== "true") {
            throw reject(409, "Firewall writes are disabled by the platform operator");
        }
        if (action === "BLOCK_IP" && FINAL.has(incident.status)) throw reject(409, "Incident is finalized");
        const targetError = validateTarget(target, [...destination.protectedIPs, destination.host, ...integration.protectedIPs]);
        if (targetError) throw reject(400, targetError);
        if (action === "BLOCK_IP" && target !== incident.sourceIP) {
            throw reject(400, "Block target must match the incident source IP");
        }
        let playbookName = null;
        if (automatic) {
            const telemetry = deviceTelemetry.getStore();
            if (!integration.automatic || action !== "BLOCK_IP" ||
                telemetry?.workspaceId !== workspaceId || telemetry.detector !== "BRUTE_FORCE" ||
                incident.attackType !== "BRUTE_FORCE" ||
                !destination.automaticDeviceIds.includes(telemetry.deviceId) ||
                incident.sourceIP !== telemetry.sourceIP) {
                throw reject(403, "Automatic firewall response is not authorized");
            }
            const playbook = await ResponsePlaybook.findOne({
                where: {
                    id: playbookId, workspaceId, enabled: true, action,
                    triggerType: incident.attackType, severity: incident.severity, firewallApproved: true
                },
                transaction, lock: transaction.LOCK.UPDATE
            });
            if (!playbook) throw reject(403, "Firewall playbook is not approved");
            playbookName = playbook.name;
        }
        if (await blockedExecution(integration, transaction)) {
            throw reject(409, "Firewall has an in-progress response or needs operator reconciliation");
        }

        const latest = await ResponseAction.findOne({
            where: { ...scope(integration), target, status: "SUCCESS" },
            order: [["id", "DESC"]], transaction
        });
        const duplicate = action === "BLOCK_IP" && latest?.action === "BLOCK_IP";
        if (action === "UNBLOCK_IP" && (latest?.action !== "BLOCK_IP" || latest.incidentId !== incident.id)) {
            throw reject(409, "Unblock requires a verified SIEM block from this incident");
        }

        const response = await ResponseAction.create({
            ...scope(integration), incidentId: incident.id, action, target, performedBy: actorId || null,
            status: "PENDING",
            details: {
                mode: automatic ? "AUTOMATIC" : "MANUAL",
                actor: automatic ? "AUTOMATION_ENGINE" : actorId,
                playbookId: playbookId ?? null,
                playbook: playbookName,
                reason: reason?.trim() ?? null,
                simulated: false,
                verification: "PENDING"
            }
        }, { transaction });
        return { response, destination, duplicate };
    });

    const { response, destination, duplicate } = claim;
    const result = duplicate
        ? { status: "SKIPPED", verification: "NOT_CHECKED", message: "An active SIEM block already exists" }
        : await firewall.change(destination, action, target).catch(() => ({
        status: "UNCERTAIN", verification: "UNAVAILABLE", error: "Firewall execution could not be confirmed"
    }));
    if (action === "UNBLOCK_IP" && result.status === "SKIPPED" && result.verification === "ABSENT") {
        result.status = "SUCCESS";
    }

    try {
        await sequelize.transaction(async transaction => {
            const incident = await scopedIncident(workspaceId, incidentId, transaction);
            await response.update({
                status: result.status,
                details: { ...response.details, verification: result.verification,
                    error: result.error ?? null, message: result.message ?? null,
                    completedAt: new Date().toISOString() }
            }, { transaction });
            if (result.status === "SUCCESS" && !FINAL.has(incident.status)) {
                if (action === "BLOCK_IP" && result.verification === "PRESENT") incident.status = "CONTAINED";
                if (action === "UNBLOCK_IP" && result.verification === "ABSENT" && incident.status === "CONTAINED") {
                    incident.status = "INVESTIGATING";
                }
            }
            incident.timeline = [...(incident.timeline || []), {
                action: "FIREWALL_RESPONSE",
                responseAction: action,
                responseActionId: response.id,
                firewallIntegrationId: response.firewallIntegrationId,
                target,
                user: automatic ? "AUTOMATION_ENGINE" : String(actorId),
                status: result.status,
                verification: result.verification,
                time: new Date()
            }];
            await incident.save({ transaction });
        });
    } catch {
        return {
            status: "UNCERTAIN", verification: "UNAVAILABLE", responseActionId: response.id,
            error: "Response finalization could not be confirmed. Review the audit record before retrying."
        };
    }
    return { ...result, responseActionId: response.id };
}

module.exports = { FIREWALL_ACTIONS, approvedDestination, blockedExecution, executeFirewallResponse, reject, scope };
