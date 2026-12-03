const { FIREWALL_ACTIONS, executeFirewallResponse } = require("./firewallResponse");
const { deviceTelemetry } = require("./firewallProvisioning");

const ResponsePlaybook =
require("../models/ResponsePlaybook");

const ResponseAction =
require("../models/ResponseAction");

const { withIncidentLock } = require("./responseLock");

const {
    executeResponse
} = require("./responseExecutor");


// ========================================================
// EXECUTE INCIDENT RESPONSE PLAYBOOK
// ========================================================

async function executePlaybook(incident) {
    if (!incident?.workspaceId) {
        throw new Error("Workspace identity required for playbook execution");
    }
    const attackType = String(incident.attackType || "").trim().toUpperCase();
    if (attackType === "DDOS") {
        console.log(`DDOS SAFETY: Automatic response disabled for incident ${incident.id}`);
        return null;
    }

    const where = {
        triggerType: incident.attackType, severity: incident.severity,
        enabled: true, workspaceId: incident.workspaceId
    };
    const trustedDetection = deviceTelemetry.getStore()?.detector === "BRUTE_FORCE";
    const approved = trustedDetection && await ResponsePlaybook.findOne({
        where: { ...where, action: "BLOCK_IP", firewallApproved: true },
        order: [["id", "ASC"]]
    });
    const playbook = approved || await ResponsePlaybook.findOne({ where });
    if (!playbook) {

        console.log(
            `No matching playbook for ${incident.attackType} / ${incident.severity}`
        );

        return null;

    }


    console.log(
        "Executing Playbook:",
        playbook.name
    );


    console.log(
        `Playbook Action: ${playbook.action}`
    );


    console.log(
        `Response Target: ${incident.sourceIP}`
    );


    // =================================================
    // EXECUTE RESPONSE
    // =================================================

    if (FIREWALL_ACTIONS.has(playbook.action)) {
        try {
            const result = await executeFirewallResponse({
                workspaceId: incident.workspaceId,
                incidentId: incident.id,
                action: playbook.action,
                target: incident.sourceIP,
                playbookId: playbook.id
            });
            await incident.reload();
            return { playbook, result };
        } catch (error) {
            if (!error.statusCode) throw error;
            console.log(`Firewall playbook skipped for incident ${incident.id}: ${error.message}`);
            return { playbook, result: { status: "SKIPPED", message: error.message } };
        }
    }

    const run = () => executeSimulatedPlaybook(incident, playbook);
    return attackType === "BRUTE_FORCE" ? withIncidentLock(incident.id, run) : run();
}

async function executeSimulatedPlaybook(incident, playbook) {
    try {
        const result =
        await executeResponse(

            playbook.action,

            incident.sourceIP

        );


        // =================================================
        // RECORD RESPONSE ACTION
        // =================================================

        const responseAction =
        await ResponseAction.create({

            workspaceId: incident.workspaceId,

            incidentId:
                incident.id,

            action:
                playbook.action,

            target:
                incident.sourceIP,

            status:
                result.success
                    ? "SUCCESS"
                    : "FAILED",

            details: {

                playbook:
                    playbook.name,

                simulated:
                    result.simulated ?? false,

                message:
                    result.message || null,

                error:
                    result.error || null

            }

        });


        // =================================================
        // UPDATE INCIDENT
        // =================================================



        incident.timeline = [

            ...(incident.timeline || []),

            {

                action:
                    result.success
                        ? "PLAYBOOK_EXECUTED"
                        : "PLAYBOOK_FAILED",

                responseAction:
                    playbook.action,

                user:
                    "AUTOMATION_ENGINE",

                playbook:
                    playbook.name,

                simulated:
                    result.simulated ?? false,

                time:
                    new Date()

            }

        ];


        await incident.save();


        // =================================================
        // LOG RESULT
        // =================================================

        if (result.success) {

            console.log(
                `PLAYBOOK SUCCESS | Incident: ${incident.id} | Action: ${playbook.action} | Target: ${incident.sourceIP} | Simulated: ${result.simulated ?? false}`
            );

        }
        else {

            console.log(
                `PLAYBOOK FAILED | Incident: ${incident.id} | Action: ${playbook.action} | Target: ${incident.sourceIP} | Error: ${result.error}`
            );

        }


        return {

            playbook,

            responseAction,

            result

        };

    }
    catch (error) {

        console.error(
            "PLAYBOOK ENGINE ERROR:",
            error.message
        );

        throw error;

    }

}

module.exports = { executePlaybook };
