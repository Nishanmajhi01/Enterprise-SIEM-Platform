const { sequelize } = require("../config/database");
const { FIREWALL_ACTIONS } = require("../services/firewallResponse");

function firewallAction(action) {
    return FIREWALL_ACTIONS.has(String(action ?? "").trim().toUpperCase());
}

function forbidden(req, ...actions) {
    return req.workspaceRole !== "ADMIN" && actions.some(firewallAction);
}

const ResponsePlaybook = require("../models/ResponsePlaybook");


exports.createPlaybook = async (req, res) => {

    try {

        const {
            name,
            triggerType,
            incidentId,
            severity,
            action,
            enabled,
            firewallApproved
        } = req.body || {};

        if (forbidden(req, action)) {
            return res.status(403).json({ error: "Workspace administrator approval is required for firewall playbooks" });
        }
        const playbook = await ResponsePlaybook.create({
            workspaceId: req.workspaceId,
            name,
            triggerType,
            incidentId,
            severity,
            action,
            enabled,
            firewallApproved: req.workspaceRole === "ADMIN" && action === "BLOCK_IP" &&
                triggerType === "BRUTE_FORCE" && severity === "HIGH" && firewallApproved === true
        });

        res.json({
            success: true,
            playbook
        });

    } catch (error) {

        res.status(500).json({
            error: error.message
        });

    }

};

exports.getPlaybooks = async(req,res)=>{

try{

const playbooks =
await ResponsePlaybook.findAll({
    where: {
        workspaceId: req.workspaceId
    }
});


res.json({

success:true,

playbooks

});


}
catch(error){

res.status(500).json({

error:error.message

});

}

};


exports.updatePlaybook = async (req, res) => {

    try {

        const allowedFields = [
            "name",
            "triggerType",
            "severity",
            "action",
            "enabled"
        ];

        const updates = {};

        for (const field of allowedFields) {
            if (Object.prototype.hasOwnProperty.call(req.body || {}, field)) {
                updates[field] = req.body[field];
            }
        }

        const result = await sequelize.transaction(async transaction => {
            const playbook = await ResponsePlaybook.findOne({
                where: { id: req.params.id, workspaceId: req.workspaceId },
                transaction, lock: transaction.LOCK.UPDATE
            });
            if (!playbook) return { status: 404, error: "Playbook not found" };
            if (forbidden(req, playbook.action, updates.action)) {
                return { status: 403, error: "Only workspace administrators can edit firewall playbooks" };
            }
            if (firewallAction(playbook.action) || firewallAction(updates.action)) {
                updates.firewallApproved = (updates.action ?? playbook.action) === "BLOCK_IP" &&
                    (updates.triggerType ?? playbook.triggerType) === "BRUTE_FORCE" &&
                    (updates.severity ?? playbook.severity) === "HIGH" &&
                    req.body?.firewallApproved === true;
            }
            await playbook.update(updates, { transaction });
            return { status: 200, success: true, playbook };
        });
        res.status(result.status).json(result);
    } catch {
        res.status(500).json({ error: "Unable to update playbook" });
    }
};

exports.togglePlaybook = async (req, res) => {
    try {
        const result = await sequelize.transaction(async transaction => {
            const playbook = await ResponsePlaybook.findOne({
                where: { id: req.params.id, workspaceId: req.workspaceId },
                transaction, lock: transaction.LOCK.UPDATE
            });
            if (!playbook) return { status: 404, error: "Playbook not found" };
            if (forbidden(req, playbook.action)) {
                return { status: 403, error: "Only workspace administrators can toggle firewall playbooks" };
            }
            await playbook.update({ enabled: !playbook.enabled }, { transaction });
            return { status: 200, success: true, playbook };
        });
        res.status(result.status).json(result);
    } catch {
        res.status(500).json({ error: "Unable to toggle playbook" });
    }
};
