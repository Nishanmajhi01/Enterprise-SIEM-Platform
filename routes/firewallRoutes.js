const express = require("express");
const { isIPv4 } = require("node:net");
const { sequelize } = require("../config/database");
const FirewallIntegration = require("../models/FirewallIntegration");
const ResponseAction = require("../models/ResponseAction");
const authenticate = require("../middleware/authMiddleware");
const workspaceAuth = require("../middleware/workspaceAuth");
const rbac = require("../middleware/workspaceRbac");
const { bindingFor, destinationFor } = require("../services/firewallProvisioning");
const { approvedDestination, scope, reject } = require("../services/firewallResponse");
const firewall = require("../services/pfSenseFirewall");

const router = express.Router();

function route(handler) {
    return async (req, res) => {
        try {
            await handler(req, res);
        } catch (error) {
            res.status(error.statusCode || 500).json({ message: error.statusCode ? error.message : "Firewall request failed" });
        }
    };
}

router.use(authenticate, workspaceAuth);

router.get("/response-options", rbac("ADMIN", "ANALYST"), route(async (req, res) => {
    const integration = await FirewallIntegration.findOne({
        where: { workspaceId: req.workspaceId, enabled: true }, attributes: ["id", "name", "workspaceId", "destinationBinding"]
    });
    let option = null;
    if (integration && process.env.SIEM_FIREWALL_WRITE_ENABLED === "true") {
        try {
            approvedDestination(integration);
            option = { id: integration.id, name: integration.name };
        } catch (error) {
            if (!error.statusCode) throw error;
        }
    }
    res.json({ integration: option });
}));

router.use(rbac("ADMIN"));

router.get("/", route(async (req, res) => {
    const destination = destinationFor(req.workspaceId);
    const integration = await FirewallIntegration.findOne({
        where: { workspaceId: req.workspaceId },
        attributes: ["id", "workspaceId", "name", "type", "protectedIPs", "enabled", "automatic"]
    });
    const history = integration ? await ResponseAction.findAll({
        where: scope(integration), order: [["id", "DESC"]], limit: 100
    }) : [];
    res.json({
        integration, history,
        connection: destination ? {
            host: destination.host, port: destination.port, credentialRef: destination.credentialRef,
            protectedIPs: [...new Set([destination.host, ...destination.protectedIPs])]
        } : null
    });
}));

router.put("/", route(async (req, res) => {
    const { name, enabled, automatic, protectedIPs } = req.body || {};
    if (typeof name !== "string" || !name.trim() || name.length > 100 ||
        typeof enabled !== "boolean" || typeof automatic !== "boolean" ||
        !Array.isArray(protectedIPs) || protectedIPs.length > 256 ||
        !protectedIPs.every(ip => typeof ip === "string" && isIPv4(ip))) {
        throw reject(400, "Invalid firewall integration settings");
    }
    const destination = destinationFor(req.workspaceId);
    if (!destination) throw reject(409, "Firewall destination requires operator provisioning");
    const destinationBinding = bindingFor(destination);

    await sequelize.transaction(async transaction => {
        const values = { name: name.trim(), enabled, automatic, protectedIPs: [...new Set(protectedIPs)] };
        const [integration, created] = await FirewallIntegration.findOrCreate({
            where: { workspaceId: req.workspaceId },
            defaults: { ...values, destinationBinding }, transaction
        });
        if (!created) {
            await integration.reload({ transaction, lock: transaction.LOCK.UPDATE });
            if (integration.destinationBinding !== destinationBinding && (enabled || automatic)) {
                throw reject(409, "Firewall provisioning changed. Contact the platform operator");
            }
            if ((enabled || automatic) && await ResponseAction.findOne({
                where: { ...scope(integration), status: ["PENDING", "UNCERTAIN"] }, transaction
            })) {
                throw reject(409, "Disable the integration while the previous response is reconciled");
            }
            await integration.update(values, { transaction });
        }
    });
    res.json({ message: "Firewall settings saved" });
}));

router.post("/test", rbac("ADMIN"), route(async (req, res) => {
    const integration = await FirewallIntegration.findOne({ where: { workspaceId: req.workspaceId } });
    const destination = integration ? approvedDestination(integration) : destinationFor(req.workspaceId);
    if (!destination) throw reject(409, "Firewall destination requires operator provisioning");
    try {
        const entries = await firewall.list(destination);
        res.json({ status: "REACHABLE", activeIPs: [...entries].sort(), checkedAt: new Date().toISOString() });
    } catch {
        res.status(502).json({ status: "UNREACHABLE", message: "Verified firewall table read failed" });
    }
}));

module.exports = router;
