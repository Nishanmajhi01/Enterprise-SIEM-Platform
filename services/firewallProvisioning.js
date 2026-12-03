const { createHash } = require("node:crypto");
const { isIPv4 } = require("node:net");
const { isAbsolute } = require("node:path");
const { AsyncLocalStorage } = require("node:async_hooks");

const deviceTelemetry = new AsyncLocalStorage();
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function loadProvisioning(raw) {
    const entries = JSON.parse(raw || "[]");
    if (!Array.isArray(entries)) throw new Error("Invalid firewall provisioning");

    const workspaces = new Map();
    const hosts = new Set();
    const hostKeys = new Set();
    const identities = new Set();
    for (const entry of entries) {
        const validPath = value => typeof value === "string" && isAbsolute(value) && !/[\s%]/.test(value);
        if (!entry || !uuid.test(entry.workspaceId) || validateTarget(entry.host, []) ||
            !Number.isInteger(entry.port) || entry.port < 1 || entry.port > 65535 ||
            !/^[a-z_][a-z0-9_-]{0,31}$/.test(entry.user || "") ||
            !/^[a-zA-Z0-9_-]{1,64}$/.test(entry.credentialRef || "") ||
            !validPath(entry.identityFile) ||
            typeof entry.hostKey !== "string" || !/^ssh-ed25519 [A-Za-z0-9+/]{68} *$/.test(entry.hostKey) ||
            !Array.isArray(entry.protectedIPs) || !entry.protectedIPs.length ||
            !entry.protectedIPs.every(ip => typeof ip === "string" && isIPv4(ip)) ||
            !Array.isArray(entry.automaticDeviceIds) ||
            !entry.automaticDeviceIds.every(id => Number.isSafeInteger(id) && id > 0)) {
            throw new Error("Invalid firewall provisioning");
        }
        const workspaceId = entry.workspaceId.toLowerCase();
        const hostKey = entry.hostKey.trim();
        if (workspaces.has(workspaceId) || hosts.has(entry.host) || hostKeys.has(hostKey) ||
            identities.has(entry.identityFile)) {
            throw new Error("Firewall provisioning must use dedicated workspace boundaries");
        }
        workspaces.set(workspaceId, { ...entry, hostKey });
        hosts.add(entry.host);
        hostKeys.add(hostKey);
        identities.add(entry.identityFile);
    }
    return workspaces;
}

let provisioning;
function destinationFor(workspaceId) {
    provisioning ??= loadProvisioning(process.env.SIEM_FIREWALL_PROVISIONING);
    return provisioning.get(workspaceId);
}

function bindingFor(destination) {
    return createHash("sha256").update(JSON.stringify([
        destination.host, destination.port, destination.user, destination.hostKey, destination.credentialRef
    ])).digest("hex");
}

function validateTarget(ip, protectedIPs) {
    if (typeof ip !== "string" || !isIPv4(ip)) return "A canonical IPv4 address is required";
    const [first, second] = ip.split(".").map(Number);
    if (first === 0 || first === 127 || first >= 224 || (first === 169 && second === 254) ||
        protectedIPs.includes(ip)) return "Protected or reserved IP address";
    return null;
}

module.exports = { bindingFor, destinationFor, deviceTelemetry, loadProvisioning, uuid, validateTarget };
