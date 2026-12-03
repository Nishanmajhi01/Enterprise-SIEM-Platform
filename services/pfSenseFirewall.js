const { execFile } = require("node:child_process");
const { mkdtemp, writeFile, rm } = require("node:fs/promises");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { isIPv4 } = require("node:net");

async function request(destination, operation, ip) {
    if (!["list", "add", "delete"].includes(operation) ||
        (operation === "list" ? ip !== undefined : typeof ip !== "string" || !isIPv4(ip))) {
        throw new Error("Invalid firewall operation");
    }
    const directory = await mkdtemp(join(tmpdir(), "nexus-firewall-"));
    try {
        const knownHosts = join(directory, "known_hosts");
        await writeFile(knownHosts, `nexus-firewall ${destination.hostKey}\n`, { mode: 0o600 });
        const args = [
            "-F", "/dev/null", "-T", "-oBatchMode=yes", "-oIdentitiesOnly=yes",
            "-oIdentityAgent=none", "-oStrictHostKeyChecking=yes",
            "-oGlobalKnownHostsFile=/dev/null", `-oUserKnownHostsFile=${knownHosts}`,
            "-oHostKeyAlias=nexus-firewall", "-oHostKeyAlgorithms=ssh-ed25519",
            "-oUpdateHostKeys=no", "-oConnectTimeout=4", "-oClearAllForwardings=yes",
            "-oControlMaster=no", "-p", String(destination.port), "-i", destination.identityFile,
            "--", `${destination.user}@${destination.host}`,
            ip ? `nexus-firewall ${operation} ${ip}` : "nexus-firewall list"
        ];
        return await new Promise((resolve, reject) => {
            execFile("/usr/bin/ssh", args, {
                timeout: 8000, maxBuffer: 256 * 1024, env: { PATH: "/usr/bin:/bin", LANG: "C" }
            }, (error, stdout) => error ? reject(error) : resolve(stdout));
        });
    } finally {
        await rm(directory, { recursive: true, force: true });
    }
}

function parseTable(output) {
    const lines = output.trim().split(/\r?\n/);
    if (lines.shift() !== "NEXUS_TABLE_V1") throw new Error("Invalid firewall reply");
    const addresses = lines.map(line => line.trim().replace(/\/32$/, ""));
    if (!addresses.every(isIPv4)) throw new Error("Invalid firewall table entries");
    return new Set(addresses);
}

async function list(destination) {
    return parseTable(await request(destination, "list"));
}

async function change(destination, action, ip) {
    const block = action === "BLOCK_IP";
    let before;
    try {
        before = await list(destination);
    } catch {
        return { status: "FAILED", verification: "UNAVAILABLE", error: "Initial firewall table read failed" };
    }
    if (before.has(ip) === block) {
        return { status: "SKIPPED", verification: block ? "PRESENT" : "ABSENT",
            message: "Firewall already in the requested state" };
    }
    let acknowledged = false;
    try {
        acknowledged = (await request(destination, block ? "add" : "delete", ip)).trim() === "NEXUS_OK_V1";
    } catch {
        // A lost reply may follow an applied change. Always check membership again.
    }
    try {
        const present = (await list(destination)).has(ip);
        const verification = present ? "PRESENT" : "ABSENT";
        if (present !== block) {
            return { status: acknowledged ? "FAILED" : "UNCERTAIN", verification,
                error: "Firewall table did not reach the requested state" };
        }
        if (acknowledged) return { status: "SUCCESS", verification };
        return { status: "UNCERTAIN", verification, error: "Table state observed after an unconfirmed command" };
    } catch {
        return { status: "UNCERTAIN", verification: "UNAVAILABLE", error: "Post-change firewall verification failed" };
    }
}

module.exports = { list, change, parseTable };
