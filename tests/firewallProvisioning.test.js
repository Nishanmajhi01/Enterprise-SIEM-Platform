const test = require("node:test");
const assert = require("node:assert/strict");
const { loadProvisioning, validateTarget } = require("../services/firewallProvisioning");
const { parseTable } = require("../services/pfSenseFirewall");

const destination = {
    workspaceId: "17a42abd-3dcf-43ec-b41a-6aa508e457c2",
    host: "192.0.2.10", port: 22, user: "nexus",
    credentialRef: "test", identityFile: "/tmp/fixture",
    hostKey: "ssh-ed25519 " + "A".repeat(68),
    protectedIPs: ["192.0.2.1"], automaticDeviceIds: []
};

test("firewall provisioning rejects shared destinations and credential paths", () => {
    const workspaceId = "47a42abd-3dcf-43ec-b41a-6aa508e457c2";
    const second = {
        ...destination, workspaceId, host: "192.0.2.11",
        hostKey: "ssh-ed25519 " + "B".repeat(68), identityFile: "/tmp/fixture2"
    };
    assert.equal(loadProvisioning(JSON.stringify([destination, second])).size, 2);
    for (const key of ["host", "hostKey", "identityFile"]) {
        assert.throws(() => loadProvisioning(JSON.stringify([destination, { ...second, [key]: destination[key] }])));
    }
    assert.throws(() => loadProvisioning(JSON.stringify([{ ...destination, host: "pfsense.internal" }])));
    assert.throws(() => loadProvisioning(JSON.stringify([{ ...destination, user: "root;whoami" }])));
    assert.throws(() => loadProvisioning(JSON.stringify([{ ...destination, identityFile: "/tmp/%h" }])));
    assert.equal(loadProvisioning(undefined).size, 0);
});

test("firewall targets require canonical IPv4 and reject protected addresses", () => {
    for (const ip of ["192.0.2.1", "127.1.2.3", "169.254.1.1", "0.0.0.0", "224.0.0.1", "255.255.255.255"]) {
        assert.match(validateTarget(ip, destination.protectedIPs), /Protected or reserved/);
    }
    for (const ip of [null, "::ffff:192.0.2.1", "192.0.2.1/32", "192.0.002.1", "192.0.2.5;id"]) {
        assert.match(validateTarget(ip, destination.protectedIPs), /canonical IPv4/);
    }
    assert.equal(validateTarget("192.0.2.8", destination.protectedIPs), null);
});

test("only a valid table reply establishes exact host membership", () => {
    assert.deepEqual([...parseTable("NEXUS_TABLE_V1\n192.0.2.8\n192.0.2.81/32\n")], ["192.0.2.8", "192.0.2.81"]);
    assert.equal(parseTable("NEXUS_TABLE_V1\n\n").size, 0);
    for (const invalid of ["", "shell output", "NEXUS_TABLE_V1\n192.0.2.8/24", "NEXUS_TABLE_V1\n::1"]) {
        assert.throws(() => parseTable(invalid));
    }
});
