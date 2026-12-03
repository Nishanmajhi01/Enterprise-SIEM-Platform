const test = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { deviceTelemetry } = require("../services/firewallProvisioning");

test("only distinct fresh Windows failed logons from one authenticated collector mark an alert for automation", async () => {
    const modulePath = require.resolve("../services/alertService");
    const alerts = [];
    require.cache[modulePath] = {
        id: modulePath, filename: modulePath, loaded: true,
        exports: { async createSecurityAlert() { alerts.push(deviceTelemetry.getStore()); } }
    };
    const detect = require("../detection/bruteForce");
    const workspaceId = randomUUID();
    const sourceIP = "192.0.2.17";
    const event = { workspaceId, sourceIP, eventType: "WINDOWS_SECURITY_4625" };
    const trusted = { workspaceId, sourceIP, deviceId: 11, windowsFailedLogin: true, eventTime: Date.now() };
    const send = (recordId, overrides = {}) => deviceTelemetry.run(
        { ...trusted, recordId, ...overrides }, () => detect(event)
    );

    for (let index = 0; index < 4; index++) await detect(event);
    await send(1);
    await send(1);
    await send(2, { deviceId: 12 });
    await send(2, { eventTime: Date.now() - 300000 });
    // The stale event can still contribute to detection, but never to automation.
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0]?.detector, undefined);
    for (const recordId of [2, 3, 4, 5]) await send(recordId);
    assert.equal(alerts.length, 2);
    assert.equal(alerts[1].detector, "BRUTE_FORCE");
    assert.equal(alerts[1].deviceId, 11);
    for (const recordId of [1, 2, 3, 4, 5, 6]) await send(recordId);
    assert.equal(alerts.length, 2);
});
