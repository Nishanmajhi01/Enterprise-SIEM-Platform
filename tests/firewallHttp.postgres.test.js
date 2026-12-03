const { test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { once } = require("node:events");

const connection = process.env.SIEM_FIREWALL_TEST_DATABASE_URL;

test("firewall migration, HTTP isolation, audit and execution", { skip: !connection, timeout: 30000 }, async t => {
    const database = new URL(connection);
    assert.match(database.hostname, /^(127\.0\.0\.1|localhost)$/);
    const databaseName = database.pathname.slice(1);
    assert.match(databaseName, /^nexus_firewall_test_[a-z0-9_]+$/);
    Object.assign(process.env, {
        DB_HOST: database.hostname, DB_PORT: database.port, DB_NAME: databaseName,
        DB_USER: decodeURIComponent(database.username), DB_PASSWORD: decodeURIComponent(database.password),
        JWT_SECRET: randomUUID(), SIEM_FIREWALL_WRITE_ENABLED: "false"
    });
    const workspace = randomUUID();
    const otherWorkspace = randomUUID();
    const provisioning = {
        workspaceId: workspace, host: "192.0.2.2", port: 22, user: "nexus",
        credentialRef: "safe-reference", identityFile: "/tmp/secret-firewall-fixture",
        hostKey: "ssh-ed25519 " + "A".repeat(68), protectedIPs: ["192.0.2.1"], automaticDeviceIds: [42]
    };
    process.env.SIEM_FIREWALL_PROVISIONING = JSON.stringify([provisioning]);

    // Mock the SSH process. Route authorization, response writes and locking use PostgreSQL.
    const ssh = require("node:child_process");
    const table = new Set();
    let behavior = "normal";
    let readsAfterWrite = false;
    let addCount = 0;
    let pauseWrite;
    let releaseWrite;
    t.mock.method(ssh, "execFile", (file, args, options, callback) => {
        assert.equal(file, "/usr/bin/ssh");
        assert.equal(options.timeout, 8000);
        assert.ok(args.includes("-oStrictHostKeyChecking=yes"));
        assert.ok(args.includes("-oIdentityAgent=none"));
        assert.equal(args.at(-2), "nexus@192.0.2.2");
        const [, operation, ip] = args.at(-1).split(" ");
        if (operation === "list") {
            if (behavior === "read-failed" || (behavior === "verify-failed" && readsAfterWrite)) {
                callback(new Error(provisioning.identityFile));
            } else {
                callback(null, "NEXUS_TABLE_V1\n" + [...table].join("\n"), "");
            }
            return;
        }
        if (operation === "add") addCount++;
        if (behavior !== "mismatch") {
            if (operation === "add") table.add(ip);
            else table.delete(ip);
        }
        readsAfterWrite = true;
        if (behavior === "pause") {
            releaseWrite = () => callback(null, "NEXUS_OK_V1", "");
            pauseWrite();
        } else {
            callback(null, "NEXUS_OK_V1", "");
        }
    });

    const express = require("express");
    const jwt = require("jsonwebtoken");
    const { DataTypes } = require("sequelize");
    const { sequelize } = require("../config/database");
    const Workspace = require("../models/Workspace");
    const User = require("../models/User");
    const WorkspaceMembership = require("../models/WorkspaceMembership");
    const Incident = require("../models/Incident");
    const ResponsePlaybook = require("../models/ResponsePlaybook");
    const ResponseAction = require("../models/ResponseAction");
    const { deviceTelemetry } = require("../services/firewallProvisioning");
    const { executePlaybook } = require("../services/playbookEngine");
    const migration = require("../migrations/20261203000000-add-firewall-integrations");
    const app = express();
    app.use(express.json());
    app.use("/firewalls", require("../routes/firewallRoutes"));
    app.use("/incidents", require("../routes/incidentRoutes"));
    app.use("/playbooks", require("../routes/playbookRoutes"));
    const server = app.listen(0, "127.0.0.1");
    t.after(async () => {
        server.closeAllConnections();
        await new Promise(resolve => server.close(resolve));
        await sequelize.close();
    });
    await once(server, "listening");

    async function api(user, method, path, body, workspaceId = workspace) {
        const response = await fetch(`http://127.0.0.1:${server.address().port}${path}`, {
            method,
            headers: {
                Authorization: `Bearer ${jwt.sign({ id: user.id, role: "ADMIN" }, process.env.JWT_SECRET)}`,
                "X-Workspace-Id": workspaceId, "Content-Type": "application/json"
            },
            body: body === undefined ? undefined : JSON.stringify(body)
        });
        const data = await response.json();
        assert.doesNotMatch(JSON.stringify(data), /secret-firewall-fixture|ssh-ed25519|destinationBinding/);
        return { status: response.status, data };
    }

    const query = sequelize.getQueryInterface();
    // Build a minimal pre-migration schema in a newly created disposable database.
    assert.deepEqual(await query.showAllTables(), []);
    for (const model of [Workspace, User, WorkspaceMembership, Incident, ResponseAction, ResponsePlaybook]) {
        await model.sync();
    }
    await query.removeColumn("ResponseActions", "firewallIntegrationId");
    await query.removeColumn("ResponsePlaybooks", "firewallApproved");
    for (const [id, slug] of [[workspace, "one"], [otherWorkspace, "two"]]) {
        await Workspace.create({ id, name: slug, slug, type: "ORGANIZATION", status: "ACTIVE" });
    }
    const newIncident = (sourceIP, workspaceId = workspace, attackType = "BRUTE_FORCE") => Incident.create({
        workspaceId, sourceIP, attackType, title: "Test", severity: "HIGH"
    });
    const primary = await newIncident("192.0.2.55");
    const foreign = await newIncident("192.0.2.56", otherWorkspace);
    const [legacy] = await query.bulkInsert("ResponseActions", [{
        workspaceId: workspace, incidentId: primary.id, action: "BLOCK_IP", target: primary.sourceIP, status: "SUCCESS",
        createdAt: new Date(), updatedAt: new Date()
    }], { returning: ["id"] });
    await migration.up(query, DataTypes);

    async function member(role, workspaceId = workspace, username = role) {
        const user = await User.create({ username, email: username + "@example.invalid", password: "fixture" });
        await WorkspaceMembership.create({ id: randomUUID(), userId: user.id, workspaceId, role, status: "ACTIVE" });
        return user;
    }
    const admin = await member("ADMIN");
    const analyst = await member("ANALYST");
    const viewer = await member("VIEWER");
    const otherAdmin = await member("ADMIN", otherWorkspace, "other");
    const settings = { name: "Lab", enabled: false, automatic: false, protectedIPs: ["192.0.2.99"] };

    await t.test("deployment defaults, destination scope and role enforcement", async () => {
        assert.equal((await api(admin, "GET", "/firewalls", undefined, otherWorkspace)).status, 403);
        assert.equal((await api(analyst, "PUT", "/firewalls", settings)).status, 403);
        assert.equal((await api(viewer, "GET", "/firewalls/response-options")).status, 403);
        assert.equal((await api(otherAdmin, "PUT", "/firewalls", { ...settings, host: provisioning.host }, otherWorkspace)).status, 409);
        assert.equal((await api(otherAdmin, "POST", "/firewalls/test", { host: provisioning.host }, otherWorkspace)).status, 409);
        assert.equal((await api(otherAdmin, "GET", "/firewalls", undefined, otherWorkspace)).data.history.length, 0);
        assert.equal((await api(admin, "PUT", "/firewalls", { ...settings, host: "169.254.169.254" })).status, 200);
        const configuration = (await api(admin, "GET", "/firewalls")).data;
        assert.equal(configuration.connection.host, provisioning.host);
        assert.equal(configuration.connection.credentialRef, provisioning.credentialRef);
        assert.equal(configuration.history.length, 0);
        assert.equal((await api(analyst, "POST", "/firewalls/test")).status, 403);
        assert.equal((await api(admin, "POST", "/firewalls/test")).data.status, "REACHABLE");
    });
    const integrationId = (await api(admin, "GET", "/firewalls")).data.integration.id;
    const act = (user, incident, overrides) => api(user, "PATCH", `/incidents/${incident.id}/contain`, {
        integrationId, action: "BLOCK_IP", target: incident.sourceIP, reason: "Verified test reason", ...overrides
    });

    await t.test("validation and kill switch precede any firewall mutation", async () => {
        assert.equal((await act(viewer, primary)).status, 403);
        assert.equal((await act(admin, foreign)).status, 404);
        assert.equal((await act(analyst, primary, { integrationId: randomUUID() })).status, 404);
        assert.match((await act(analyst, primary)).data.message, /integration is disabled/);
        await api(admin, "PUT", "/firewalls", { ...settings, enabled: true });
        assert.match((await act(analyst, primary)).data.message, /platform operator/);
        process.env.SIEM_FIREWALL_WRITE_ENABLED = "true";
        assert.equal((await act(analyst, primary, { target: "192.0.2.55;id" })).status, 400);
        for (const protectedIP of ["192.0.2.1", "192.0.2.2", "192.0.2.99"]) {
            const protectedIncident = await newIncident(protectedIP);
            assert.match((await act(analyst, protectedIncident)).data.message, /Protected/);
        }
        assert.equal(addCount, 0);
        await assert.rejects(ResponseAction.create({
            workspaceId: otherWorkspace, firewallIntegrationId: integrationId, incidentId: foreign.id, action: "BLOCK_IP"
        }), { name: "SequelizeForeignKeyConstraintError" });
    });

    await t.test("manual block, duplicate and unblock preserve verified history", async () => {
        const block = await act(analyst, primary);
        assert.equal(block.data.status, "SUCCESS");
        assert.equal(block.data.verification, "PRESENT");
        await primary.reload();
        assert.equal(primary.status, "CONTAINED");
        assert.equal(primary.timeline.at(-1).responseActionId, block.data.responseActionId);
        const duplicate = await act(analyst, primary);
        assert.equal(duplicate.data.status, "SKIPPED");
        assert.equal(addCount, 1);
        const wrongIncident = await newIncident(primary.sourceIP);
        assert.equal((await act(admin, wrongIncident, { action: "UNBLOCK_IP" })).status, 409);
        assert.equal((await act(admin, primary, { action: "UNBLOCK_IP" })).data.verification, "ABSENT");
        await primary.reload();
        assert.equal(primary.status, "INVESTIGATING");
        const { history } = (await api(admin, "GET", "/firewalls")).data;
        assert.deepEqual(history.map(item => item.status), ["SUCCESS", "SKIPPED", "SUCCESS"]);
        assert.equal(history.at(-1).details.reason, "Verified test reason");
        assert.equal(history.at(-1).performedBy, analyst.id);
    });

    await t.test("automatic blocking requires a verified detector, enabled integration and approved playbook", async () => {
        const form = { name: "Block lab", triggerType: "BRUTE_FORCE", severity: "HIGH", action: "BLOCK_IP", enabled: true };
        assert.equal((await api(analyst, "POST", "/playbooks", form)).status, 403);
        const playbook = (await api(admin, "POST", "/playbooks", form)).data.playbook;
        assert.equal((await api(analyst, "PUT", `/playbooks/${playbook.id}`, { firewallApproved: true })).status, 403);
        const auto = await newIncident("192.0.2.60");
        const run = () => deviceTelemetry.run({
            workspaceId: workspace, deviceId: 42, sourceIP: auto.sourceIP, detector: "BRUTE_FORCE"
        }, () => executePlaybook(auto));
        assert.equal((await run()).result.status, "SKIPPED");
        await api(admin, "PUT", "/firewalls", { ...settings, enabled: true, automatic: true });
        assert.equal((await run()).result.status, "SKIPPED");
        assert.equal((await api(admin, "PUT", `/playbooks/${playbook.id}`, { firewallApproved: true })).data.playbook.firewallApproved, true);
        assert.equal((await executePlaybook(auto)).result.status, "SKIPPED");
        assert.equal((await run()).result.status, "SUCCESS");
        assert.equal(auto.status, "CONTAINED");
        const ddos = await newIncident("192.0.2.61", workspace, "DDOS");
        assert.equal(await executePlaybook(ddos), null);
        const { history } = (await api(admin, "GET", "/firewalls")).data;
        assert.equal(history[0].details.actor, "AUTOMATION_ENGINE");
    });

    await t.test("concurrent and unverified writes fail closed", async () => {
        const concurrent = await newIncident("192.0.2.63");
        behavior = "pause";
        const writing = new Promise(resolve => { pauseWrite = resolve; });
        const first = act(admin, concurrent);
        await Promise.race([writing, first.then(() => assert.fail("Firewall write never started"))]);
        assert.equal((await act(admin, concurrent)).status, 409);
        releaseWrite();
        assert.equal((await first).data.status, "SUCCESS");
        const failure = await newIncident("192.0.2.64");
        behavior = "read-failed";
        assert.equal((await act(analyst, failure)).status, 502);
        behavior = "mismatch";
        assert.equal((await act(analyst, failure)).data.verification, "ABSENT");
        behavior = "verify-failed";
        readsAfterWrite = false;
        const uncertain = await act(analyst, failure);
        assert.equal(uncertain.status, 202);
        assert.equal(uncertain.data.status, "UNCERTAIN");
        await failure.reload();
        assert.equal(failure.status, "OPEN");
        assert.equal((await act(analyst, failure)).status, 409);
    });

    await t.test("down migration preserves existing response rows", async () => {
        await migration.down(query, DataTypes);
        const [rows] = await sequelize.query('SELECT "target" FROM "ResponseActions" WHERE "id" = $1', { bind: [legacy.id] });
        assert.equal(rows[0].target, primary.sourceIP);
        assert.equal((await query.showAllTables()).includes("FirewallIntegrations"), false);
    });
});
