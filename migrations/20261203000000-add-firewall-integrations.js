"use strict";

module.exports = {
    async up(query, types) {
        await query.sequelize.transaction(async transaction => {
            const options = { transaction };
            await query.addColumn("ResponsePlaybooks", "firewallApproved", {
                type: types.BOOLEAN, allowNull: false, defaultValue: false
            }, options);
            await query.createTable("FirewallIntegrations", {
                id: { type: types.UUID, primaryKey: true },
                workspaceId: {
                    type: types.UUID, allowNull: false, unique: true,
                    references: { model: "Workspaces", key: "id" }, onDelete: "RESTRICT"
                },
                destinationBinding: { type: types.STRING(64), allowNull: false },
                name: { type: types.STRING(100), allowNull: false },
                type: { type: types.STRING, allowNull: false, defaultValue: "pfSense" },
                enabled: { type: types.BOOLEAN, allowNull: false, defaultValue: false },
                automatic: { type: types.BOOLEAN, allowNull: false, defaultValue: false },
                protectedIPs: { type: types.JSONB, allowNull: false, defaultValue: [] },
                createdAt: { type: types.DATE, allowNull: false },
                updatedAt: { type: types.DATE, allowNull: false }
            }, options);
            await query.addConstraint("FirewallIntegrations", {
                fields: ["workspaceId", "id"], type: "unique",
                name: "firewall_workspace_identity", transaction
            });
            await query.addColumn("ResponseActions", "firewallIntegrationId", {
                type: types.UUID, allowNull: true
            }, options);
            await query.addConstraint("ResponseActions", {
                fields: ["workspaceId", "firewallIntegrationId"], type: "foreign key",
                references: { table: "FirewallIntegrations", fields: ["workspaceId", "id"] },
                onDelete: "RESTRICT", name: "response_firewall_workspace_fk", transaction
            });
            await query.addIndex("ResponseActions", ["workspaceId", "firewallIntegrationId", "id"], options);
        });
    },
    async down(query) {
        await query.sequelize.transaction(async transaction => {
            await query.removeConstraint("ResponseActions", "response_firewall_workspace_fk", { transaction });
            await query.removeColumn("ResponseActions", "firewallIntegrationId", { transaction });
            await query.dropTable("FirewallIntegrations", { transaction });
            await query.removeColumn("ResponsePlaybooks", "firewallApproved", { transaction });
        });
    }
};
