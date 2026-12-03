const { DataTypes } = require("sequelize");
const { sequelize } = require("../config/database");

module.exports = sequelize.define("FirewallIntegration", {
    id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
    workspaceId: { type: DataTypes.UUID, allowNull: false, unique: true },
    destinationBinding: { type: DataTypes.STRING(64), allowNull: false },
    name: { type: DataTypes.STRING(100), allowNull: false },
    type: { type: DataTypes.STRING, allowNull: false, defaultValue: "pfSense" },
    enabled: { type: DataTypes.BOOLEAN, allowNull: false, defaultValue: false },
    automatic: { type: DataTypes.BOOLEAN, allowNull: false, defaultValue: false },
    protectedIPs: { type: DataTypes.JSONB, allowNull: false, defaultValue: [] }
});
