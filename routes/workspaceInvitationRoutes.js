"use strict";
const express = require("express");
const bcrypt = require("bcrypt");
const { randomUUID, createHash } = require("crypto");
const { Op } = require("sequelize");
const rateLimit = require("express-rate-limit");
const { sequelize } = require("../config/database");
const User = require("../models/User");
const Workspace = require("../models/Workspace");
const WorkspaceMembership = require("../models/WorkspaceMembership");
const EmailActionToken = require("../models/EmailActionToken");
const { issue, consume } = require("../services/emailActionTokens");
const { sendInvitationEmail, configured } = require("../services/resendEmailService");
const authenticate = require("../middleware/authMiddleware");
const workspaceAuth = require("../middleware/workspaceAuth");
const workspaceRbac = require("../middleware/workspaceRbac");
const router = express.Router();
// Separate operation budgets so sending invitations cannot exhaust acceptance.
const invitationLimiter = (limit, authenticated = false) => rateLimit({
  windowMs: 15 * 60 * 1000,
  limit,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  ...(authenticated ? { keyGenerator: req => String(req.user.id) } : {}),
  handler: (req, res) => {
    const retryAfter = Math.max(1, Math.ceil(((req.rateLimit?.resetTime?.getTime() || Date.now() + 900000) - Date.now()) / 1000));
    res.set("Retry-After", String(retryAfter));
    return res.status(429).json({ message: "Too many invitation requests. Please try again in " + retryAfter + " seconds.", retryAfter });
  }
});
const sendThrottle = invitationLimiter(8, true);
const existingThrottle = invitationLimiter(20, true);
const newThrottle = invitationLimiter(20);
const validEmail = value => typeof value === "string" && value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value.trim());
const validToken = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const roles = ["ADMIN", "ANALYST", "VIEWER"];
const ineligible = (message = "Invitation is not eligible") => { const error = new Error(message); error.code = "INVITE_INELIGIBLE"; throw error; };

router.post("/", authenticate, workspaceAuth, workspaceRbac("ADMIN"), sendThrottle, async (req, res) => {
  const { email, role = "VIEWER" } = req.body || {};
  if (!validEmail(email) || !roles.includes(role)) return res.status(400).json({ message: "Valid email and workspace role required" });
  if (!configured()) return res.status(503).json({ message: "Invitation email delivery is not configured" });
  const normalized = email.trim().toLowerCase();
  try {
    const existing = await User.findOne({ where: { email: normalized } });
    if (existing) {
      const membership = await WorkspaceMembership.findOne({ where: { workspaceId: req.workspaceId, userId: existing.id } });
      if (membership) return res.status(409).json({ message: "This user already has a membership in this workspace" });
    }
    const workspace = await Workspace.findByPk(req.workspaceId);
    if (!workspace || workspace.status !== "ACTIVE") return res.status(403).json({ message: "Workspace is not active" });
    const token = await issue({ purpose: "INVITE", email: normalized, workspaceId: workspace.id, workspaceRole: role });
    const tokenHash = createHash("sha256").update(token).digest("hex");
    try {
      await sendInvitationEmail({ to: normalized, workspaceName: workspace.name, token });
    } catch (deliveryError) {
      // Undelivered invitation links must not remain redeemable.
      try {
        await EmailActionToken.destroy({ where: { tokenHash, purpose: "INVITE" } });
      } catch (cleanupError) {
        console.error("Undelivered invitation cleanup failed:", cleanupError.message);
      }
      throw deliveryError;
    }
    // A replacement invitation supersedes older pending links for the same address and workspace.
    // Do not invalidate older links until the new email has been accepted by the provider.
    try {
      await EmailActionToken.update({ consumedAt: new Date() }, {
        where: {
          purpose: "INVITE", email: normalized, workspaceId: workspace.id,
          consumedAt: null, tokenHash: { [Op.ne]: tokenHash }
        }
      });
    } catch (revokeError) {
      // Email was already sent; do not misreport a delivery failure.
      console.error("Previous invitation revocation failed:", revokeError.message);
    }
    return res.status(202).json({ message: "Invitation email requested. Link expires in 48 hours." });
  } catch (error) {
    console.error("Workspace invitation failed:", error.message);
    return res.status(503).json({ message: "Unable to send invitation. Try again later." });
  }
});

// Existing users must sign in before joining an additional workspace.
// The authenticated account must match the email the invitation was sent to.
router.post("/accept-existing", authenticate, existingThrottle, async (req, res) => {
  const { token } = req.body || {};
  if (!validToken(token)) return res.status(400).json({ message: "Invalid or expired invitation" });
  try {
    const accepted = await sequelize.transaction(async transaction => {
      const action = await consume({ token, purpose: "INVITE", transaction });
      if (!action) { console.warn("Invitation rejected: token missing, expired or consumed"); return false; }
      const user = await User.findByPk(req.user.id, { transaction });
      if (!user || user.email.toLowerCase() !== action.email || !user.emailVerifiedAt) { console.warn("Invitation rejected: signed-in account mismatch or unverified account"); ineligible(); }
      const workspace = await Workspace.findByPk(action.workspaceId, { transaction });
      if (!workspace || workspace.status !== "ACTIVE") { console.warn("Invitation rejected: workspace missing or inactive"); ineligible(); }
      const membership = await WorkspaceMembership.findOne({ where: { workspaceId: action.workspaceId, userId: user.id }, transaction });
      if (membership) { console.warn("Invitation rejected: membership already exists"); ineligible("You already have a membership in this workspace."); }
      await WorkspaceMembership.create({
        id: randomUUID(), workspaceId: action.workspaceId, userId: user.id,
        role: action.workspaceRole, status: "ACTIVE"
      }, { transaction });
      return true;
    });
    return accepted ? res.json({ message: "Invitation accepted. Workspace access granted." }) :
      res.status(400).json({ message: "Invalid, expired, or ineligible invitation" });
  } catch (error) {
    if (error.code === "INVITE_INELIGIBLE") return res.status(400).json({ message: error.message === "Invitation is not eligible" ? "This invitation cannot be accepted. Check that you are signed in with the invited email, or request a new invitation." : error.message });
    if (error.name === "SequelizeUniqueConstraintError") return res.status(409).json({ message: "Workspace membership already exists" });
    console.error("Invitation acceptance failed:", error.message);
    return res.status(500).json({ message: "Unable to accept invitation" });
  }
});

// A new invitee chooses their own password. The invitation itself proves
// control of the destination mailbox; no password is ever sent by email.
router.post("/accept-new", newThrottle, async (req, res) => {
  const { token, username, password } = req.body || {};
  if (!validToken(token) || typeof username !== "string" || username.trim().length < 3 ||
      username.trim().length > 100 || typeof password !== "string" ||
      password.length < 12 || Buffer.byteLength(password, "utf8") > 72) {
    return res.status(400).json({ message: "Valid invitation, name, and password (12-72 UTF-8 bytes) required" });
  }
  try {
    const hash = await bcrypt.hash(password, 12);
    const accepted = await sequelize.transaction(async transaction => {
      const action = await consume({ token, purpose: "INVITE", transaction });
      if (!action) { console.warn("Invitation rejected: token missing, expired or consumed"); return false; }
      const existing = await User.findOne({ where: { email: action.email }, transaction });
      if (existing) { console.warn("Invitation rejected: invited email already has an account"); ineligible("An account already exists for this invitation. Please sign in with the invited email and reopen this link."); }
      const workspace = await Workspace.findByPk(action.workspaceId, { transaction });
      if (!workspace || workspace.status !== "ACTIVE") { console.warn("Invitation rejected: workspace missing or inactive"); ineligible(); }
      const user = await User.create({
        username: username.trim(), email: action.email, password: hash,
        role: "VIEWER", emailVerifiedAt: new Date()
      }, { transaction });
      await WorkspaceMembership.create({
        id: randomUUID(), workspaceId: action.workspaceId, userId: user.id,
        role: action.workspaceRole, status: "ACTIVE"
      }, { transaction });
      return true;
    });
    return accepted ? res.status(201).json({ message: "Invitation accepted. Please sign in." }) :
      res.status(400).json({ message: "Invalid, expired, or ineligible invitation. Existing users must sign in first." });
  } catch (error) {
    if (error.code === "INVITE_INELIGIBLE") return res.status(400).json({ message: error.message === "Invitation is not eligible" ? "This invitation cannot be accepted. Check that you are signed in with the invited email, or request a new invitation." : error.message });
    if (error.name === "SequelizeUniqueConstraintError") return res.status(409).json({ message: "Account or membership already exists" });
    console.error("New invitation acceptance failed:", error.message);
    return res.status(500).json({ message: "Unable to accept invitation" });
  }
});
module.exports = router;
