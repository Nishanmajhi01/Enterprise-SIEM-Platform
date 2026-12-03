const net = require("node:net");
const { deviceTelemetry } = require("../services/firewallProvisioning");
const {
    createSecurityAlert
} = require("../services/alertService");


// Temporary in-memory failed-login tracker.
// Key = source IP
// Value = failed login records observed in the current window.
const attempts = new Map();
const pendingAlerts = new Set();
const MAX_TRACKERS = 10000;

// Remove expired counters to avoid unbounded memory growth.
function pruneExpiredAttempts(now) {
    for (const [key, timestamps] of attempts) {
        const recent = timestamps.filter(attempt => now - attempt.time <= WINDOW_MS);
        if (recent.length === 0) attempts.delete(key);
        else if (recent.length !== timestamps.length) attempts.set(key, recent);
    }
}


// 5 failed logins within 2 minutes
const THRESHOLD = 5;
const WINDOW_MS = 2 * 60 * 1000;


async function detectBruteForce(event) {

    const workspaceId = event?.workspaceId;

    if (
        typeof workspaceId !== "string" ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(workspaceId)
    ) {
        throw new Error(
            "Valid workspace ID required for brute-force detection"
        );
    }


    /*
    ==========================================
    Only process REAL failed-login events
    ==========================================
    */

    const isFailedLogin =
        event.eventType === "WINDOWS_SECURITY_4625" ||
        event.attackType === "FAILED_LOGIN";

    if (!isFailedLogin) {
        return null;
    }


    /*
    ==========================================
    Validate source IP
    ==========================================
    */

    const ip = event.sourceIP;
    const telemetry = deviceTelemetry.getStore();
    const now = Date.now();
    const deviceId = telemetry?.workspaceId === workspaceId && telemetry.sourceIP === ip &&
        telemetry.windowsFailedLogin && event.eventType === "WINDOWS_SECURITY_4625" &&
        Number.isSafeInteger(telemetry.recordId) && telemetry.recordId > 0 &&
        telemetry.eventTime >= now - WINDOW_MS && telemetry.eventTime <= now + 10000
        ? telemetry.deviceId : null;
    const attemptKey = `${workspaceId}:${deviceId ?? "unverified"}:${ip}`;

    if (
        !ip ||
        net.isIP(ip) === 0 ||
        ip === "::1" ||
        ip.startsWith("127.") ||
        ip.toLowerCase().startsWith("::ffff:127.")
    ) {
        return null;
    }


    /*
    ==========================================
    Record failed-login attempt
    ==========================================
    */

    pruneExpiredAttempts(now);
    if (pendingAlerts.has(attemptKey)) return null;
    // Cap distinct sources to prevent unbounded state growth under spoofed traffic.
    if (!attempts.has(attemptKey) && attempts.size >= MAX_TRACKERS) return null;
    const recent = attempts.get(attemptKey) || [];
    if (deviceId && recent.some(attempt => attempt.recordId === telemetry.recordId)) return null;
    recent.push({ time: now, recordId: deviceId ? telemetry.recordId : null, counted: true });


    /*
    ==========================================
    Keep attempts from last 2 minutes only
    ==========================================
    */

    const recentAttempts = recent.filter(attempt => attempt.counted);
    attempts.set(attemptKey, recent);

    console.log(
        `FAILED LOGIN: ${ip} | Attempts: ${recentAttempts.length}/${THRESHOLD}`
    );


    /*
    ==========================================
    Brute-force threshold reached
    ==========================================
    */

    if (recentAttempts.length < THRESHOLD) {
        return null;
    }


    /*
    ==========================================
    Create Brute-Force Alert
    ==========================================
    */

    pendingAlerts.add(attemptKey);
    try {
    const alertData = {
        workspaceId,

        title:
            "Brute Force Attack Detected",

        description:
            `${recentAttempts.length} failed login attempts detected from ${ip} within 2 minutes`,

        severity:
            "HIGH",

        sourceIP:
            ip,

        destinationIP: event.destinationIP || null,

        attackType:
            "BRUTE_FORCE",

        mitreTechnique:
            "T1110",

        tactic:
            "Credential Access",

        riskScore:
            85

    };
    const alert = deviceId
        ? await deviceTelemetry.run({ ...telemetry, detector: "BRUTE_FORCE" }, () => createSecurityAlert(alertData))
        : await createSecurityAlert(alertData);


    console.log(
        `BRUTE FORCE DETECTED: ${ip}`
    );


    /*
    ==========================================
    Reset counter after alert
    ==========================================
    */

    if (deviceId) recentAttempts.forEach(attempt => { attempt.counted = false; });
    else attempts.delete(attemptKey);
    return alert;
    } finally {
        pendingAlerts.delete(attemptKey);
    }
}


module.exports = detectBruteForce;