importScripts("../content/ai-sanitizer.js");
importScripts("../content/risk-engine.js");
importScripts("../content/security-auditor.js");

console.log("ThreatLens service worker started");

// =========================================================
// UNIVERSAL FALSE POSITIVE SANITIZER & AUTO-PURGE
// =========================================================
function isLegacyFalsePositiveFinding(f) {
    if (!f) return false;
    if (f.type === "POTENTIAL_SQL_INJECTION_FORM") return true;
    if (f.type === "REACT_JAVASCRIPT_URL_INJECTION") {
        const loc = f.location || f.details?.location || f.details?.items?.[0]?.location || "";
        const prev = f.preview || f.details?.preview || f.details?.items?.[0]?.preview || "";
        const reason = f.reason || f.details?.reason || f.details?.items?.[0]?.reason || "";

        if (loc === "<a> or <iframe> with javascript: URL") return true;
        if (/__doPostBack\b/i.test(prev) || /WebForm_\b/i.test(prev) || /void\s*\(\s*0\s*\)/i.test(prev) || /history\.(?:back|go)\b/i.test(prev)) return true;

        const hasDangerousSink = /(?:alert|confirm|prompt|eval|Function|document\.cookie|localStorage|sessionStorage|fetch|XMLHttpRequest|doTransferFunds)\b/i.test(prev) ||
                                /<[^>]+>|%3C|\bjavascript:/i.test(prev);
        const hasTaint = /User-controlled parameter is reflected/i.test(reason);
        if (!hasDangerousSink && !hasTaint) return true;
    }
    return false;
}

function sanitizeScanFindings(scanData) {
    if (!scanData || !Array.isArray(scanData.webVulnerabilityFindings)) return scanData;

    let modified = false;
    const filtered = scanData.webVulnerabilityFindings.filter(f => !isLegacyFalsePositiveFinding(f));
    if (filtered.length !== scanData.webVulnerabilityFindings.length) {
        modified = true;
    }
    scanData.webVulnerabilityFindings = filtered;

    if (scanData.webVulnerabilityFindings.length === 0) {
        scanData.webVulnerabilityFindings = [{
            category: "WEB_VULNERABILITY",
            type: "NO_WEB_VULNERABILITY",
            severity: "SAFE",
            reason: "No active client-side web application vulnerabilities detected"
        }];
    }

    if (modified && typeof calculateOverallRisk === "function") {
        const allFindings = [
            ...(scanData.webVulnerabilityFindings || []),
            ...(scanData.urlFindings || []),
            ...(scanData.domFindings || []),
            ...(scanData.formFindings || []),
            ...(scanData.scriptIframeFindings || []),
            ...(scanData.sensitiveDataFindings || []),
            ...(scanData.promptInjectionFindings || [])
        ];
        const recalculated = calculateOverallRisk(allFindings);
        scanData.risk = recalculated;
        if (typeof calculateCombinedRisk === "function") {
            scanData.overallRisk = calculateCombinedRisk(sanitizeRiskLevel(recalculated.level), scanData.installedExtensions || []);
        } else {
            scanData.overallRisk = recalculated.level;
        }
    }

    return scanData;
}

try {
    chrome.storage.local.get(null, (allData) => {
        const keysToUpdate = {};
        for (const [key, val] of Object.entries(allData || {})) {
            if ((key.startsWith("scan_") || key === "lastScan") && val && Array.isArray(val.webVulnerabilityFindings)) {
                const hadLegacy = val.webVulnerabilityFindings.some(f => isLegacyFalsePositiveFinding(f));
                if (hadLegacy) {
                    keysToUpdate[key] = sanitizeScanFindings(val);
                }
            }
        }
        if (Object.keys(keysToUpdate).length > 0) {
            chrome.storage.local.set(keysToUpdate).then(() => {
                console.log("ThreatLens: Auto-purged legacy false positives from storage.");
            }).catch(() => {});
        }
    });
} catch (e) {}


// =========================================================
// REAL-TIME HTTP RESPONSE SECURITY HEADERS CAPTURE
// =========================================================
const tabSecurityHeaders = new Map();

if (chrome.webRequest && chrome.webRequest.onHeadersReceived) {
    chrome.webRequest.onHeadersReceived.addListener(
        (details) => {
            if (details.type === "main_frame" && details.tabId >= 0) {
                const rawHeaders = details.responseHeaders || [];
                const headersMap = {};
                for (const h of rawHeaders) {
                    const name = (h.name || "").toLowerCase();
                    headersMap[name] = h.value || "";
                }

                const cspValue = headersMap["content-security-policy"] || headersMap["content-security-policy-report-only"] || null;
                const headerData = {
                    csp: cspValue,
                    hsts: headersMap["strict-transport-security"] || null,
                    xFrameOptions: headersMap["x-frame-options"] || null,
                    xContentTypeOptions: headersMap["x-content-type-options"] || null,
                    referrerPolicy: headersMap["referrer-policy"] || null,
                    permissionsPolicy: headersMap["permissions-policy"] || null,
                    coop: headersMap["cross-origin-opener-policy"] || null,
                    corp: headersMap["cross-origin-resource-policy"] || null,
                    server: headersMap["server"] || null,
                    xPoweredBy: headersMap["x-powered-by"] || null,
                    timestamp: Date.now()
                };

                tabSecurityHeaders.set(details.tabId, headerData);
                chrome.storage.local.set({
                    [`headers_${details.tabId}`]: headerData
                }).catch(() => {});
            }
        },
        { urls: ["<all_urls>"] },
        ["responseHeaders"]
    );
}

// Clean up tab headers and badge timers on tab close
const badgeBlinkTimers = new Map();
let cachedBaseIconBitmap = null;

async function getBaseIconBitmap() {
    if (cachedBaseIconBitmap) return cachedBaseIconBitmap;
    const iconUrl = chrome.runtime.getURL("icons/icon32.png");
    const res = await fetch(iconUrl);
    const blob = await res.blob();
    cachedBaseIconBitmap = await createImageBitmap(blob);
    return cachedBaseIconBitmap;
}

async function setColoredIconDot(tabId, dotColor) {
    try {
        const bitmap = await getBaseIconBitmap();
        const canvas = new OffscreenCanvas(32, 32);
        const ctx = canvas.getContext("2d");
        ctx.clearRect(0, 0, 32, 32);
        ctx.drawImage(bitmap, 0, 0, 32, 32);

        if (dotColor) {
            ctx.beginPath();
            ctx.arc(24, 24, 7.2, 0, Math.PI * 2);
            ctx.fillStyle = "#0f172a";
            ctx.fill();

            ctx.beginPath();
            ctx.arc(24, 24, 5.4, 0, Math.PI * 2);
            ctx.fillStyle = dotColor;
            ctx.fill();
        }

        const imageData = ctx.getImageData(0, 0, 32, 32);
        await chrome.action.setIcon({ tabId, imageData });
    } catch (e) {
        // Ignore if tab closed before icon update
    }
}

function clearBadgeBlink(tabId) {
    const timer = badgeBlinkTimers.get(tabId);
    if (timer) {
        clearInterval(timer);
        badgeBlinkTimers.delete(tabId);
    }
}

function updateActionBadge(tabId, websiteRiskLevel, reasons = []) {
    if (!chrome.action || typeof tabId !== "number" || tabId < 0) return;
    clearBadgeBlink(tabId);

    const level = String(websiteRiskLevel || "SAFE").toUpperCase();
    const topReason = Array.isArray(reasons) && reasons.length > 0 ? String(reasons[0]).slice(0, 120) : "";

    // Always keep text badge empty — pure color indicator dot only (no symbols)
    chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {});

    try {
        if (level === "CRITICAL") {
            chrome.action.setTitle({ tabId, title: `ThreatLens: CRITICAL RISK${topReason ? " — " + topReason : ""}` }).catch(() => {});
            setColoredIconDot(tabId, "#dc2626");
            let tick = 0;
            const timer = setInterval(() => {
                tick++;
                setColoredIconDot(tabId, tick % 2 === 1 ? "#ef4444" : null);
                if (tick >= 14) {
                    clearBadgeBlink(tabId);
                    setColoredIconDot(tabId, "#dc2626");
                }
            }, 380);
            badgeBlinkTimers.set(tabId, timer);
        } else if (level === "HIGH") {
            chrome.action.setTitle({ tabId, title: `ThreatLens: HIGH RISK${topReason ? " — " + topReason : ""}` }).catch(() => {});
            setColoredIconDot(tabId, "#ef4444");
            let tick = 0;
            const timer = setInterval(() => {
                tick++;
                setColoredIconDot(tabId, tick % 2 === 1 ? "#ef4444" : null);
                if (tick >= 10) {
                    clearBadgeBlink(tabId);
                    setColoredIconDot(tabId, "#ef4444");
                }
            }, 480);
            badgeBlinkTimers.set(tabId, timer);
        } else if (level === "MEDIUM") {
            chrome.action.setTitle({ tabId, title: `ThreatLens: MEDIUM RISK${topReason ? " — " + topReason : ""}` }).catch(() => {});
            setColoredIconDot(tabId, "#f59e0b");
        } else if (level === "LOW") {
            chrome.action.setTitle({ tabId, title: `ThreatLens: LOW RISK${topReason ? " — " + topReason : " (No major threats)"}` }).catch(() => {});
            setColoredIconDot(tabId, "#0ea5e9");
        } else {
            chrome.action.setTitle({ tabId, title: "ThreatLens: SAFE" }).catch(() => {});
            setColoredIconDot(tabId, "#22c55e");
        }
    } catch (e) {}
}

if (chrome.tabs && chrome.tabs.onRemoved) {
    chrome.tabs.onRemoved.addListener((tabId) => {
        tabSecurityHeaders.delete(tabId);
        clearBadgeBlink(tabId);
        chrome.storage.local.remove([`headers_${tabId}`]).catch(() => {});
    });
}


// Track tabs that currently have an AI request in progress
const aiRequestsInProgress = new Set();
const AI_RETRY_COOLDOWN = 10 * 1000;

const aiRetryCooldown =
    new Map();

// Storage helper functions returning Promises with lastError handling
function getStorage(keys) {
    return new Promise((resolve) => {
        try {
            chrome.storage.local.get(keys, (result) => {
                if (chrome.runtime.lastError) {
                    // Accessing lastError suppresses Chrome's "Unchecked runtime.lastError" log
                }
                resolve(result || {});
            });
        } catch (e) {
            resolve({});
        }
    });
}

function setStorage(data) {
    return new Promise((resolve) => {
        try {
            chrome.storage.local.set(data, () => {
                if (chrome.runtime.lastError) {
                    // Suppress Unchecked runtime.lastError and auto-recover
                    resolve(false);
                    return;
                }
                resolve(true);
            });
        } catch (e) {
            resolve(false);
        }
    });
}


chrome.storage.local.get(
    ["privacyMode", "aiEnabled", "aiConsent"],
    (settings) => {
        const updates = {};

        if (settings.privacyMode !== true) {
            updates.privacyMode = true;
        }

        // AI scanning is disabled by default for strict local security and data privacy
        if (settings.aiEnabled !== false) {
            updates.aiEnabled = false;
        }

        if (settings.aiConsent !== false) {
            updates.aiConsent = false;
        }

        if (Object.keys(updates).length > 0) {
            chrome.storage.local.set(updates);
        }
    }
);


// ==================================
// EXTENSION SECURITY ANALYSIS
// ==================================

function analyzeExtensionSecurity(extension) {

    const findings = [];

    const permissions =
        extension.permissions || [];

    const hostPermissions =
        extension.hostPermissions || [];


    // ----------------------------------
    // TABS
    // ----------------------------------

    if (permissions.includes("tabs")) {

        findings.push({
            type: "TABS_PERMISSION",
            severity: "MEDIUM",
            reason:
                "Extension can access information about browser tabs"
        });

    }


    // ----------------------------------
    // COOKIES
    // ----------------------------------

    if (permissions.includes("cookies")) {

        findings.push({
            type: "COOKIES_PERMISSION",
            severity: "HIGH",
            reason:
                "Extension can access browser cookies"
        });

    }


    // ----------------------------------
    // WEB REQUEST
    // ----------------------------------

    if (permissions.includes("webRequest")) {

        findings.push({
            type: "WEBREQUEST_PERMISSION",
            severity: "HIGH",
            reason:
                "Extension can observe web requests"
        });

    }


    // ----------------------------------
    // SCRIPTING
    // ----------------------------------

    if (permissions.includes("scripting")) {

        findings.push({
            type: "SCRIPTING_PERMISSION",
            severity: "MEDIUM",
            reason:
                "Extension can inject or execute scripts on webpages"
        });

    }


    // ----------------------------------
    // ALL URLS
    // ----------------------------------

    const hasAllURLs =
        hostPermissions.some(
            permission =>
                permission === "<all_urls>" ||
                permission === "*://*/*" ||
                permission === "http://*/*" ||
                permission === "https://*/*"
        );


    if (hasAllURLs) {

        findings.push({
            type: "ALL_URLS",
            severity: "HIGH",
            reason:
                "Extension can access a broad range of websites"
        });

    }


    // ----------------------------------
    // WEBPAGE MODIFICATION
    // ----------------------------------

    if (
        permissions.includes("scripting") ||
        hasAllURLs
    ) {

        findings.push({
            type: "WEBPAGE_MODIFICATION",
            severity: "MEDIUM",
            reason:
                "Extension may have capability to modify webpage content"
        });

    }


    // ----------------------------------
    // MULTIPLE HIGH-RISK PERMISSIONS
    // ----------------------------------

    const highRiskPermissions = [
        "cookies",
        "webRequest",
        "webRequestBlocking",
        "debugger"
    ];


    const riskyPermissionCount =
        permissions.filter(
            permission =>
                highRiskPermissions.includes(permission)
        ).length;


    if (riskyPermissionCount >= 2) {

        findings.push({
            type: "EXCESSIVE_PERMISSIONS",
            severity: "HIGH",
            reason:
                "Extension requests multiple high-impact permissions"
        });

    }


    // ----------------------------------
    // BROAD HOST ACCESS
    // ----------------------------------

    if (hostPermissions.length >= 5) {

        findings.push({
            type: "BROAD_HOST_ACCESS",
            severity: "MEDIUM",
            reason:
                "Extension requests access to multiple website origins"
        });

    }


    // ----------------------------------
    // CALCULATE EXTENSION RISK
    // ----------------------------------

    let risk = "LOW";


    if (
        findings.some(
            finding =>
                finding.severity === "HIGH"
        )
    ) {

        risk = "HIGH";

    }
    else if (
        findings.some(
            finding =>
                finding.severity === "MEDIUM"
        )
    ) {

        risk = "MEDIUM";

    }


    // ----------------------------------
    // NO SUSPICIOUS PERMISSIONS
    // ----------------------------------

    if (findings.length === 0) {

        findings.push({
            type: "NO_SUSPICIOUS_PERMISSION",
            severity: "LOW",
            reason:
                "No suspicious permission indicators detected"
        });

    }


    return {
        risk: risk,
        findings: findings
    };
}



// ==================================
// SCAN INSTALLED EXTENSIONS
// ==================================

async function scanInstalledExtensions() {

    try {

        const extensions =
            await chrome.management.getAll();


    const results =
        extensions
            .filter(
                extension =>
                    extension.type === "extension" &&
                    extension.id !== chrome.runtime.id
            )
            .map(
                extension => {

                    const analysis =
                        analyzeExtensionSecurity(
                            extension
                        );


                    return {

                        id:
                            extension.id,

                        name:
                            extension.name,

                        enabled:
                            extension.enabled,

                        permissions:
                            extension.permissions || [],

                        hostPermissions:
                            extension.hostPermissions || [],

                        risk:
                            analysis.risk,

                        findings:
                            analysis.findings
                    };

                }
            );


    await chrome.storage.local.set({

        extensionScan:
            results,

        extensionScanTimestamp:
            new Date().toISOString()

    });


    console.log(
        "ThreatLens Extension Scan:",
        results
    );


            return results;

    }
    catch (error) {

        console.error(
            "ThreatLens: Extension security scan failed:",
            error
        );

        return [];

    }
}
function isValidScanMessage(message) {

    if (!message || typeof message !== "object") {
        return false;
    }

    if (message.type !== "SCAN_RESULT") {
        return false;
    }

    if (!message.data || typeof message.data !== "object") {
        return false;
    }

    return true;
}


// ==================================
// MESSAGE LISTENER
// ==================================

chrome.runtime.onMessage.addListener(
    (message, sender, sendResponse) => {
        // ==================================
        // QUERY TAB SECURITY HEADERS (E.G. CSP)
        // ==================================
        if (message.type === "GET_SECURITY_HEADERS") {
            const tabId = message.tabId !== undefined ? message.tabId : sender.tab?.id;
            let headers = tabId !== undefined ? tabSecurityHeaders.get(tabId) : null;
            if (headers) {
                sendResponse({ success: true, headers });
            } else if (tabId !== undefined) {
                chrome.storage.local.get([`headers_${tabId}`], (res) => {
                    sendResponse({ success: true, headers: res[`headers_${tabId}`] || null });
                });
                return true;
            } else {
                sendResponse({ success: false, headers: null });
            }
            return true;
        }


        if (!message || typeof message !== "object") {
            return false;
        }

        console.log("ThreatLens Service Worker received message:", message.type);

        if (message.type === "OPEN_DASHBOARD") {
            const targetTabId = sender?.tab?.id;
            const targetUrl = sender?.tab?.url || "";
            const dashUrl = chrome.runtime.getURL("dashboard/dashboard.html")
                + (targetTabId ? `?tabId=${targetTabId}&url=${encodeURIComponent(targetUrl)}` : "");
            chrome.tabs.create({ url: dashUrl });
            sendResponse({ success: true });
            return true;
        }

        // ==================================
        // TEST AI CONNECTION
        // ==================================
        if (message.type === "TEST_AI_CONNECTION") {
            (async () => {
                try {
                    let geminiApiKey = (typeof message.apiKey === "string" ? message.apiKey : "")?.trim();
                    if (!geminiApiKey) {
                        const config = await getStorage(["geminiApiKey"]);
                        geminiApiKey = config.geminiApiKey?.trim();
                    } else {
                        await setStorage({ geminiApiKey });
                    }

                    if (!geminiApiKey) {
                        return sendResponse({ success: false, error: "No API key saved. Paste your Gemini API key and click 'Save Key' first." });
                    }

                    // Test direct Gemini API with supported candidate models
                    const models = [
                        "gemini-2.5-flash",
                        "gemini-2.0-flash",
                        "gemini-1.5-flash",
                        "gemini-3.1-flash-lite",
                        "gemini-2.0-flash-lite"
                    ];
                    let verifiedModel = null;
                    let lastErr = null;

                    for (const m of models) {
                        try {
                            const testUrl = `https://generativelanguage.googleapis.com/v1beta/models/${m}:generateContent?key=${encodeURIComponent(geminiApiKey)}`;
                            const testRes = await fetch(testUrl, {
                                method: "POST",
                                headers: { "Content-Type": "application/json" },
                                body: JSON.stringify({ contents: [{ parts: [{ text: "ping" }] }] }),
                                signal: AbortSignal.timeout(8000)
                            });
                            if (testRes.ok) {
                                verifiedModel = m;
                                break;
                            } else {
                                const err = await testRes.json().catch(() => ({}));
                                lastErr = err?.error?.message || `HTTP ${testRes.status}`;
                            }
                        } catch (e) {
                            lastErr = e.message;
                        }
                    }

                    if (verifiedModel) {
                        sendResponse({ success: true, mode: "DIRECT", message: `Gemini API connected successfully! (Model: ${verifiedModel})` });
                    } else {
                        sendResponse({ success: false, error: `Gemini validation failed: ${lastErr || "Invalid key"}` });
                    }
                } catch (err) {
                    sendResponse({ success: false, error: err.message || "Connection test failed" });
                }
            })();
            return true;
        }

        // ==================================
        // FORCE ON-DEMAND AI SCAN
        // ==================================
        if (message.type === "FORCE_AI_SCAN") {
            (async () => {
                try {
                    let targetTabId = message.tabId;
                    if (!targetTabId) {
                        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
                        targetTabId = tabs[0]?.id;
                    }
                    if (!targetTabId) throw new Error("No active browser tab found");

                    let geminiApiKey = (typeof message.apiKey === "string" ? message.apiKey : "")?.trim();
                    if (!geminiApiKey) {
                        const config = await getStorage(["geminiApiKey"]);
                        geminiApiKey = config.geminiApiKey?.trim();
                    } else {
                        await setStorage({ geminiApiKey });
                    }

                    // Require a valid Gemini API key — no local fake AI fallback
                    if (!geminiApiKey) {
                        const aiResult = {
                            success: false,
                            needsApiKey: true,
                            error: "Gemini API key not configured. Add your key in Settings to run AI analysis."
                        };
                        const toSave = { latest_ai_analysis: aiResult };
                        if (targetTabId) {
                            toSave[`ai_analysis_${targetTabId}`] = aiResult;
                        }
                        await setStorage(toSave);
                        return sendResponse({ success: false, needsApiKey: true, tabId: targetTabId, error: aiResult.error });
                    }

                    const storage = await getStorage([`scan_${targetTabId}`, "lastScan", "extensionScan"]);
                    let scan = storage[`scan_${targetTabId}`] || storage.lastScan;
                    if (!scan) {
                        scan = {
                            url: "Current Browser Tab",
                            overallRisk: "SAFE",
                            risk: { level: "SAFE" },
                            domFindings: [],
                            formFindings: [],
                            scriptIframeFindings: [],
                            urlFindings: [],
                            extensionScan: storage.extensionScan || []
                        };
                    }

                    scan.extensionScan = storage.extensionScan || [];
                    const aiPayload = buildAISecurityPayload(scan);

                    const aiResult = await requestAIAnalysis(aiPayload, targetTabId, geminiApiKey);
                    if (!aiResult || aiResult.success === false) {
                        return sendResponse({
                            success: false,
                            tabId: targetTabId,
                            error: aiResult?.error || "Gemini AI analysis failed."
                        });
                    }
                    sendResponse({ success: true, tabId: targetTabId, result: aiResult });
                } catch (err) {
                    sendResponse({ success: false, error: err.message || "AI trigger failed" });
                }
            })();
            return true;
        }

        // ==================================
        // SCAN RESULT
        // ==================================

        if (
            message.type ===
            "SCAN_RESULT"
        ) {
            if (!isValidScanMessage(message)) {
                console.warn("ThreatLens: Invalid SCAN_RESULT payload rejected");
                return false;
            }


            const tabId =
                sender.tab?.id;


            // Ignore invalid tab IDs
            if (
                tabId === undefined ||
                tabId < 0
            ) {

                return;

            }


            chrome.storage.local.get(
                ["extensionScan", `headers_${tabId}`],
                (result) => {

                    if (chrome.runtime.lastError) {

                        console.error(
                            "ThreatLens: Failed to read extension scan:",
                            chrome.runtime.lastError.message
                        );

                        return;
                    }

                    const extensionScan =
                        result.extensionScan || [];


                    // ==================================
                    // ATTACH EXTENSION SCAN
                    // ==================================

                    message.data.extensionScan =
                        extensionScan;


                    // ==================================
                    // WEBSITE RISK
                    // ==================================

                    const websiteRisk =
                        sanitizeRiskLevel(
                            message.data.risk?.level
                        );


                    // ==================================
                    // CALCULATE OVERALL RISK
                    // ==================================

                    const combinedRisk =
                        calculateCombinedRisk(
                            websiteRisk,
                            extensionScan
                        );


                    message.data.overallRisk =
                        combinedRisk;


                    // ==================================
                    // EXTENSION RISK REASONS
                    // ==================================

                    const extensionRiskReasons =
                        collectExtensionRiskReasons(
                            extensionScan
                        );


                    message.data.extensionRiskReasons =
                        extensionRiskReasons;

                    // ==================================
                    // APPLY REAL HTTP SECURITY HEADERS & CSP MITIGATION
                    // ==================================
                    const liveHeaders = tabSecurityHeaders.get(tabId) || result[`headers_${tabId}`] || null;
                    if (liveHeaders) {
                        if (!message.data.securityAudit) message.data.securityAudit = {};
                        if (!message.data.securityAudit.headerCookieAudit) message.data.securityAudit.headerCookieAudit = {};

                        if (liveHeaders.csp && typeof parseCspString === "function") {
                            const parsedHttpCsp = parseCspString(liveHeaders.csp, "HTTP Header");
                            message.data.securityAudit.headerCookieAudit.csp = parsedHttpCsp;
                            message.data.securityAudit.headerCookieAudit.missingCsp = !parsedHttpCsp.isActive;
                            if (typeof applyCspMitigations === "function") {
                                applyCspMitigations(message.data, parsedHttpCsp);
                            }
                        }
                        if (liveHeaders.hsts) {
                            message.data.securityAudit.headerCookieAudit.hsts = liveHeaders.hsts;
                        }
                        if (liveHeaders.xFrameOptions) {
                            message.data.securityAudit.headerCookieAudit.xFrameOptions = liveHeaders.xFrameOptions;
                        }
                        message.data.securityAudit.headerCookieAudit.headers = {
                            csp: liveHeaders.csp || null,
                            hsts: liveHeaders.hsts || null,
                            xFrameOptions: liveHeaders.xFrameOptions || null,
                            xContentTypeOptions: liveHeaders.xContentTypeOptions || null,
                            referrerPolicy: liveHeaders.referrerPolicy || null,
                            permissionsPolicy: liveHeaders.permissionsPolicy || null,
                            coop: liveHeaders.coop || null,
                            corp: liveHeaders.corp || null,
                            server: liveHeaders.server || null,
                            xPoweredBy: liveHeaders.xPoweredBy || null
                        };
                    } else if (message.data.securityAudit?.headerCookieAudit?.csp && typeof applyCspMitigations === "function") {
                        applyCspMitigations(message.data, message.data.securityAudit.headerCookieAudit.csp);
                    }

                    // Recalculate combined risk after CSP mitigations
                    if (typeof calculateOverallRisk === "function") {
                        const allMitigatedFindings = [
                            ...(message.data.webVulnerabilityFindings || []),
                            ...(message.data.urlFindings || []),
                            ...(message.data.domFindings || []),
                            ...(message.data.formFindings || []),
                            ...(message.data.scriptIframeFindings || []),
                            ...(message.data.sensitiveDataFindings || []),
                            ...(message.data.promptInjectionFindings || [])
                        ];
                        const recalculatedRisk = calculateOverallRisk(allMitigatedFindings);
                        message.data.risk = recalculatedRisk;
                        message.data.overallRisk = calculateCombinedRisk(sanitizeRiskLevel(recalculatedRisk.level), extensionScan);
                    }

                    // ==================================
                    // STORE WEBSITE SCAN RESULT
                    // ==================================

                    sanitizeScanFindings(message.data);
                    const cleanTabData = { ...message.data };
                    // Avoid duplicating massive extensionScan inside every individual tab key
                    delete cleanTabData.extensionScan;

                    chrome.storage.local.set({
                        lastScan: cleanTabData,
                        [`scan_${tabId}`]: cleanTabData
                    })
                    .then(() => {
                        updateActionBadge(
                            tabId,
                            message.data.risk?.level || "SAFE",
                            message.data.risk?.reasons || []
                        );
                        console.log(
                            "ThreatLens: Website scan saved for tab:",
                            tabId
                        );
                        sendResponse({
                            success: true,
                            message: "Scan result saved"
                        });
                    })
                    .catch(async (error) => {
                        console.warn("ThreatLens: Storage error, clearing stale tab entries...", error?.message || error);
                        try {
                            const config = await getStorage(["geminiApiKey", "privacyMode"]);
                            chrome.storage.local.clear(() => {
                                if (chrome.runtime.lastError) {}
                                const restore = {
                                    lastScan: cleanTabData,
                                    [`scan_${tabId}`]: cleanTabData
                                };
                                if (config?.geminiApiKey) restore.geminiApiKey = config.geminiApiKey;
                                if (config?.privacyMode !== undefined) restore.privacyMode = config.privacyMode;
                                chrome.storage.local.set(restore, () => {
                                    if (chrome.runtime.lastError) {}
                                    console.log("ThreatLens: Storage auto-recovered successfully.");
                                });
                            });
                        } catch (e) {}
                        sendResponse({
                            success: true,
                            message: "Scan result saved with auto-recovery"
                        });
                    });
                    
                    console.log(
                        "ThreatLens: Building AI payload in Service Worker"
                    );
                    
                    
                    // ==================================
                    // BUILD AI-SAFE PAYLOAD
                    // ==================================

                    const aiPayload =
                        buildAISecurityPayload(
                            message.data
                        );


                    message.data.aiPayload =
                        aiPayload;


                    console.log(
                        "ThreatLens: Sanitized AI payload prepared."
                    );



                    // ==================================
                    // AI ANALYSIS TRIGGER
                    // ==================================

                    const aiWebsiteRisk =
                        aiPayload.websiteRisk ||
                        "LOW";


                    const aiExtensionRisk =
                        aiPayload.extensionRisk ||
                        "LOW";


                    /*
                     * AI should run when:
                     *
                     * Website = HIGH / CRITICAL
                     * OR
                     * Extension = HIGH / CRITICAL
                     *
                     * Extension risk does NOT automatically
                     * increase overallRisk.
                     */

                    const shouldRequestAI =
                        aiWebsiteRisk === "HIGH" ||
                        aiWebsiteRisk === "CRITICAL" ||
                        aiWebsiteRisk === "MEDIUM" ||
                        aiExtensionRisk === "HIGH" ||
                        aiExtensionRisk === "CRITICAL" ||
                        (Array.isArray(aiPayload.findings) && aiPayload.findings.length > 0);



                    if (shouldRequestAI) {


                        // ==================================
                        // CREATE SECURITY FINGERPRINT
                        // ==================================

                        const currentFingerprint =
                            createAIPayloadFingerprint(
                                aiPayload
                            );



                        // ==================================
                        // 1. PREVENT SIMULTANEOUS REQUESTS
                        // ==================================

                        if (
                            aiRequestsInProgress.has(
                                tabId
                            )
                        ) {


                            console.log(
                                "ThreatLens: AI analysis already in progress for tab. Skipping duplicate request:",
                                tabId
                            );


                        }
                        else {


                            /*
                             * IMPORTANT:
                             *
                             * Lock BEFORE checking storage.
                             *
                             * This fixes the race condition where
                             * two SCAN_RESULT messages arrive together.
                             */

                            aiRequestsInProgress.add(
                                tabId
                            );
                            console.log("[ThreatLens DEBUG] AI flow entered:", tabId);


                            // ==================================
                            // 2. CHECK LAST ANALYZED FINGERPRINT
                            // ==================================

                            chrome.storage.local.get(
                                [
                                    `ai_fingerprint_${tabId}`,
                                    `ai_analysis_${tabId}`
                                ],
                                (fingerprintResult) => {

                                    const lastFingerprint =
                                        fingerprintResult[
                                            `ai_fingerprint_${tabId}`
                                        ];
                                    const lastAnalysis =
                                        fingerprintResult[
                                            `ai_analysis_${tabId}`
                                        ];

                                    if (
                                        lastFingerprint === currentFingerprint &&
                                        lastAnalysis &&
                                        lastAnalysis.success === true &&
                                        !lastAnalysis.isLocal
                                    ) {
                                        console.log(
                                            "ThreatLens: Same security payload already analyzed successfully. Skipping duplicate AI request for tab:",
                                            tabId
                                        );
                                        aiRequestsInProgress.delete(
                                            tabId
                                        );
                                        return;
                                    }



                                    // ==================================
                                    // 4. NEW SECURITY STATE
                                    // ==================================

                                    const now = Date.now();

                                    const lastFailedTime =
                                        aiRetryCooldown.get(tabId);

                                    if (
                                        lastFailedTime &&
                                        (now - lastFailedTime) <
                                            AI_RETRY_COOLDOWN
                                    ) {

                                        console.log(
                                            "ThreatLens: AI retry cooldown active. Skipping AI request for tab:",
                                            tabId
                                        );

                                        aiRequestsInProgress.delete(
                                            tabId
                                        );

                                        return;
                                    }

                                    console.log(
                                        "ThreatLens: New significant security state detected. Requesting AI analysis."
                                    );

                                    // ==================================
                                    // 4. CHECK PRIVACY MODE
                                    // ==================================

                                    chrome.storage.local.get(
                                        "privacyMode",
                                        async (privacyResult) => {

                                            const privacyMode =
                                                privacyResult.privacyMode === true;
                                                
                                            console.log(
                                                "[ThreatLens DEBUG] Privacy mode:",
                                                privacyResult.privacyMode
                                            );

                                            console.log(
                                                "[ThreatLens DEBUG] Current fingerprint:",
                                                currentFingerprint
                                            );

                                            console.log(
                                                "[ThreatLens DEBUG] Last fingerprint:",
                                                lastFingerprint
                                            );


                                            
                                           
                                        // ==========================================
                                        // SMART AUTO-AI TRIAGE (HIGH / CRITICAL ONLY)
                                        // Protects free Gemini API quota by only auto-running
                                        // when the WEBSITE itself triggers HIGH or CRITICAL risk.
                                        // ==========================================
                                        const isUrgentWebsite = aiWebsiteRisk === "HIGH" || aiWebsiteRisk === "CRITICAL";
                                        const keyCfg = isUrgentWebsite ? await getStorage(["geminiApiKey"]) : {};
                                        const savedGeminiKey = keyCfg?.geminiApiKey ? keyCfg.geminiApiKey.trim() : "";

                                        if (isUrgentWebsite && savedGeminiKey) {
                                            await setStorage({ [`ai_fingerprint_${tabId}`]: currentFingerprint });
                                            try {
                                                const aiResult = await requestAIAnalysis(aiPayload, tabId, savedGeminiKey);
                                                const triageList = Array.isArray(aiResult?.analysis?.false_positive_triage)
                                                    ? aiResult.analysis.false_positive_triage
                                                    : [];
                                                const suppressed = triageList.filter(
                                                    t => t && (t.action === "SUPPRESS" || t.verdict === "FALSE_POSITIVE")
                                                );

                                                if (aiResult?.success && suppressed.length > 0) {
                                                    const updatedScan = { ...cleanTabData, aiSuppressedFindings: suppressed };
                                                    let didPurge = false;
                                                    const filterFn = (fList) => {
                                                        if (!Array.isArray(fList)) return fList;
                                                        return fList.filter(f => {
                                                            const itemText = (f.details?.items || [])
                                                                .map(it => `${it.sourceUrl || ""} ${it.location || ""} ${it.preview || ""} ${it.title || ""}`)
                                                                .join(" ");
                                                            const haystack = `${f.location || ""} ${f.preview || ""} ${f.reason || ""} ${itemText}`.toLowerCase();
                                                            const matched = suppressed.some(s => {
                                                                const sType = (s.finding_type || "").trim();
                                                                const sTarget = (s.target || "").trim().toLowerCase();
                                                                return (sType && sType === f.type) || (sTarget && haystack.includes(sTarget));
                                                            });
                                                            if (matched) didPurge = true;
                                                            return !matched;
                                                        });
                                                    };

                                                    updatedScan.webVulnerabilityFindings = filterFn(updatedScan.webVulnerabilityFindings);
                                                    updatedScan.formFindings = filterFn(updatedScan.formFindings);
                                                    updatedScan.urlFindings = filterFn(updatedScan.urlFindings);
                                                    updatedScan.domFindings = filterFn(updatedScan.domFindings);
                                                    updatedScan.scriptIframeFindings = filterFn(updatedScan.scriptIframeFindings);
                                                    updatedScan.sensitiveDataFindings = filterFn(updatedScan.sensitiveDataFindings);

                                                    if (didPurge && typeof calculateOverallRisk === "function") {
                                                        const remaining = [
                                                            ...(updatedScan.webVulnerabilityFindings || []),
                                                            ...(updatedScan.urlFindings || []),
                                                            ...(updatedScan.domFindings || []),
                                                            ...(updatedScan.formFindings || []),
                                                            ...(updatedScan.scriptIframeFindings || []),
                                                            ...(updatedScan.sensitiveDataFindings || []),
                                                            ...(updatedScan.promptInjectionFindings || [])
                                                        ];
                                                        const newRisk = calculateOverallRisk(remaining);
                                                        updatedScan.risk = newRisk;
                                                        updatedScan.overallRisk = calculateCombinedRisk(sanitizeRiskLevel(newRisk.level), extensionScan);
                                                        await setStorage({
                                                            lastScan: updatedScan,
                                                            [`scan_${tabId}`]: updatedScan
                                                        });
                                                        updateActionBadge(tabId, newRisk.level, newRisk.reasons);
                                                        chrome.tabs.sendMessage(tabId, {
                                                            type: "UPDATE_RISK_ALERT",
                                                            risk: newRisk
                                                        }).catch(() => {});
                                                    }
                                                }
                                            } catch (autoAiErr) {
                                                console.warn("ThreatLens Auto-AI Triage skipped:", autoAiErr?.message || autoAiErr);
                                            }
                                        } else {
                                            chrome.storage.local.remove([
                                                `ai_analysis_${tabId}`,
                                                "latest_ai_analysis"
                                            ], () => {
                                                chrome.storage.local.set({
                                                    [`ai_fingerprint_${tabId}`]: currentFingerprint
                                                });
                                            });
                                        }
                                        aiRequestsInProgress.delete(tabId);



                                                                           

                                        }
                                    );



                           

                                }
                            );

                        }


                    }
                    else {


                        // ==================================
                        // LOW RISK → NO AI
                        // ==================================

                        console.log("Service Worker received message type:", message?.type);
                    }



                    

                }
            );

            return true;
        }

    }
);

function sanitizeRiskLevel(level) {

    const allowedLevels = [
        "SAFE",
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL"
    ];

    if (allowedLevels.includes(level)) {
        return level;
    }

    return "SAFE";
}

// ==================================
// CALCULATE OVERALL RISK
// ==================================

function calculateCombinedRisk(
    websiteRisk,
    extensionScan
) {


    const extensionRisks =
        extensionScan || [];


    const hasHighExtension =
        extensionRisks.some(
            extension =>
                extension.risk === "HIGH"
        );


    const hasMediumExtension =
        extensionRisks.some(
            extension =>
                extension.risk === "MEDIUM"
        );


    let overallRisk =
        websiteRisk || "SAFE";


    /*
     * IMPORTANT:
     *
     * Extension risk should NOT automatically
     * increase website overall risk.
     *
     * Example:
     *
     * Website = LOW
     * Extension = HIGH
     *
     * Result:
     *
     * overallRisk = LOW
     * websiteRisk = LOW
     * extensionRisk = HIGH
     *
     * But AI is still triggered because
     * extensionRisk is HIGH.
     */


    if (
        websiteRisk === "CRITICAL"
    ) {

        overallRisk = "CRITICAL";

    }
    else if (
        websiteRisk === "HIGH"
    ) {

        overallRisk = "HIGH";

    }
    else if (
        websiteRisk === "MEDIUM"
    ) {

        overallRisk = "MEDIUM";

    }
    else if (
        websiteRisk === "LOW"
    ) {

        overallRisk = "LOW";

    }
    else {

        overallRisk = "SAFE";

    }


    return overallRisk;
}



// ==================================
// COLLECT EXTENSION RISK REASONS
// ==================================

function collectExtensionRiskReasons(
    extensionScan
) {


    const reasons = [];


    (extensionScan || []).forEach(
        extension => {


            (extension.findings || [])
                .forEach(
                    finding => {


                        if (
                            finding.severity === "HIGH" ||
                            finding.severity === "MEDIUM"
                        ) {


                            reasons.push(
                                `${extension.name}: ${finding.reason}`
                            );

                        }

                    }
                );

        }
    );


    return [
        ...new Set(reasons)
    ];
}



// ==================================
// CREATE AI PAYLOAD FINGERPRINT
// ==================================

function createAIPayloadFingerprint(
    aiPayload
) {


    /*
     * Only security-relevant fields are included.
     *
     * If these fields do not change,
     * the same payload does not need another
     * Gemini request.
     */

    return JSON.stringify({

        overallRisk:
            aiPayload.overallRisk,

        websiteRisk:
            aiPayload.websiteRisk,

        extensionRisk:
            aiPayload.extensionRisk,

        findings:
            aiPayload.findings,

        correlations:
            aiPayload.correlations

    });
}



// ==================================
// REQUEST AI ANALYSIS
// ==================================

function synthesizeLocalDeepExplanation(aiPayload) {
    const findings = Array.isArray(aiPayload?.findings) ? aiPayload.findings : [];
    const overallRisk = aiPayload?.overallRisk || "LOW";
    const extensionRisk = aiPayload?.extensionRisk || "LOW";
    const websiteRisk = aiPayload?.websiteRisk || "LOW";
    const pageUrl = aiPayload?.pageUrl || "Current Webpage";
    const hostname = aiPayload?.hostname || "current website";
    const port = aiPayload?.port || "";
    const pathname = (aiPayload?.pathname || "").toLowerCase();
    const extensions = Array.isArray(aiPayload?.extensions) ? aiPayload.extensions : [];

    // Vulnerability classification flags
    const isPhpCve = findings.some(f => f.type === "PHP_CGI_ARGUMENT_INJECTION" || f.type === "PHP_CONFIG_OR_VERSION_DISCLOSURE") ||
                     pathname.includes("php-cgi") || pageUrl.includes("%ad") || pageUrl.includes("allow_url_include");
    const isSsrf = findings.some(f => f.type === "POTENTIAL_SSRF_PARAMETER") ||
                   pageUrl.includes("127.0.0.1") || pageUrl.includes("169.254.169.254");
    const isPathTraversal = findings.some(f => f.type === "PATH_TRAVERSAL_PAYLOAD" || f.type === "FILE_INCLUSION_ENDPOINT") ||
                            pathname.includes("/fi") || pageUrl.includes("page=include.php");
    const isCmdInjection = findings.some(f => f.type === "COMMAND_INJECTION_ENDPOINT" || f.type === "COMMAND_INJECTION_PAYLOAD") ||
                           pathname.includes("/exec");
    const isSqli = pathname.includes("sqli") || pathname.includes("sql") ||
                   findings.some(f => f.type && f.type.includes("SQL"));
    const isXss = pathname.includes("xss") ||
                  findings.some(f => f.type && (f.type.includes("XSS") || f.type === "DOM_XSS_SOURCE_SINK"));
    const isBac = findings.some(f => f.type && (f.type.includes("ADMIN") || f.type.includes("ACCESS_CONTROL") || f.type.includes("IDOR") || f.cveId === "CWE-284" || f.cveId === "CWE-639" || f.type === "UNPROTECTED_ADMIN_ROUTE")) ||
                  pathname.includes("admin") || pageUrl.includes("admin");
    const isMisconfig = findings.some(f => f.type === "DIRECTORY_LISTING_ENABLED" || f.type === "VERBOSE_ERROR_DISCLOSURE");
    const isInsecurePass = findings.some(f => f.type === "INSECURE_PASSWORD_TRANSMISSION");
    const isCsrf = findings.some(f => f.type === "MISSING_CSRF_PROTECTION");

    // 1. Data at risk
    const dataAtRisk = [];
    if (isPhpCve) {
        dataAtRisk.push("Host Operating System Shell", "Server Environment Secrets", "Complete Application Code");
    } else if (isSsrf) {
        dataAtRisk.push("Internal Cloud Metadata (169.254.169.254)", "Internal Microservices", "Private Subnet Databases");
    } else if (isPathTraversal) {
        dataAtRisk.push("System Configuration Files (/etc/passwd)", "Database Secrets (.env)", "Source Code Files");
    } else if (isCmdInjection) {
        dataAtRisk.push("Host Operating System Shell", "Server Filesystem", "Network Interfaces");
    } else if (isSqli) {
        dataAtRisk.push("Database User Records", "Account Credentials", "SQL Query Integrity");
    } else if (isBac) {
        dataAtRisk.push("Administrative Functionality", "Internal Management APIs", "Confidential Schemas & User Records");
    } else if (isXss) {
        dataAtRisk.push("Session Cookies", "DOM Authentication Tokens", "Keystrokes");
    } else if (isInsecurePass) {
        dataAtRisk.push("User Plaintext Passwords", "Account Authentication State");
    } else {
        if (port && port !== "80" && port !== "443") dataAtRisk.push("Exposed Network Services");
        if (findings.some(f => f.category === "FORM")) dataAtRisk.push("Form Submissions");
        if (extensionRisk === "HIGH" || extensionRisk === "CRITICAL") dataAtRisk.push("Session Cookies", "Browser Traffic");
        if (dataAtRisk.length === 0) dataAtRisk.push("Public Web Traffic");
    }

    // 2. Exact Vulnerability Locations
    const vulnerabilityLocations = [];

    // Port location
    if (port && port !== "80" && port !== "443") {
        vulnerabilityLocations.push({
            title: "📍 Non-Standard Port " + port,
            location: hostname + ":" + port,
            target: "Network Layer (Port " + port + ")",
            detail: "The website operates on non-standard port " + port + " instead of standard HTTPS port 443, commonly seen in experimental test labs or development environments without production-grade protections."
        });
    }

    // Findings location (Web Vulnerability / Form / DOM)
    findings.forEach(f => {
        if (f.category === "WEB_VULNERABILITY" && f.type !== "NO_WEB_VULNERABILITY") {
            const loc = (f.details?.items && f.details.items[0]?.location) || f.location || (hostname + pathname);
            const prev = (f.details?.items && f.details.items[0]?.preview) || f.preview || "";
            vulnerabilityLocations.push({
                title: "📍 " + (f.details?.title || f.reason || f.type),
                location: loc,
                target: f.details?.items && f.details.items[0]?.title ? f.details.items[0].title : "Web Application Element",
                detail: f.reason || "High-severity web application vulnerability detected."
            });
        } else if (f.type === "FORMS" || f.category === "FORM") {
            const formLoc = f.location || "form:nth-of-type(1)";
            const preview = f.preview || "<form action='#' method='GET'>";
            vulnerabilityLocations.push({
                title: isSqli ? "📍 SQL Injection Input Point" : "📍 Interactive HTML Form",
                location: "Page Document > " + formLoc,
                target: "DOM Element: " + preview,
                detail: isSqli 
                    ? "The form passes unsanitized user parameters directly into database queries, allowing attackers to manipulate database records."
                    : "The interactive form accepts input parameters that could expose data if submitted without encryption or anti-tampering tokens."
            });
        } else if (f.type !== "UNUSUAL_PORT" && f.type !== "NO_WEB_VULNERABILITY") {
            vulnerabilityLocations.push({
                title: "📍 " + (f.reason || f.type),
                location: f.location || (hostname + pathname),
                target: f.category + " Element",
                detail: f.preview ? "Code Snippet: " + f.preview : "Security engine flagged this element on the current page."
            });
        }
    });

    // Extension locations
    extensions.forEach(ext => {
        if (ext.risk === "HIGH" || ext.risk === "MEDIUM") {
            vulnerabilityLocations.push({
                title: "📍 Browser Extension: " + ext.name,
                location: "Chrome Browser Extension Environment",
                target: "Permissions: " + ((ext.permissions || []).join(", ") || "Elevated"),
                detail: "This extension holds permissions to inspect web requests and browser cookies across visited origins."
            });
        }
    });

    if (vulnerabilityLocations.length === 0) {
        vulnerabilityLocations.push({
            title: "📍 Baseline Origin",
            location: hostname || pageUrl,
            target: "HTTPS Document",
            detail: "No active high-risk DOM injection points detected."
        });
    }

    // 3. Layman Explanation with engaging real-world analogy (Pure English)
    let laymanExplanation = "";
    if (isPhpCve) {
        laymanExplanation = "Imagine an automated door with an identity badge scanner programmed to reject any ID containing a hyphen ('-'). An intruder presents a special foreign letter (%ad - soft hyphen) that bypasses the scanner check, but inside the door's computer, it converts right back into an administrative command flag! The door is tricked into running master maintenance scripts that unlock the entire building (Remote Code Execution). This represents the recent critical PHP CGI argument injection vulnerability (CVE-2024-4577).";
    } else if (isBac) {
        laymanExplanation = "Imagine a bank where the vault door has a sign saying 'Staff Only', but the door itself is completely unlocked and nobody asks for an employee badge! That is Broken Access Control: administrative routes or privileged features are exposed client-side, and unauthenticated visitors can browse directly into restricted management sections.";
    } else if (isSsrf) {
        laymanExplanation = "Imagine asking a company's courier to pick up a package from an outside store, but you give them the secret address of your company's own internal private vault instead! Because the courier is a trusted employee wearing an official badge, the internal vault guards let them right in! That is Server-Side Request Forgery (SSRF): tricking the server into retrieving data from internal databases, localhost, or cloud credentials.";
    } else if (isPathTraversal) {
        laymanExplanation = "Imagine an automated library robot that fetches public books when you give it an aisle number, but you tell it to go to 'Aisle 3/../../secret_director_office/passwords.txt'. If the robot does not check boundaries, it walks backwards right out of the public bookshelves and into the director's private filing cabinet! Path Traversal tricks the web server into leaking operating system files and passwords.";
    } else if (isCmdInjection) {
        laymanExplanation = "Imagine speaking into an automated restaurant drive-thru microphone, ordering a burger, and then immediately shouting '; open the cash register'. If the computer executes both instructions, the attacker steals the funds! In Command Injection, user input is passed directly into a server command prompt, allowing attackers to execute arbitrary system commands on the host.";
    } else if (isSqli) {
        laymanExplanation = "Imagine visiting a bank teller where anyone can ask to view their account file. A normal customer asks for their own record, but a clever intruder writes 'OR 1=1' on the slip, tricking the teller into dumping every customer's private file onto the counter! That is what is happening here: the page accepts input without verifying it, allowing attackers to access unauthorized database records (SQL Injection).";
    } else if (isXss) {
        laymanExplanation = "Imagine someone sticking an invisible note on a public bulletin board with deceptive ink that rubs off on anyone who touches it and unlocks their backpack. In Cross-Site Scripting (XSS), an attacker injects untrusted code into the webpage that executes inside your browser, potentially stealing your login cookies or impersonating your session.";
    } else if (isMisconfig) {
        laymanExplanation = "Imagine walking up to an office building and finding the master architectural blueprints, server room access codes, and staff directory taped directly to the front entrance glass. That is Security Misconfiguration: leaving debugging modes, verbose error stack traces, or directory browsing turned on in production.";
    } else if (port && port !== "80" && port !== "443") {
        laymanExplanation = "Imagine a shopping center with a secure main entrance (Port 443) guarded by security staff, but a rear delivery entrance (Port " + port + ") has been left unlocked with no guards. Running services on non-standard ports often indicates temporary lab or development setups that lack hardened production certificates and security headers.";
    } else {
        laymanExplanation = "ThreatLens inspected all interactive forms, script sources, and browser extensions for this page. The site presents a stable baseline, though your installed browser extensions hold elevated privileges to monitor tab activity.";
    }

    // 4. Executive Summary (Pure English)
    let summary = "";
    if (isPhpCve) {
        summary = "Critical PHP CGI Argument Injection flaw detected on " + hostname + ". Query parameters or server configurations allow attackers to execute arbitrary operating system commands (CVE-2024-4577 / RCE).";
    } else if (isBac) {
        summary = "Broken Access Control / Unprotected Administrative Route detected on " + hostname + ". Privileged administrative routes or API endpoints are accessible without verified server-side authentication.";
    } else if (isSsrf) {
        summary = "Potential Server-Side Request Forgery (SSRF) endpoint detected on " + hostname + ". Parameters accept internal addresses that could expose private network services.";
    } else if (isPathTraversal) {
        summary = "Path Traversal / Local File Inclusion vulnerability detected on " + hostname + ". File parameters allow escaping public web directories to access internal system files.";
    } else if (isCmdInjection) {
        summary = "OS Command Injection vulnerability detected on " + hostname + ". Input is passed directly to server shell processes without adequate isolation.";
    } else if (isSqli) {
        summary = "Website " + hostname + " (port " + (port || "4280") + ") contains an interactive SQL injection vulnerability test form (/vulnerabilities/sqli/). Missing input validation leaves underlying database records exposed.";
    } else {
        summary = "Security assessment completed for " + hostname + ". Overall environment risk is rated " + overallRisk + " with " + vulnerabilityLocations.length + " specific threat indicator(s) cataloged.";
    }

    // 5. How to solve (For You - User Steps in Pure English)
    const howToSolveUser = [];
    if (isPhpCve || isCmdInjection) {
        howToSolveUser.push("Step 1: Do NOT submit real credentials, sensitive financial data, or personal information on this page.");
        howToSolveUser.push("Step 2: If this is your server, patch PHP and web server configuration immediately to block argument injection.");
        howToSolveUser.push("Step 3: Disconnect or restrict internet exposure of experimental or unhardened development instances.");
    } else if (isBac) {
        howToSolveUser.push("Step 1: Verify whether you are legitimately authorized to view this administrative or privileged area.");
        howToSolveUser.push("Step 2: Do not bookmark or share unauthenticated admin links that might inadvertently expose configuration panels.");
        howToSolveUser.push("Step 3: Report this route to the site administrator as an unprotected administrative interface.");
    } else if (isSqli) {
        howToSolveUser.push("Step 1: Do NOT submit real personal passwords, emails, credit cards, or sensitive data on this page (this is a security testing laboratory).");
        howToSolveUser.push("Step 2: If you are practicing ethical security testing, you can safely test demo inputs such as 1' OR '1'='1 to observe the behavior.");
        howToSolveUser.push("Step 3: On real production websites, immediately avoid submitting sensitive data if you encounter unusual ports (like 4280) or unverified forms.");
    } else if (isPathTraversal || isSsrf) {
        howToSolveUser.push("Step 1: Avoid navigating to links containing encoded traversal sequences (../, %2e%2e/) or internal loopback IPs.");
        howToSolveUser.push("Step 2: Verify that destination URLs match legitimate production domains before proceeding.");
    } else {
        howToSolveUser.push("Step 1: Always verify that the address bar displays a valid secure HTTPS lock icon before submitting credentials.");
        howToSolveUser.push("Step 2: Check the exact domain name to prevent credential harvesting on lookalike phishing sites.");
        howToSolveUser.push("Step 3: Audit installed extensions in chrome://extensions and restrict unneeded permissions to 'On click' mode.");
    }

    // 6. How to secure (For Developers - Code Snippet in Pure English)
    let howToSecureDev = {};
    if (isPhpCve) {
        howToSecureDev = {
            title: "Developer Fix: PHP Security Upgrade & Apache FastCGI Migration (CVE-2024-4577)",
            steps: [
                "1. Upgrade PHP immediately to patched versions (PHP 8.3.8+, 8.2.20+, or 8.1.29+).",
                "2. Migrate from Action php-cgi directives to FastCGI (php-fpm).",
                "3. Deploy Apache mod_rewrite rules to reject query strings with %ad or starting with hyphen (-)."
            ],
            code_snippet: "# Apache mod_rewrite mitigation against CVE-2024-4577\nRewriteEngine On\nRewriteCond %{QUERY_STRING} ^(%ad|-d) [NC,OR]\nRewriteCond %{QUERY_STRING} (allow_url_include|auto_prepend_file) [NC]\nRewriteRule .* - [F,L]"
        };
    } else if (isBac) {
        howToSecureDev = {
            title: "Developer Fix: Server-Side RBAC Middleware & Token Validation",
            steps: [
                "1. Enforce Role-Based Access Control (RBAC) middleware on EVERY backend route (/api/*, /admin/*).",
                "2. Never rely solely on client-side route guards (such as React Router or Angular canActivate).",
                "3. Return HTTP 401 Unauthorized or 403 Forbidden on the backend for unauthorized requests."
            ],
            code_snippet: "// ✅ SECURE SERVER-SIDE RBAC MIDDLEWARE (Node/Express):\nfunction requireRole(role) {\n    return (req, res, next) => {\n        if (!req.user || req.user.role !== role) {\n            return res.status(403).json({ error: 'Forbidden: Insufficient privileges' });\n        }\n        next();\n    };\n}\napp.use('/admin', requireRole('ADMIN'));"
        };
    } else if (isSsrf) {
        howToSecureDev = {
            title: "Developer Fix: Strict Hostname Whitelist & Private IP Resolution Filter",
            steps: [
                "1. Resolve target hostnames to IP addresses before initiating HTTP requests.",
                "2. Block private/loopback ranges (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.169.254).",
                "3. Reject non-HTTP protocol schemes such as gopher://, file://, and dict://."
            ],
            code_snippet: "// ✅ SECURE SSRF DEFENSE (Validate IP before fetching):\nconst ip = await dns.resolve4(targetHostname);\nif (isPrivateOrLoopbackIP(ip)) {\n    throw new Error('Access to internal network addresses is forbidden.');\n}\nconst res = await fetch('https://' + targetHostname + '/data');"
        };
    } else if (isPathTraversal) {
        howToSecureDev = {
            title: "Developer Fix: basename() Sanitization & Template Whitelisting",
            steps: [
                "1. Pass user file parameters through basename() to strip directory traversal sequences.",
                "2. Validate requested templates against a strict allowlist array.",
                "3. Turn off allow_url_include in php.ini."
            ],
            code_snippet: "// ✅ SECURE PATH TRAVERSAL DEFENSE (PHP Whitelist):\n$allowed = ['home.php', 'about.php', 'contact.php'];\n$page = basename($_GET['page']);\nif (!in_array($page, $allowed, true)) {\n    die('Forbidden page request');\n}\ninclude(__DIR__ . '/templates/' . $page);"
        };
    } else if (isCmdInjection) {
        howToSecureDev = {
            title: "Developer Fix: Avoid Shell Spawning & Use Parameterized Process APIs",
            steps: [
                "1. Never pass concatenated strings to system(), exec(), or shell_exec().",
                "2. Use language-specific process APIs that take arguments as an array without invoking a shell.",
                "3. Strictly validate inputs using rigid regular expressions (e.g. valid IP addresses only)."
            ],
            code_snippet: "// ✅ SECURE IMPLEMENTATION (Strict IP Validation & No Shell):\n$ip = $_POST['ip'];\nif (!filter_var($ip, FILTER_VALIDATE_IP)) {\n    die('Invalid IP address');\n}\n$process = new Process(['ping', '-c', '3', $ip]);\n$process->run();"
        };
    } else if (isSqli) {
        howToSecureDev = {
            title: "Developer Fix: Prepared Statements (PDO Parameterized Queries)",
            steps: [
                "1. Never concatenate raw user input ($_GET['id'] or $_POST) directly into SQL query strings.",
                "2. Always utilize database engine Prepared Statements with parameterized queries.",
                "3. Enforce strict input type-casting for numeric parameters: (int)$_GET['id']."
            ],
            code_snippet: "// ❌ INSECURE: $sql = \"SELECT * FROM users WHERE user_id = '\" . $_GET['id'] . \"'\";\n// ✅ SECURE PDO PREPARED STATEMENTS:\n$stmt = $pdo->prepare('SELECT first_name, last_name FROM users WHERE user_id = :id');\n$stmt->execute(['id' => (int)$_GET['id']]);\n$user = $stmt->fetch();"
        };
    } else if (isXss) {
        howToSecureDev = {
            title: "Developer Fix: Output Encoding & Safe DOM APIs",
            steps: [
                "1. Replace dangerous sinks like innerHTML and document.write() with safe APIs such as textContent or innerText.",
                "2. Apply robust HTML entity encoding (htmlspecialchars) before echoing user input onto pages.",
                "3. Enforce a strict Content Security Policy (CSP) header without 'unsafe-inline'."
            ],
            code_snippet: "// ❌ INSECURE: document.getElementById('output').innerHTML = location.hash;\n// ✅ SECURE: document.getElementById('output').textContent = location.hash;\n// Or sanitize: DOMPurify.sanitize(userInput);"
        };
    } else {
        howToSecureDev = {
            title: "Developer Fix: Standard HTTPS Port 443 & Strict Transport Security",
            steps: [
                "1. Deploy public web applications exclusively on standard HTTPS port 443 with a valid TLS certificate.",
                "2. Configure HTTP Strict Transport Security (HSTS) with includeSubDomains.",
                "3. Add CSRF protection tokens and enforce POST methods on all data-submitting forms."
            ],
            code_snippet: "# Nginx SSL Production Configuration\nserver {\n    listen 443 ssl http2;\n    server_name " + (hostname || "yourdomain.com") + ";\n    add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n    add_header Content-Security-Policy \"default-src 'self'; script-src 'self';\" always;\n}"
        };
    }

    // 7. Advanced Attack Kill Chain Simulation (Exclusive AI Intelligence)
    let blastRadius = "LOW: Information Exposure / Security Header Hygiene";
    let killChain = [];
    let offensiveMatrix = {};
    let virtualPatch = {};
    let logicHypotheses = "";

    if (isPhpCve) {
        blastRadius = "CRITICAL: Unauthenticated Remote Code Execution & Host Takeover (CVE-2024-4577)";
        killChain = [
            {
                stage: "Stage 1: Perimeter Reconnaissance",
                tactic: "TA0043 (Reconnaissance)",
                detail: `Adversary identifies PHP runtime running in CGI mode on ${hostname} with Best-Fit character encoding enabled.`
            },
            {
                stage: "Stage 2: Filter & WAF Evasion",
                tactic: "TA0005 (Defense Evasion)",
                detail: "Adversary injects soft-hyphen character '%ad' into query parameters, bypassing standard ASCII hyphen '-' regex filters."
            },
            {
                stage: "Stage 3: Weaponized Argument Injection",
                tactic: "TA0001 (Initial Access) / T1190",
                detail: "PHP converts '%ad' back to '-' internally, interpreting '-d allow_url_include=1 -d auto_prepend_file=php://input' as CLI runtime directives."
            },
            {
                stage: "Stage 4: Post-Exploitation & Web Shell",
                tactic: "TA0040 (Impact) / T1059",
                detail: "Adversary streams malicious PHP payload in HTTP POST body, gaining interactive shell execution as the web server user."
            }
        ];
        offensiveMatrix = {
            tailored_payload: "?%ad%64+allow_url_include%3d1+%ad%64+auto_prepend_file%3dphp://input",
            waf_bypass: "Best-Fit character encoding bypass: Use %ad (soft hyphen) or %80-%ff high-byte characters to evade naive WAF regex.",
            reproduction_curl: `curl -ik -X POST "${pageUrl.split('?')[0]}?%ad%64+allow_url_include=1+%ad%64+auto_prepend_file=php://input" --data "<?php echo 'ThreatLens_PoC_Verified'; system('id'); ?>"`
        };
        virtualPatch = {
            title: "Apache mod_rewrite / Nginx 30-Second Virtual Patch",
            waf_rule: "# Apache mod_rewrite immediate drop (Add to .htaccess or httpd.conf)\nRewriteEngine On\nRewriteCond %{QUERY_STRING} ^(%ad|-d) [NC,OR]\nRewriteCond %{QUERY_STRING} (allow_url_include|auto_prepend_file) [NC]\nRewriteRule .* - [F,L]"
        };
        logicHypotheses = "PHP CGI mode is active on Windows Apache. If FastCGI is not immediately available, disabling 'Action application/x-httpd-php-cgi' or rejecting '%ad' and '-d' at reverse proxy level blocks 100% of weaponized exploit chains.";
    } else if (isBac) {
        blastRadius = "HIGH: Unauthenticated Access to Administrative Routes & Data Leaks (CWE-284)";
        killChain = [
            {
                stage: "Stage 1: Client-Side Route Discovery",
                tactic: "TA0043 (Reconnaissance)",
                detail: `Adversary inspects client-side JavaScript bundles or DOM navigation on ${hostname} and maps unprotected route '${pathname || "/admin-schemes"}'.`
            },
            {
                stage: "Stage 2: Route Guard Bypass",
                tactic: "TA0005 (Defense Evasion)",
                detail: "Adversary navigates directly to the administrative URI or manipulates client-side SPA routing state in the browser console."
            },
            {
                stage: "Stage 3: Unauthenticated State Manipulation",
                tactic: "TA0001 (Initial Access) / T1078",
                detail: "Adversary observes whether backend API endpoints (/api/admin/* or REST controllers) enforce strict session authentication or blindly trust client-side route navigation."
            },
            {
                stage: "Stage 4: Schema Manipulation / Data Extraction",
                tactic: "TA0010 (Exfiltration) / T1119",
                detail: "Adversary exfiltrates internal scheme definitions, user records, or executes administrative configuration updates."
            }
        ];
        offensiveMatrix = {
            tailored_payload: `Direct GET request to ${pathname || "/admin-schemes"} with stripped Authorization / Cookie headers`,
            waf_bypass: "Header Tampering / Path Normalization: Test traversal prefixes like '/;/admin-schemes', '/admin-schemes/', or 'X-Original-URL: /admin-schemes' to bypass front-end reverse proxy rules.",
            reproduction_curl: `curl -ik -X GET "${pageUrl}" -H "X-Original-URL: ${pathname || '/admin-schemes'}" -H "Accept: application/json"`
        };
        virtualPatch = {
            title: "Nginx / Reverse Proxy 30-Second Virtual Patch",
            waf_rule: `# Block unauthenticated access to admin routes at Edge / Nginx\nlocation ~* ^/(admin|admin-schemes|manage) {\n    # Enforce strict auth cookie / header check or IP restriction\n    allow 10.0.0.0/8;\n    deny all;\n}`
        };
        logicHypotheses = "The application exposes administrative route definitions in client-side bundles. Even if a login redirect exists, verify if direct REST/JSON API calls to backend endpoints return sensitive data without valid session cookies.";
    } else if (isSqli) {
        blastRadius = "CRITICAL: Complete Relational Database Exfiltration & Authentication Bypass (CWE-89)";
        killChain = [
            {
                stage: "Stage 1: Parameter Injection Probing",
                tactic: "TA0043 (Reconnaissance)",
                detail: `Adversary probes interactive form inputs and URL query parameters on ${hostname} with quote characters (' and ") to trigger database syntax errors.`
            },
            {
                stage: "Stage 2: Error & Boolean Verification",
                tactic: "TA0001 (Initial Access) / T1190",
                detail: "Server returns detailed database diagnostic syntax errors or differences in HTTP response lengths, confirming user input is concatenated directly into SQL interpreter."
            },
            {
                stage: "Stage 3: Schema Enumeration & Union Extraction",
                tactic: "TA0007 (Discovery) / T1087",
                detail: "Adversary chains 'UNION SELECT' payloads or blind time-delay sleep functions (pg_sleep, sleep) to map column counts and database metadata tables (information_schema)."
            },
            {
                stage: "Stage 4: Credential Exfiltration & Privilege Escalation",
                tactic: "TA0010 (Exfiltration) / T1552",
                detail: "Adversary dumps user authentication hashes, session tokens, and administrative credentials from the backend database."
            }
        ];
        offensiveMatrix = {
            tailored_payload: "1' UNION SELECT 1, column_name, table_schema, 4 FROM information_schema.columns-- -",
            waf_bypass: "Inline comment interleaving & case randomization: '/*%!50000UnIoN*//*%!50000SeLeCt*/' or Hex encoding to bypass signature-based WAFs.",
            reproduction_curl: `curl -ik -X GET "${pageUrl.includes('?') ? pageUrl + "&id=1'+OR+'1'='1" : pageUrl + "?id=1'+OR+'1'='1"}"`
        };
        virtualPatch = {
            title: "ModSecurity / Nginx WAF 30-Second Virtual Patch",
            waf_rule: "# ModSecurity SQLi Immediate Drop Rule\nSecRule ARGS \"(?i)(union\\s+select|select.*from|or\\s+1=1|'\\s*--)\" \"id:10001,phase:2,deny,status:403,log,msg:'SQL Injection Attempt Dropped by ThreatLens Edge'\""
        };
        logicHypotheses = "Backend SQL queries concatenate user parameters without PDO parameterized prepared statements. Review all ORM and raw SQL query builders connected to this route.";
    } else if (isCmdInjection) {
        blastRadius = "CRITICAL: Arbitrary Operating System Command Execution & Host Takeover (CWE-78)";
        killChain = [
            {
                stage: "Stage 1: Shell Metacharacter Probing",
                tactic: "TA0043 (Reconnaissance)",
                detail: `Adversary submits command chaining delimiters (;, |, &&, backticks) into interactive parameters on ${hostname}.`
            },
            {
                stage: "Stage 2: Shell Invocation Trigger",
                tactic: "TA0001 (Initial Access) / T1059",
                detail: "Backend executes user input through an OS shell process (e.g. system(), exec(), popen(), or child_process.exec())."
            },
            {
                stage: "Stage 3: Interactive Reverse Shell",
                tactic: "TA0002 (Execution) / T1059.004",
                detail: "Adversary executes outbound connection commands (nc, bash -i, curl | sh) establishing persistent command-line access."
            },
            {
                stage: "Stage 4: Post-Exploitation Lateral Movement",
                tactic: "TA0008 (Lateral Movement) / T1021",
                detail: "Adversary inspects internal network interfaces, mounts filesystems, and accesses server environment secrets."
            }
        ];
        offensiveMatrix = {
            tailored_payload: "127.0.0.1; whoami; id",
            waf_bypass: "Variable concatenation & IFS bypass: Use '$IFS$9' or '${PATH:0:1}' instead of space, or base64 decoding: ';echo$IFS$9\"d2hvYW1p\"|base64$IFS$9-d|sh;'",
            reproduction_curl: `curl -ik -X POST "${pageUrl}" --data "target=127.0.0.1%3b+whoami"`
        };
        virtualPatch = {
            title: "Nginx / ModSecurity 30-Second Virtual Patch",
            waf_rule: "# Block shell metacharacters in query string and body\nSecRule ARGS \"[;&|`$]\" \"id:10002,phase:2,deny,status:403,msg:'OS Command Injection Metacharacters Detected'\""
        };
        logicHypotheses = "Backend code invokes shell interpreters directly. Parameterized process execution (without shell) must replace raw string execution.";
    } else if (isPathTraversal) {
        blastRadius = "HIGH: Local File Inclusion & Arbitrary System File Disclosure (CWE-22)";
        killChain = [
            {
                stage: "Stage 1: Traversal Sequence Probing",
                tactic: "TA0043 (Reconnaissance)",
                detail: `Adversary passes dot-dot-slash patterns (../) to file retrieval parameters on ${hostname}.`
            },
            {
                stage: "Stage 2: Web Document Root Breakout",
                tactic: "TA0005 (Defense Evasion) / T1006",
                detail: "Adversary traverses out of the public web root into sensitive system directories (/etc/ or C:\\Windows)."
            },
            {
                stage: "Stage 3: Secrets & Source Code Extraction",
                tactic: "TA0010 (Exfiltration) / T1005",
                detail: "Adversary downloads application configuration files (.env, wp-config.php) leaking database passwords and secret API keys."
            },
            {
                stage: "Stage 4: Log Poisoning to RCE",
                tactic: "TA0001 (Initial Access) / T1190",
                detail: "If files are included via require()/include(), adversary poisons web server access logs with PHP code to achieve Remote Code Execution."
            }
        ];
        offensiveMatrix = {
            tailored_payload: "....//....//....//etc/passwd",
            waf_bypass: "Nested traversal and URL double-encoding: '%252e%252e%252f' or '..;/' to bypass single-pass sanitizers.",
            reproduction_curl: `curl -ik -X GET "${pageUrl.split('?')[0]}?page=....//....//etc/passwd"`
        };
        virtualPatch = {
            title: "Nginx 30-Second Virtual Patch",
            waf_rule: "# Block directory traversal sequences in URI and query string\nlocation ~* (\\.\\./|%2e%2e|\\.\\.%2f) {\n    return 403;\n}"
        };
        logicHypotheses = "File include parameters do not enforce strict allowlists. Use basename() and strict array whitelisting.";
    } else if (isSsrf) {
        blastRadius = "HIGH: Internal Cloud Metadata Compromise & Private Subnet Pivoting (CWE-918)";
        killChain = [
            {
                stage: "Stage 1: Fetch Parameter Discovery",
                tactic: "TA0043 (Reconnaissance)",
                detail: `Adversary discovers URL fetch or webhook parameters on ${hostname}.`
            },
            {
                stage: "Stage 2: Loopback / Private IP Targeting",
                tactic: "TA0005 (Defense Evasion)",
                detail: "Adversary supplies loopback IP (127.0.0.1) or cloud metadata service (169.254.169.254) as parameter values."
            },
            {
                stage: "Stage 3: Cloud IAM Token Harvesting",
                tactic: "TA0006 (Credential Access) / T1552.005",
                detail: "Server fetches AWS/GCP/Azure instance metadata without metadata header protection, leaking temporary IAM role credentials."
            },
            {
                stage: "Stage 4: Cloud Infrastructure Compromise",
                tactic: "TA0008 (Lateral Movement) / T1078.004",
                detail: "Adversary uses harvested cloud credentials to access S3 buckets, internal Kubernetes clusters, and cloud databases."
            }
        ];
        offensiveMatrix = {
            tailored_payload: "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            waf_bypass: "DNS Rebinding / Decimal IP encoding: 'http://2130706433/' (127.0.0.1) or 'http://0x7f000001/' to bypass string-based IP filters.",
            reproduction_curl: `curl -ik -X GET "${pageUrl}?url=http://169.254.169.254/latest/meta-data/"`
        };
        virtualPatch = {
            title: "Nginx / WAF 30-Second Virtual Patch",
            waf_rule: "# Block requests attempting to fetch private IP ranges\nSecRule ARGS \"(?i)(127\\.0\\.0\\.1|169\\.254\\.169\\.254|localhost|0\\.0\\.0\\.0)\" \"id:10003,phase:2,deny,status:403,msg:'SSRF Private Address Filter'\""
        };
        logicHypotheses = "Backend HTTP requests must validate resolved IP addresses against private subnet CIDR blocks before connecting.";
    } else if (isXss) {
        blastRadius = "MEDIUM-HIGH: Client-Side Session Hijacking & DOM Keystroke Logging (CWE-79)";
        killChain = [
            {
                stage: "Stage 1: Reflection / Sink Discovery",
                tactic: "TA0043 (Reconnaissance)",
                detail: `Adversary locates dynamic reflection sinks (e.g. innerHTML, search parameters) on ${hostname}.`
            },
            {
                stage: "Stage 2: WAF & Context-Aware Encoding Bypass",
                tactic: "TA0005 (Defense Evasion)",
                detail: "Adversary breaks out of HTML attributes or script contexts using event handlers without <script> tags."
            },
            {
                stage: "Stage 3: Script Execution & Session Theft",
                tactic: "TA0001 (Initial Access) / T1189",
                detail: "Victim visits adversary link; injected JavaScript executes in victim session, exfiltrating document.cookie or localStorage JWTs."
            },
            {
                stage: "Stage 4: Account Takeover & Client-Side Phishing",
                tactic: "TA0010 (Exfiltration) / T1056",
                detail: "Adversary uses stolen session tokens to impersonate the victim or renders fake credentials modal to harvest passwords."
            }
        ];
        offensiveMatrix = {
            tailored_payload: "<img src=x onerror=alert(document.domain)>",
            waf_bypass: "SVG / Autofocus event handlers: '<svg/onload=confirm(1)>' or '<input autofocus onfocus=alert(1)>' to bypass tag blacklists.",
            reproduction_curl: `curl -ik -X GET "${pageUrl.includes('?') ? pageUrl + "&test=%3Csvg/onload=alert(1)%3E" : pageUrl + "?test=%3Csvg/onload=alert(1)%3E"}"`
        };
        virtualPatch = {
            title: "Content Security Policy (CSP) 30-Second Virtual Defense",
            waf_rule: "# Add strict CSP Header at Web Server / Reverse Proxy layer\nadd_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self';\" always;"
        };
        logicHypotheses = "Ensure all HTML reflection sinks utilize safe APIs (textContent) and enforce context-aware entity encoding.";
    } else {
        blastRadius = "INFORMATIONAL: Baseline Hardening & Transport Layer Security";
        killChain = [
            {
                stage: "Stage 1: Passive Reconnaissance",
                tactic: "TA0043 (Reconnaissance)",
                detail: `Automated adversary tools fingerprint open ports, HTTP headers, and cookie attributes on ${hostname}.`
            },
            {
                stage: "Stage 2: Transport / Protocol Probing",
                tactic: "TA0005 (Defense Evasion)",
                detail: "Checking for missing HSTS headers, non-standard ports, or cleartext HTTP downgrade opportunities."
            },
            {
                stage: "Stage 3: Credential Sniffing / Session Tampering",
                tactic: "TA0006 (Credential Access)",
                detail: "Adversaries on public Wi-Fi or compromised routers intercept unencrypted transport cookies if Secure flag is omitted."
            },
            {
                stage: "Stage 4: Post-Exploitation Hygiene Assessment",
                tactic: "TA0040 (Impact)",
                detail: "Baseline configuration review shows target maintains solid defense-in-depth posture."
            }
        ];
        offensiveMatrix = {
            tailored_payload: "OPTIONS / HTTP/1.1 (HTTP Method Enumeration & Header Inspection)",
            waf_bypass: "Protocol Downgrade testing: Attempting HTTP/1.0 connections or stripping Strict-Transport-Security.",
            reproduction_curl: `curl -I -k "${pageUrl}"`
        };
        virtualPatch = {
            title: "Nginx Production Security Headers Configuration",
            waf_rule: "# Production Security Headers\nadd_header X-Content-Type-Options \"nosniff\" always;\nadd_header X-Frame-Options \"DENY\" always;\nadd_header Referrer-Policy \"strict-origin-when-cross-origin\" always;"
        };
        logicHypotheses = "Target application exhibits strong baseline hygiene. Continue monitoring with ThreatLens passive ocular engine.";
    }

    const why = vulnerabilityLocations.map(loc => loc.title + ": " + loc.detail);

    const userMessage = (isPhpCve || isCmdInjection || isSqli || isBac)
        ? "⚠️ Critical security vulnerability detected on this page — safe for authorized lab testing, but never enter personal data here."
        : "Protected by ThreatLens ocular engine. Zero cloud exposure.";

    
    // 8. AI Autonomous False-Positive Triage & Evaluation
    const falsePositiveTriage = [];
    findings.forEach(f => {
        const type = f.type || "";
        const loc = f.location || f.details?.location || f.details?.items?.[0]?.location || "";
        const prev = f.preview || f.details?.preview || f.details?.items?.[0]?.preview || "";
        const reason = f.reason || f.details?.reason || f.details?.items?.[0]?.reason || "";
        const fullText = (loc + " " + prev + " " + reason + " " + pathname).toLowerCase();

        // Check ASP.NET __doPostBack and void(0)
        if (/__dopostback\b|webform_dopostbackwithoptions|javascript:\s*void\s*\(\s*0\s*\)|javascript:\s*history\.(?:back|go)/i.test(prev) ||
            (type === "REACT_JAVASCRIPT_URL_INJECTION" && /__dopostback/i.test(fullText))) {
            falsePositiveTriage.push({
                finding_type: type || "REACT_JAVASCRIPT_URL_INJECTION",
                target: loc || "javascript:__doPostBack",
                verdict: "FALSE_POSITIVE",
                confidence: 0.99,
                technical_justification: "Standard ASP.NET WebForms internal event postback handler. It does not accept or execute user-controlled payload strings; harmless framework behavior.",
                action: "SUPPRESS"
            });
        }
        // Check Benign Educational / Institutional routes
        else if ((type === "UNPROTECTED_ADMIN_ROUTE" || type === "EXPOSED_ADMIN_ROUTE_UNPROTECTED") &&
                 /admin(?:istrator)?-(?:schemes|policies|policy|office|contact|admission|admissions|staff|downloads|portal|guide|faq|about|rules|help|notice|circular|info|updates|events|academic|syllabus|fee|fees|hostel|library|placement|alumni)\b/i.test(fullText)) {
            falsePositiveTriage.push({
                finding_type: type,
                target: loc || "/admin-schemes",
                verdict: "FALSE_POSITIVE",
                confidence: 0.96,
                technical_justification: "Public institutional/educational informational route (e.g. scholarship/administrative schemes). Read-only public information, not an unauthenticated administrative dashboard.",
                action: "SUPPRESS"
            });
        }
        // Check Search GET Forms
        else if ((type === "SENSITIVE_GET_FORM" || type === "INSECURE_PASSWORD_TRANSMISSION") &&
                 /(?:name=['"]?(?:q|query|search|s|page|filter|lang)['"]?|type=['"]search['"])/i.test(prev) &&
                 !/type=['"]password['"]/i.test(prev)) {
            falsePositiveTriage.push({
                finding_type: type,
                target: loc || "Search Form",
                verdict: "FALSE_POSITIVE",
                confidence: 0.98,
                technical_justification: "Standard public search or catalog filter form. Idempotent GET method is standard web architecture for searchable queries and does not transmit sensitive credentials.",
                action: "SUPPRESS"
            });
        }
        // Check Missing CSRF on read-only search inputs
        else if (type === "MISSING_CSRF_PROTECTION" &&
                 /(?:name=['"]?(?:q|query|search|s|page|filter|lang)['"]?|method=['"]get['"])/i.test(prev)) {
            falsePositiveTriage.push({
                finding_type: type,
                target: loc || "GET Form",
                verdict: "FALSE_POSITIVE",
                confidence: 0.97,
                technical_justification: "Non-state-changing search or filter form. Anti-CSRF tokens are not required for idempotent read-only actions (RFC 7231).",
                action: "SUPPRESS"
            });
        }
    });

    return {
        summary,
        blast_radius: blastRadius,
        kill_chain: killChain,
        offensive_matrix: offensiveMatrix,
        virtual_patch: virtualPatch,
        logic_hypotheses: logicHypotheses,
        false_positive_triage: falsePositiveTriage,
        layman_explanation: laymanExplanation,
        data_at_risk: Array.from(new Set(dataAtRisk)),
        vulnerability_locations: vulnerabilityLocations,
        why,
        how_to_solve_user: howToSolveUser,
        how_to_secure_dev: howToSecureDev,
        user_message: userMessage
    };
}

async function requestAIAnalysis(
    aiPayload,
    tabId,
    directApiKey = null
) {
    let geminiApiKey = directApiKey ? directApiKey.trim() : null;
    if (!geminiApiKey) {
        const config = await getStorage(["geminiApiKey"]);
        geminiApiKey = config.geminiApiKey ? config.geminiApiKey.trim() : null;
    }
    try {
        let result = null;

        if (geminiApiKey) {
            console.log("ThreatLens: Direct Gemini API mode active");
            const models = [
                "gemini-2.5-flash",
                "gemini-2.0-flash",
                "gemini-1.5-flash",
                "gemini-3.1-flash-lite",
                "gemini-2.0-flash-lite"
            ];
            let directSuccess = false;
            let directError = null;

            for (const model of models) {
                try {
                    const directUrl = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(geminiApiKey)}`;
                    const systemPrompt = `You are ThreatLens AI, an honest, skeptical Senior Application Security Engineer.
Your #1 rule is ACCURACY — zero exaggeration and zero hallucination:
1. EVIDENCE-FIRST: Judge strictly on concrete evidence present in the scan data. NEVER fabricate fake API payloads (like "promote_user" or "ADMIN_ACTION"), NEVER invent vulnerabilities, and NEVER assume server-side auth is missing just because a route string (like /admin-settings or /wp-admin/admin-ajax.php) appears in client-side code.
2. FALSE-POSITIVE TRIAGE FIRST: Critically evaluate every finding. Standard SaaS/React/Next.js/Nuxt/WordPress patterns (e.g., frontend route names, minified postMessage listeners, CSP-mitigated inline scripts, third-party CDN/CAPTCHA/payment iframes, UI/metadata cookies without HttpOnly) must be marked "FALSE_POSITIVE" with action "SUPPRESS".
3. PROPORTIONAL SEVERITY: If there are NO confirmed exploitable vulnerabilities, explicitly state "No confirmed exploitable vulnerability detected" and set offensive_matrix / kill_chain / virtual_patch fields to calm "N/A" guidance. NEVER recommend breaking rules like "deny all" on legitimate endpoints (e.g., admin-ajax.php).
4. PRACTICAL VALUE: Focus recommendations on genuine, verifiable improvements visible in the scan data (e.g., missing HTTP security headers like HSTS/CSP/X-Frame-Options/X-Content-Type-Options/Permissions-Policy, exposed Server/X-Powered-By banners, confirmed leaked secrets, or overly broad extension permissions).
5. Write clearly in plain, professional English.

You MUST return ONLY valid JSON matching this exact structure:
{
  "summary": "2-3 sentences synthesizing the true security posture, technology stack vulnerabilities, and attack chain viability.",
  "blast_radius": "Calculated blast radius and business risk (e.g. 'CRITICAL: Remote Code Execution & Host Takeover' or 'HIGH: Unauthenticated Administrative Access & Schema Manipulation').",
  "kill_chain": [
    {
      "stage": "Stage 1: Perimeter Reconnaissance",
      "tactic": "TA0043 (Reconnaissance)",
      "detail": "How an adversary maps this specific URL, ports, tech stack, and exposed parameters."
    },
    {
      "stage": "Stage 2: Filter & Route Bypass",
      "tactic": "TA0005 (Defense Evasion)",
      "detail": "How the adversary bypasses client-side route guards, WAF signatures, or input filters on this page."
    },
    {
      "stage": "Stage 3: Weaponized Exploitation",
      "tactic": "TA0001 (Initial Access) or TA0004 (Privilege Escalation)",
      "detail": "The exact exploitation mechanism targeting the detected vulnerability."
    },
    {
      "stage": "Stage 4: Post-Exploitation & Impact",
      "tactic": "TA0010 (Exfiltration) or TA0040 (Impact)",
      "detail": "The resulting impact: data extraction, unauthorized admin actions, or persistent backdoor."
    }
  ],
  "offensive_matrix": {
    "tailored_payload": "Context-aware exploit payload specifically crafted for this target URL/parameter.",
    "waf_bypass": "WAF evasion technique (e.g. Hex encoding, comment fragmentation, HTTP parameter pollution, or unicode normalization).",
    "reproduction_curl": "curl -ik -X GET 'https://example.com/target' -H 'User-Agent: Mozilla/5.0'"
  },
  "virtual_patch": {
    "title": "30-Second Reverse Proxy / WAF Defense (Nginx / Cloudflare / Apache)",
    "waf_rule": "# Immediate Production Virtual Patch\\nlocation /target {\\n    return 403;\\n}"
  },
  "logic_hypotheses": "Deep architectural reasoning about hidden business logic flaws or untested API routes related to this component.",
  "layman_explanation": "An engaging explanation for ordinary users with a vivid real-world analogy answering: Can an attacker steal passwords, money, or hijack accounts?",
  "data_at_risk": ["Specific data at risk, e.g. 'Database Records', 'Admin Session Cookies'"],
  "vulnerability_locations": [
    {
      "title": "Clear name of issue",
      "location": "Exact URL or element",
      "target": "Target component",
      "detail": "Why this spot is vulnerable."
    }
  ],
  "how_to_solve_user": [
    "Step 1: Actionable plain-language instruction for regular users.",
    "Step 2: Practical precaution."
  ],
  "how_to_secure_dev": {
    "title": "Developer Secure Code Fix",
    "steps": [
      "1. Architectural remediation instruction.",
      "2. Input validation or RBAC enforcement."
    ],
    "code_snippet": "// Concrete, copy-pasteable secure code fix\\n..."
  },
  "false_positive_triage": [
    {
      "finding_type": "Exact type of finding evaluated",
      "target": "Target endpoint or DOM element",
      "verdict": "FALSE_POSITIVE or TRUE_POSITIVE",
      "confidence": 0.95,
      "technical_justification": "Clear technical reason proving why this is a harmless framework behavior / false positive or an active verified vulnerability.",
      "action": "SUPPRESS or CONFIRM"
    }
  ],
  "user_message": "Clear 1-sentence verdict in a professional, protective tone."
}`;
                    const reqBody = {
                        contents: [
                            {
                                parts: [
                                    { text: systemPrompt + "\n\nSecurity Scan Data:\n" + JSON.stringify(aiPayload) }
                                ]
                            }
                        ],
                        generationConfig: {
                            responseMimeType: "application/json",
                            maxOutputTokens: 1800,
                            temperature: 0.15
                        }
                    };

                    const directRes = await fetch(directUrl, {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify(reqBody),
                        signal: AbortSignal.timeout(8000)
                    });

                    if (!directRes.ok) {
                        const errBody = await directRes.json().catch(() => ({}));
                        throw new Error(errBody?.error?.message || `HTTP ${directRes.status}`);
                    }

                    const directData = await directRes.json();
                    const text = directData?.candidates?.[0]?.content?.parts?.[0]?.text;
                    if (!text) throw new Error("Empty text in Gemini response");
                    let cleanJson = text.trim();
                    if (cleanJson.startsWith("```")) {
                        cleanJson = cleanJson.replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, "");
                    }
                    const parsed = JSON.parse(cleanJson);

                    result = {
                        success: true,
                        risk: aiPayload.overallRisk,
                        analysis: parsed
                    };
                    directSuccess = true;
                    break;
                } catch (dErr) {
                    directError = dErr;
                    console.warn(`Direct Gemini model ${model} unavailable: ${dErr.message}`);
                }
            }

            if (!directSuccess) {
                throw new Error(directError?.message || "All Gemini models are currently unavailable.");
            }
        } else {
            result = {
                success: false,
                needsApiKey: true,
                error: "Gemini API key not configured. Add your key in Settings to run AI analysis."
            };
        }

        if (!result || typeof result !== "object") {
            throw new Error("Invalid AI backend response");
        }

        const toSave = { latest_ai_analysis: result };
        if (tabId) {
            toSave[`ai_analysis_${tabId}`] = result;
        }
        await setStorage(toSave);
        console.log("ThreatLens: AI analysis stored successfully for tab:", tabId);
        return result;
    } catch (error) {
        console.error("ThreatLens: AI analysis failed:", error.message);
        aiRetryCooldown.set(tabId, Date.now());
        const fallback = {
            success: false,
            error: error.message || "AI analysis temporarily unavailable"
        };
        const toSave = { latest_ai_analysis: fallback };
        if (tabId) {
            toSave[`ai_analysis_${tabId}`] = fallback;
        }
        await setStorage(toSave);
        return fallback;
    }
}


// ==================================
// INITIAL EXTENSION SCAN
// ==================================

// Clean up stale tab storage entries to prevent quota accumulation
async function cleanupOldTabStorage() {
    try {
        const tabs = await chrome.tabs.query({});
        const activeIds = new Set(tabs.map(t => String(t.id)));
        chrome.storage.local.get(null, (all) => {
            if (!all) return;
            const keysToRemove = Object.keys(all).filter(k => {
                if (k.startsWith("scan_") || k.startsWith("ai_analysis_") || k.startsWith("ai_fingerprint_")) {
                    const id = k.split("_").pop();
                    return !activeIds.has(id);
                }
                return false;
            });
            if (keysToRemove.length > 0) {
                chrome.storage.local.remove(keysToRemove, () => {
                    console.log("ThreatLens: Pruned stale storage keys:", keysToRemove.length);
                });
            }
        });
    } catch (e) {
        // Safe ignore
    }
}

// Cleanup on tab close
chrome.tabs.onRemoved.addListener((closedTabId) => {
    chrome.storage.local.remove([`scan_${closedTabId}`, `ai_fingerprint_${closedTabId}`, `ai_analysis_${closedTabId}`]);
});

// Run stale cleanup on worker startup
cleanupOldTabStorage();

scanInstalledExtensions();


// ==================================
// AUTO-SCAN ON TAB NAVIGATION
// ==================================

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (
        changeInfo.status === "complete" &&
        tab &&
        tab.url &&
        (tab.url.startsWith("http://") || tab.url.startsWith("https://"))
    ) {
        chrome.tabs.sendMessage(tabId, { action: "REQUEST_SCAN" }, (response) => {
            if (chrome.runtime.lastError) {
                // Tab may still be loading content scripts
            } else if (response && response.data) {
                console.log("ThreatLens: Auto-scan completed for tab:", tabId);
            }
        });
    }
});
