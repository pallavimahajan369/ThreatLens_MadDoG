let __tlAlertDismissed = false;
let __tlAlertHost = null;

function updateInPageThreatAlert(riskResult) {
    if (typeof document === "undefined" || !document.documentElement) return;
    const level = String(riskResult?.level || "SAFE").toUpperCase();
    const isUrgent = level === "HIGH" || level === "CRITICAL";

    if (!isUrgent || __tlAlertDismissed) {
        if (__tlAlertHost && __tlAlertHost.parentNode) {
            __tlAlertHost.parentNode.removeChild(__tlAlertHost);
            __tlAlertHost = null;
        }
        return;
    }

    const reasonText = (Array.isArray(riskResult?.reasons) && riskResult.reasons[0])
        ? String(riskResult.reasons[0]).slice(0, 110)
        : "Potential security threat detected on this page.";

    if (__tlAlertHost && __tlAlertHost.parentNode) {
        __tlAlertHost.parentNode.removeChild(__tlAlertHost);
    }

    const host = document.createElement("div");
    host.id = "threatlens-alert-host";
    host.style.cssText = "all:initial;position:fixed;bottom:18px;right:18px;z-index:2147483647;";

    const shadow = host.attachShadow({ mode: "closed" });
    const bg = level === "CRITICAL" ? "#991b1b" : "#b91c1c";
    const glow = level === "CRITICAL" ? "rgba(220,38,38,0.85)" : "rgba(239,68,68,0.75)";

    const style = document.createElement("style");
    style.textContent = `
        @keyframes tlPulse {
            0%, 100% { box-shadow: 0 6px 22px rgba(0,0,0,0.35), 0 0 0 0 ${glow}; }
            50% { box-shadow: 0 6px 22px rgba(0,0,0,0.35), 0 0 0 9px rgba(239,68,68,0); }
        }
        .pill {
            display:flex;align-items:center;gap:10px;max-width:340px;
            background:${bg};color:#fff;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
            padding:10px 12px;border-radius:12px;border:1px solid rgba(255,255,255,0.28);
            animation:tlPulse 1.6s infinite;cursor:pointer;
        }
        .dot { width:10px;height:10px;border-radius:50%;background:#fef08a;flex-shrink:0; }
        .body { display:flex;flex-direction:column;gap:2px;min-width:0; }
        .title { font-size:12px;font-weight:800;letter-spacing:0.3px; }
        .desc { font-size:11px;opacity:0.92;white-space:nowrap;overflow:hidden;text-overflow:ellipsis; }
        .close {
            background:rgba(0,0,0,0.25);color:#fff;border:none;border-radius:6px;
            width:22px;height:22px;cursor:pointer;font-size:14px;line-height:1;flex-shrink:0;
        }
        .close:hover { background:rgba(0,0,0,0.45); }
    `;

    const pill = document.createElement("div");
    pill.className = "pill";

    const dot = document.createElement("span");
    dot.className = "dot";

    const body = document.createElement("div");
    body.className = "body";

    const title = document.createElement("div");
    title.className = "title";
    title.textContent = `⚠ ThreatLens: ${level} RISK`;

    const desc = document.createElement("div");
    desc.className = "desc";
    desc.textContent = reasonText;

    body.appendChild(title);
    body.appendChild(desc);

    const closeBtn = document.createElement("button");
    closeBtn.className = "close";
    closeBtn.type = "button";
    closeBtn.textContent = "×";
    closeBtn.title = "Dismiss alert";
    closeBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        __tlAlertDismissed = true;
        if (host.parentNode) host.parentNode.removeChild(host);
        __tlAlertHost = null;
    });

    pill.addEventListener("click", () => {
        try {
            if (chrome.runtime?.id) {
                chrome.runtime.sendMessage({ type: "OPEN_DASHBOARD" });
            }
        } catch (e) {}
    });

    pill.appendChild(dot);
    pill.appendChild(body);
    pill.appendChild(closeBtn);
    shadow.appendChild(style);
    shadow.appendChild(pill);
    document.documentElement.appendChild(host);
    __tlAlertHost = host;
}

function scanPage(reason = "page-load") {
    try {
        const currentURL = window.location.href;

        // Detect active Content Security Policy (meta tag or window headers)
        let activeCsp = null;
        try {
            if (typeof detectAndParseActiveCsp === "function") {
                activeCsp = detectAndParseActiveCsp();
            }
        } catch (e) {
            activeCsp = null;
        }

        // ===============================
        // BASIC PAGE INFORMATION
        // ===============================
        const result = {
            url: currentURL,
            title: document.title || "",
            forms: document.forms?.length || 0,
            scripts: document.scripts?.length || 0,
            iframes: document.querySelectorAll("iframe").length,
            timestamp: new Date().toISOString(),
            reason: reason
        };

        // ===============================
        // URL SECURITY ANALYSIS
        // ===============================
        let urlFindings = [];
        try {
            urlFindings = analyzeURL(currentURL);
        } catch (e) {
            console.error("ThreatLens: analyzeURL error:", e);
        }
        result.urlFindings = urlFindings;

        // ===============================
        // DOM SECURITY ANALYSIS
        // ===============================
        let domFindings = [];
        try {
            domFindings = analyzeDOM(activeCsp);
        } catch (e) {
            console.error("ThreatLens: analyzeDOM error:", e);
        }
        result.domFindings = domFindings;

        // ===============================
        // FORM SECURITY ANALYSIS
        // ===============================
        let formFindings = [];
        try {
            formFindings = analyzeFormSecurity();
        } catch (e) {
            console.error("ThreatLens: analyzeFormSecurity error:", e);
        }
        result.formFindings = formFindings;

        // ===============================
        // SCRIPT & IFRAME SECURITY
        // ===============================
        let scriptIframeFindings = [];
        try {
            scriptIframeFindings = analyzeScriptIframeSecurity(activeCsp);
        } catch (e) {
            console.error("ThreatLens: analyzeScriptIframeSecurity error:", e);
        }
        result.scriptIframeFindings = scriptIframeFindings;

        // ===============================
        // SENSITIVE DATA SECURITY
        // ===============================
        let sensitiveDataFindings = [];
        try {
            sensitiveDataFindings = analyzeSensitiveData();
        } catch (e) {
            console.error("ThreatLens: analyzeSensitiveData error:", e);
        }
        result.sensitiveDataFindings = sensitiveDataFindings;

        // ===============================
        // WEB VULNERABILITY SECURITY (SQLi, XSS, EXEC, LFI)
        // ===============================
        let webVulnerabilityFindings = [];
        try {
            if (typeof analyzeWebVulnerabilities === "function") {
                webVulnerabilityFindings = analyzeWebVulnerabilities(activeCsp);
            }
        } catch (e) {
            console.error("ThreatLens: analyzeWebVulnerabilities error:", e);
        }
        result.webVulnerabilityFindings = webVulnerabilityFindings;

        // ===============================
        // PROMPT INJECTION SECURITY
        // ===============================
        let promptInjectionFindings = [];
        try {
            promptInjectionFindings = analyzePromptInjection();
        } catch (e) {
            console.error("ThreatLens: analyzePromptInjection error:", e);
        }
        result.promptInjectionFindings = promptInjectionFindings;

        // ===============================
        // PHISHING SECURITY
        // ===============================
        let phishingRisk = { score: 0, risk: "LOW", signals: [] };
        try {
            phishingRisk = analyzePhishingRisk(
                urlFindings,
                domFindings,
                formFindings,
                scriptIframeFindings
            );
        } catch (e) {
            console.error("ThreatLens: analyzePhishingRisk error:", e);
        }
        result.phishingRisk = phishingRisk;

        // ===============================
        // SECURITY AUDITOR & RECON SUITE
        // ===============================
        let securityAudit = null;
        try {
            if (typeof analyzeSecurityAudit === "function") {
                securityAudit = analyzeSecurityAudit();
            }
        } catch (e) {
            console.error("ThreatLens: analyzeSecurityAudit error:", e);
        }
        result.securityAudit = securityAudit;

        // ===============================
        // APPLY CSP MITIGATIONS (BEFORE OVERALL RISK CALCULATION)
        // ===============================
        if (activeCsp && activeCsp.isActive && typeof applyCspMitigations === "function") {
            try {
                applyCspMitigations(result, activeCsp);
            } catch (e) {
                console.error("ThreatLens: applyCspMitigations error:", e);
            }
        }

        // ===============================
        // RISK ENGINE
        // ===============================
        const allFindings = [
            ...normalizeFindings(webVulnerabilityFindings, "WEB_VULNERABILITY"),
            ...normalizeFindings(urlFindings, "URL"),
            ...normalizeFindings(domFindings, "DOM"),
            ...normalizeFindings(formFindings, "FORM"),
            ...normalizeFindings(scriptIframeFindings, "SCRIPT_IFRAME"),
            ...normalizeFindings(sensitiveDataFindings, "SENSITIVE_DATA"),
            ...normalizeFindings(promptInjectionFindings, "PROMPT_INJECTION")
        ];

        let riskResult = { level: "SAFE", reasons: ["No significant security indicators detected"] };
        try {
            riskResult = calculateOverallRisk(allFindings);
        } catch (e) {
            console.error("ThreatLens: calculateOverallRisk error:", e);
        }
        result.risk = riskResult;

        // Show subtle floating alert even if the extension icon isn't pinned (HIGH / CRITICAL only)
        try {
            updateInPageThreatAlert(riskResult);
        } catch (e) {}

        if (!chrome.runtime?.id) {
            return result;
        }

        try {
            chrome.runtime.sendMessage(
                {
                    type: "SCAN_RESULT",
                    data: result
                },
                (response) => {
                    if (chrome.runtime.lastError) {
                        console.warn(
                            "ThreatLens: Message delivery:",
                            chrome.runtime.lastError.message
                        );
                        return;
                    }
                }
            );
        } catch (msgErr) {
            console.warn("ThreatLens: Failed to send SCAN_RESULT:", msgErr.message);
        }

        return result;
    } catch (err) {
        console.error("ThreatLens: scanPage critical error:", err);
    }
}

// Listen for on-demand scan requests and AI risk alert updates
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request && (request.action === "REQUEST_SCAN" || request.type === "REQUEST_SCAN")) {
        const res = scanPage("on-demand");
        sendResponse({ success: true, data: res });
        return true;
    }
    if (request && request.type === "UPDATE_RISK_ALERT") {
        try {
            updateInPageThreatAlert(request.risk);
        } catch (e) {}
        sendResponse({ success: true });
        return true;
    }
});

// Query live HTTP response headers (e.g. CSP) from background service worker
try {
    if (chrome.runtime?.id) {
        chrome.runtime.sendMessage({ type: "GET_SECURITY_HEADERS" }, (resp) => {
            if (resp && resp.headers) {
                if (typeof window !== "undefined") {
                    window.__threatlens_headers = resp.headers;
                }
                const currentCsp = typeof detectAndParseActiveCsp === "function" ? detectAndParseActiveCsp() : null;
                if (currentCsp && currentCsp.isActive) {
                    scanPage("headers-loaded");
                }
            }
        });
    }
} catch (e) {}

// START INITIAL SCAN
scanPage("page-load");

// ===============================
// MUTATION OBSERVER
// ===============================

let mutationTimer = null;
let scanScheduled = false;

function isSecurityRelevantMutation(mutations) {

    return mutations.some((mutation) => {

        if (
            mutation.type !== "childList" ||
            mutation.addedNodes.length === 0
        ) {
            return false;
        }

        for (const node of mutation.addedNodes) {

            if (node.nodeType !== Node.ELEMENT_NODE) {
                continue;
            }

            const element =
                /** @type {Element} */ (node);

            // Security-relevant elements
            if (
                element.matches(
                    "form, input, textarea, iframe, script, a, button"
                )
            ) {
                return true;
            }

            // Check descendants
            if (
                element.querySelector(
                    "form, input, textarea, iframe, script, a, button"
                )
            ) {
                return true;
            }
        }

        return false;
    });
}

const domObserver =
    new MutationObserver((mutations) => {

        if (
            !isSecurityRelevantMutation(
                mutations
            )
        ) {
            return;
        }

        clearTimeout(mutationTimer);

        mutationTimer = setTimeout(() => {

            if (scanScheduled) {
                return;
            }

            scanScheduled = true;

            scanPage("dom-mutation");

            scanScheduled = false;

        }, 500);
    });

if (document.documentElement) {

    domObserver.observe(
        document.documentElement,
        {
            childList: true,
            subtree: true
        }
    );
}
// ===============================
// SPA DYNAMIC NAVIGATION LISTENERS (Angular, React, Vue, OWASP Juice Shop)
// ===============================
if (typeof window !== "undefined") {
    window.addEventListener("hashchange", () => {
        setTimeout(() => scanPage("spa-hashchange"), 100);
    });

    window.addEventListener("popstate", () => {
        setTimeout(() => scanPage("spa-popstate"), 100);
    });

    try {
        if (window.history) {
            const origPushState = window.history.pushState;
            window.history.pushState = function() {
                origPushState.apply(this, arguments);
                setTimeout(() => scanPage("spa-pushState"), 150);
            };
            const origReplaceState = window.history.replaceState;
            window.history.replaceState = function() {
                origReplaceState.apply(this, arguments);
                setTimeout(() => scanPage("spa-replaceState"), 150);
            };
        }
    } catch (e) {}
}
