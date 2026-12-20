<div align="center">

# 🛡️ ThreatLens

### Ocular Web Security, Real-Time Risk Alerts & Privacy-First Recon Extension

**A Standalone, Low-Noise Browser Extension for Security Researchers, Developers & Everyday Users.**

[![Chrome Extension](https://img.shields.io/badge/Chrome-Manifest_V3-4285F4?style=for-the-badge&logo=googlechrome&logoColor=white)](https://developer.chrome.com/docs/extensions/develop/migrate/what-is-mv3)
[![JavaScript](https://img.shields.io/badge/JavaScript-ES6+-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)](https://developer.mozilla.org/en-US/docs/Web/JavaScript)
[![Gemini AI](https://img.shields.io/badge/Gemini_AI-BYOK_Optional-8E75B2?style=for-the-badge&logo=googlegemini&logoColor=white)](#-optional-google-gemini-ai-analysis-byok)
[![Privacy First](https://img.shields.io/badge/Privacy-100%25_Local_First-39FF88?style=for-the-badge&logo=shield&logoColor=black)](#-privacy-by-design)
[![Zero Backend](https://img.shields.io/badge/Backend-Zero_Server_Needed-blueviolet?style=for-the-badge)](#-architecture)

*Live HTTP header & cookie audits. Real-time risk badges & alerts. Secret leak detection. Optional Gemini AI false-positive triage. Clean Markdown & PDF reports.*

</div>

---

## 🔍 Overview

**ThreatLens** is a Chrome (Manifest V3) browser security extension built for passive client-side vulnerability assessment, reconnaissance, HTTP security header auditing, and browser extension privilege review.

It runs **100% locally inside your browser** with zero backend servers. Unlike noisy scanners that flag every normal script or iframe as a threat, ThreatLens cleanly separates **real security issues** from **informational page inventory**, and supports optional **Bring-Your-Own-Key (BYOK) Google Gemini AI** for deep analysis and false-positive triage — never substituting fake hardcoded summaries when no AI key is configured.

---

## ✨ Key Capabilities

| Capability | Technical Details |
|---|---|
| 🎯 **OWASP Top 10 & CVE Engine** | Passive signature checks for SQL Injection, Command Injection, Path Traversal / LFI, File Upload, Reflected/Stored/DOM XSS, CSRF, Open Redirects, and real-world CVEs (e.g., **CVE-2024-4577**, **CVE-2020-11022**). |
| 🧹 **Zero-Noise Risk Scoring** | Cleanly separates real security risks from harmless page inventory (external/inline scripts, resources, empty/verified hidden iframes, public emails, SPA/newsletter email forms, Next.js hydration blocks). |
| 🔔 **Instant Visual Risk Alerts** | **Pinned:** Clean corner color dot drawn on the toolbar icon (`green` SAFE, `blue` LOW, `amber` MEDIUM, blinking `red` HIGH, fast-blinking `red` CRITICAL) with zero symbol clutter and hover tooltip. **Unpinned:** Subtle Shadow DOM pulsing alert pill on `HIGH`/`CRITICAL` pages only. |
| 🛡️ **Live HTTP Security Headers & Cookies** | Captures real response headers via `webRequest.onHeadersReceived` (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Server`/`X-Powered-By` banners) and lists exact session/auth-like cookie names missing `HttpOnly` (values never exposed). |
| 🔑 **Hardcoded Secret Leak Scanner** | Detects high-confidence leaked secrets in inline `<script>` blocks (Stripe live keys, GitHub PATs, Slack tokens, AWS keys, OpenAI keys, private key blocks) with automatic `[REDACTED]` masking. |
| 🕵️ **Recon & Attack Surface Suite** | Passive tech stack fingerprinting (`React`, `Next.js`, `Nuxt.js`, `Cloudflare`, `jQuery`, etc.), internal API route discovery, hidden form parameters, and CSP mitigation parsing (`Strict Nonce/Hash`, `unsafe-inline`, `unsafe-eval`). |
| 📊 **CVSS v3.1 & Verification Guides** | Standardized CVSS v3.1 Base Scores, Vector Strings, remediation snippets, and safe ethical verification steps inside finding detail modals. |
| ✦ **Optional Gemini AI (BYOK)** | Real Google Gemini AI analysis only — no fake local fallback. Feeds sanitized findings, header statuses, exact cookie names, and tech stack to Gemini for executive summaries, kill-chain reasoning, code fixes, and **autonomous false-positive triage** (automatically removes confirmed false positives and recalculates risk). |
| 📑 **Clean Report Exports** | One-row export bar with **`Export Report (.md)`** (full audit report separating Actionable Issues from Page Inventory, enriched with real Gemini AI output when run) and **`Export PDF`** (CSP-safe print-ready HTML report). Individual finding cards also include **`Copy PoC`** for HackerOne/Bugcrowd format. |
| 🧩 **Extension Privilege Audit** | Reviews installed Chrome extensions and flags high-impact permissions (`cookies`, `webRequest`, `scripting`, broad host access). |

---

## 🔒 Privacy by Design

- **100% Local-First Scanning**: All DOM, form, header, cookie, secret, and extension checks run strictly inside your browser.
- **Zero Fake Cloud / Zero Hidden Server**: ThreatLens has no backend server.
- **Strict BYOK AI**: Your personal Google Gemini API key is stored locally in `chrome.storage.local` and is only sent directly to Google's Gemini endpoint (`generativelanguage.googleapis.com`) when you click **✦ Analyze with AI**.
- **Built-in Sanitizer & Redaction**: URLs, tokens, JWTs, cookies, emails, and matched secret previews are stripped/redacted (`[REDACTED]`) before display or AI analysis. Raw cookie values are never sent to AI.

---

## 🏗️ Architecture

```text
                                Chrome Browser
                                      │
          ┌───────────────────────────┼───────────────────────────┐
          ▼                           ▼                           ▼
 ┌──────────────────┐      ┌──────────────────────┐     ┌──────────────────┐
 │ ThreatLens Popup │      │    Full Dashboard    │     │  In-Page Alert   │
 │  (Quick Verdict) │      │ (Recon, Headers, AI) │     │ (HIGH/CRIT Only) │
 └──────────────────┘      └──────────────────────┘     └──────────────────┘
          │                           │                           │
          └───────────────────────────┼───────────────────────────┘
                                      ▼
                     ┌─────────────────────────────────┐
                     │    Background Service Worker    │
                     │ - Live HTTP Header Capture      │
                     │ - Toolbar Badge & Blink Alerts  │
                     │ - Extension Permission Audit    │
                     │ - Optional Gemini AI (BYOK)     │
                     └─────────────────────────────────┘
                                      │
                                      ▼
 ┌────────────────────────────────────────────────────────────────────────┐
 │                    Content Security Engine (In-Memory)                 │
 │                                                                        │
 │  cve-registry.js              security-auditor.js    ai-sanitizer.js   │
 │  web-vulnerability-security   sensitive-data-sec     risk-engine.js    │
 │  dom / form / script-iframe   phishing / prompt-inj  url-security.js   │
 └────────────────────────────────────────────────────────────────────────┘
```

---

## 📁 Repository Structure

```text
ThreatLens_MadDoG/
├── manifest.json                       # Chrome Manifest V3 configuration
├── README.md                           # Project documentation & user guide
├── background/
│   └── service-worker.js               # Header capture, toolbar badge/blink alerts, extension audit & BYOK Gemini caller
├── content/
│   ├── ai-sanitizer.js                 # URL/secret redaction & clean signal-only AI payload builder
│   ├── content.js                      # Content script orchestrator, mutation observer & in-page alert pill
│   ├── cve-registry.js                 # CVE/OWASP rule definitions with CVSS v3.1 & verification steps
│   ├── dom-security.js                 # Passive DOM structure inspector
│   ├── extension-security.js           # Extension privilege helper module
│   ├── form-security.js                # Form method, password-in-GET, cross-origin & sensitive input analyzer
│   ├── phishing-security.js            # Heuristic phishing & domain spoofing analyzer
│   ├── prompt-injection-security.js    # Client-side prompt injection detector
│   ├── risk-engine.js                  # Noise-filtered composite risk calculator
│   ├── script-iframe-security.js       # Script sinks, third-party scripts & verified/unverified iframe auditor
│   ├── security-auditor.js             # Tech profiler, API route scout, CSP parser & cookie hygiene auditor
│   ├── sensitive-data-security.js      # Credit card (Luhn), localStorage JWT & inline script secret leak scanner
│   ├── url-security.js                 # URL protocol, port & query parameter analyzer
│   └── web-vulnerability-security.js   # Execution runner for CVE registry rules
├── dashboard/
│   ├── dashboard.html                  # Full-page dashboard, recon suite, AI analysis & settings UI
│   ├── dashboard.css                   # Dashboard styling & responsive layouts
│   └── dashboard.js                    # Dashboard renderer, false-positive triage purge, .md & PDF exporters
├── icons/                              # Extension icons (16px, 32px, 48px, 128px)
└── popup/
    ├── popup.html                      # Quick-access toolbar popup UI
    ├── popup.css                       # Popup styling
    └── popup.js                        # Popup risk summary & dashboard launcher
```

---

## 🚀 Step-by-Step User Guide

### Step 1: Install & Load in Google Chrome

1. Clone or download this repository:
   ```bash
   git clone https://github.com/pallavimahajan369/ThreatLens_MadDoG.git
   ```
2. Open Chrome and navigate to `chrome://extensions/`.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select the folder containing `manifest.json`.
5. ThreatLens is now active!

*(Whenever you update the code or reload the extension, press **F5** on already-open tabs so the fresh content script runs and live HTTP response headers are captured.)*

---

### Step 2: Watch Toolbar & In-Page Alerts

- **Pinned to toolbar:** Click the puzzle icon (🧩) and pin **ThreatLens**.
  - **Green dot** → `SAFE`
  - **Blue dot** → `LOW` (no major threats)
  - **Amber dot** → `MEDIUM`
  - **Blinking red dot** → `HIGH` (hover for reason)
  - **Fast-blinking red dot** → `CRITICAL` (hover for reason)
- **Not pinned:** If a website triggers **`HIGH`** or **`CRITICAL`** risk, ThreatLens shows a dismissible pulsing red alert pill in the bottom-right corner — click it to jump straight into the dashboard for that tab.

*(Toolbar and in-page alerts are driven strictly by **website risk**, so normal high-permission extensions like AdBlockers won't trigger false red alerts on every site.)*

---

### Step 3: Deep Audit Dashboard

Click the ThreatLens icon → **View Details** to inspect:

- **Overview:** Overall Risk, Website Security, Active CVE/CWE count, Extension Security, and Privacy Status.
- **Security Findings:** Real issues vs. harmless inventory items (harmless inventory items omit `Copy PoC` clutter). Click **View Details →** on any finding for CVSS v3.1 score, root cause, verification steps, and code fix.
- **Extension Security:** Per-extension permissions and risk breakdown.
- **Ethical Hacker & Security Auditor Suite:**
  - **Technology Profile** (frameworks, CDN/WAF)
  - **Attack Surface & Discovered Routes** (JS-discovered endpoints, hidden inputs, HTML comments)
  - **Header & Cookie Hygiene** (live HTTP headers checklist + exact cookie names missing `HttpOnly`)

---

### Step 4: Export Reports

At the top of the **Ethical Hacker & Security Auditor Suite**:

- **`📑 Export Report (.md)`** — Downloads a structured Markdown audit report with Executive Summary (real Gemini AI summary when available), Tech Stack, Discovered Routes, Actionable Security Findings, HTTP Headers table, cookie names, Informational Page Inventory, and recommended code fix.
- **`🖨️ Export PDF`** — Opens a clean, print-ready standalone HTML report in a new tab. Press `Ctrl+P` (or `Cmd+P`) → **Save as PDF**.
- **`📋 Copy PoC`** *(on actionable finding cards)* — Copies a HackerOne/Bugcrowd-formatted PoC report for that specific finding.

---

### Step 5: (Optional) Google Gemini AI Analysis (BYOK)

ThreatLens performs **100% local scanning** without any API key and shows **no fake AI output** when unconfigured. For deep AI reasoning and false-positive triage:

1. Scroll to **Settings & Protection Controls** in the dashboard.
2. Get a free API key from [Google AI Studio](https://aistudio.google.com/apikey).
3. Paste it into **Personal Google Gemini API Key** and click **Save Key** (stored locally in `chrome.storage.local`).
4. Click **✦ Analyze with AI** on any scanned page to get:
   - Executive Threat Summary & Blast Radius
   - Multi-Stage Attack Chain & WAF/Mitigation Notes
   - **Autonomous False-Positive Triage** (removes verified false positives and recalculates website risk)
   - Plain-language user explanation & developer code fix

---

## ⚖️ Ethical Use & Disclaimer

> [!IMPORTANT]
> ThreatLens is designed for authorized security assessments, defensive hardening, bug bounty research within permitted scope, and educational learning. Always obtain explicit permission before testing third-party infrastructure.
