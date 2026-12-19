

    // =========================================
    // HELPER: Luhn Validation
    // =========================================

    function isValidLuhn(number) {

        let sum = 0;
        let shouldDouble = false;

        for (
            let i = number.length - 1;
            i >= 0;
            i--
        ) {

            let digit =
                parseInt(number[i], 10);

            if (shouldDouble) {

                digit *= 2;

                if (digit > 9) {
                    digit -= 9;
                }
            }

            sum += digit;

            shouldDouble = !shouldDouble;
        }

        return sum % 10 === 0;
    }


    // =========================================
    // HELPER: AWS Secret Context Detection
    // =========================================

    function hasAWSSecretContext(text, index) {

        const contextStart =
            Math.max(0, index - 100);

        const contextEnd =
            Math.min(
                text.length,
                index + 140
            );

        const context =
            text
                .slice(
                    contextStart,
                    contextEnd
                )
                .toLowerCase();

        const contextPattern =
            /\b(aws[_ -]?secret|secret[_ -]?access[_ -]?key|aws[_ -]?secret[_ -]?access[_ -]?key|secret[_ -]?key)\b/;

        return contextPattern.test(
            context
        );
    }


    // =========================================
    // MAIN ANALYSIS
    // =========================================

    function analyzeSensitiveData() {

        const findings = [];


        // =========================================
        // PAGE TEXT
        // =========================================

        const pageText =
            document.body
                ? document.body.innerText
                : "";


        // =========================================
        // 1. EMAIL ADDRESS
        // =========================================

        const emailPattern =
            /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;

        const emails =
            pageText.match(
                emailPattern
            ) || [];


        if (emails.length > 0) {

            findings.push({

                category:
                    "SENSITIVE_DATA",

                type:
                    "EMAIL",

                severity:
                    "LOW",

                count:
                    emails.length,

                reason:
                    `${emails.length} email address(es) detected`,

                redactedValue:
                    "[REDACTED]"
            });
        }


        // =========================================
        // 2. JWT
        // =========================================

        const jwtPattern =
            /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;

        const jwtTokens =
            pageText.match(
                jwtPattern
            ) || [];


        if (jwtTokens.length > 0) {

            findings.push({

                category:
                    "SENSITIVE_DATA",

                type:
                    "JWT",

                severity:
                    "HIGH",

                count:
                    jwtTokens.length,

                reason:
                    `${jwtTokens.length} JWT-like token(s) detected`,

                redactedValue:
                    "[REDACTED]"
            });
        }


        // =========================================
        // 3. AWS ACCESS KEY
        // =========================================

        const awsAccessKeyPattern =
            /\bAKIA[0-9A-Z]{16}\b/g;

        const awsKeys =
            pageText.match(
                awsAccessKeyPattern
            ) || [];


        if (awsKeys.length > 0) {

            findings.push({

                category:
                    "SENSITIVE_DATA",

                type:
                    "AWS_ACCESS_KEY",

                severity:
                    "HIGH",

                count:
                    awsKeys.length,

                reason:
                    `${awsKeys.length} AWS access key-like value(s) detected`,

                redactedValue:
                    "[REDACTED]"
            });
        }


        // =========================================
        // 4. AWS SECRET-LIKE VALUE
        // =========================================

        /*
        * IMPORTANT:
        *
        * We intentionally do NOT use:
        *
        * /\b[A-Za-z0-9/+=]{40}\b/g
        *
        * because any random 40-character string
        * could be detected as an AWS secret.
        *
        * Instead, we require nearby AWS-secret context.
        */

        const awsSecretPattern =
            /\b[A-Za-z0-9/+=]{40}\b/g;

        let awsSecretCount = 0;

        let awsSecretMatch;


        while (
            (
                awsSecretMatch =
                    awsSecretPattern.exec(
                        pageText
                    )
            ) !== null
        ) {

            const value =
                awsSecretMatch[0];

            const index =
                awsSecretMatch.index;


            if (
                hasAWSSecretContext(
                    pageText,
                    index
                )
            ) {

                awsSecretCount++;
            }
        }


        if (awsSecretCount > 0) {

            findings.push({

                category:
                    "SENSITIVE_DATA",

                type:
                    "AWS_SECRET_LIKE",

                severity:
                    "HIGH",

                count:
                    awsSecretCount,

                reason:
                    `${awsSecretCount} AWS secret-like value(s) detected with AWS secret context`,

                redactedValue:
                    "[REDACTED]"
            });
        }


        // =========================================
        // 5. CREDIT CARD-LIKE VALUE
        // =========================================

        const cardPattern =
            /\b(?:\d[ -]?){13,19}\b/g;

        const cardCandidates =
            pageText.match(
                cardPattern
            ) || [];


        const validCardCandidates =
            cardCandidates.filter(
                (value) => {

                    const digits =
                        value.replace(
                            /\D/g,
                            ""
                        );


                    if (
                        digits.length < 13 ||
                        digits.length > 19
                    ) {
                        return false;
                    }


                    return isValidLuhn(
                        digits
                    );
                }
            );


        if (
            validCardCandidates.length > 0
        ) {

            findings.push({

                category:
                    "SENSITIVE_DATA",

                type:
                    "CREDIT_CARD",

                severity:
                    "HIGH",

                count:
                    validCardCandidates.length,

                reason:
                    `${validCardCandidates.length} valid credit-card-like value(s) detected`,

                redactedValue:
                    "[REDACTED]"
            });
        }


        // =========================================
        // 6. TOKEN / SECRET ASSIGNMENT
        // =========================================

        const secretPattern =
            /\b(?:token|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*["']?[A-Za-z0-9_\-./+=]{12,}["']?/gi;

        const secrets =
            pageText.match(
                secretPattern
            ) || [];


        if (secrets.length > 0) {

            findings.push({

                category:
                    "SENSITIVE_DATA",

                type:
                    "TOKEN_OR_SECRET",

                severity:
                    "HIGH",

                count:
                    secrets.length,

                reason:
                    `${secrets.length} token/secret-like value(s) detected`,

                redactedValue:
                    "[REDACTED]"
            });
        }


        // =========================================
        // 7. PASSWORD-LIKE VALUE
        // =========================================

        const passwordPattern =
            /\b(?:password|passwd|pwd)\s*[:=]\s*["']?[^\s"']{6,}["']?/gi;

        const passwords =
            pageText.match(
                passwordPattern
            ) || [];


        if (passwords.length > 0) {

            findings.push({

                category:
                    "SENSITIVE_DATA",

                type:
                    "PASSWORD_LIKE",

                severity:
                    "HIGH",

                count:
                    passwords.length,

                reason:
                    `${passwords.length} password-like value(s) detected`,

                redactedValue:
                    "[REDACTED]"
            });
        }


        // =========================================
        // 7B. BROWSER LOCALSTORAGE & JWT AUDITING
        // =========================================
        let storageJwtCount = 0;
        let storageSecretCount = 0;
        try {
            if (typeof window !== "undefined" && window.localStorage) {
                for (let i = 0; i < window.localStorage.length; i++) {
                    const key = window.localStorage.key(i);
                    const val = window.localStorage.getItem(key) || "";
                    if (val.length > 20 && /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/.test(val)) {
                        storageJwtCount++;
                    } else if (val.length > 5 && /^(?:token|auth(?:_token)?|jwt|access_token|secret)$/i.test(key)) {
                        storageSecretCount++;
                    }
                }
            }
        } catch (e) {}

        if (storageJwtCount > 0) {
            findings.push({
                category: "SENSITIVE_DATA",
                type: "INSECURE_LOCALSTORAGE_JWT",
                severity: "HIGH",
                count: storageJwtCount,
                reason: `${storageJwtCount} unencrypted JWT token(s) stored in browser localStorage (susceptible to XSS session hijacking)`,
                redactedValue: "[REDACTED_JWT_TOKEN]"
            });
        }

        if (storageSecretCount > 0) {
            findings.push({
                category: "SENSITIVE_DATA",
                type: "TOKEN_OR_SECRET",
                severity: "HIGH",
                count: storageSecretCount,
                reason: `${storageSecretCount} authentication secret(s) stored in browser localStorage`,
                redactedValue: "[REDACTED_SECRET]"
            });
        }

        // =========================================
        // 7C. HIGH-CONFIDENCE INLINE SCRIPT SECRET LEAKS
        // =========================================
        const secretSignatures = [
            { label: "Stripe Live Secret Key", severity: "CRITICAL", regex: /\bsk_live_[0-9a-zA-Z]{20,}\b/g },
            { label: "GitHub Personal Access Token", severity: "CRITICAL", regex: /\b(?:ghp_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{40,})\b/g },
            { label: "Slack Token", severity: "HIGH", regex: /\bxox[baprs]-[0-9A-Za-z-]{20,}\b/g },
            { label: "AWS Access Key ID", severity: "CRITICAL", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
            { label: "OpenAI Secret Key", severity: "CRITICAL", regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/g },
            { label: "Private Key Block", severity: "CRITICAL", regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g }
        ];

        const inlineSecretItems = [];
        const seenSecretTypes = new Set();
        const inlineScriptsForSecrets = document.querySelectorAll("script:not([src])");
        inlineScriptsForSecrets.forEach((scriptEl, idx) => {
            const rawCode = scriptEl.textContent || "";
            if (!rawCode || rawCode.length > 500000) return;
            secretSignatures.forEach((sig) => {
                sig.regex.lastIndex = 0;
                const match = sig.regex.exec(rawCode);
                if (match) {
                    const matched = match[0];
                    const redacted = matched.slice(0, Math.min(8, matched.length)) + "...[REDACTED]";
                    seenSecretTypes.add(sig.label);
                    if (inlineSecretItems.length < 10) {
                        inlineSecretItems.push({
                            title: sig.label,
                            location: `Inline <script> #${idx + 1}`,
                            preview: redacted,
                            type: "Hardcoded Secret in Script",
                            detail: `High-confidence secret pattern matched (${sig.severity})`,
                            pageUrl: window.location.href,
                            fileName: `Inline Script #${idx + 1}`,
                            sourceType: "Inline JavaScript"
                        });
                    }
                }
            });
        });

        if (inlineSecretItems.length > 0) {
            const hasCritical = inlineSecretItems.some(i => i.detail.includes("CRITICAL"));
            findings.push({
                category: "SENSITIVE_DATA",
                type: "HARDCODED_SECRET_LEAK",
                severity: hasCritical ? "CRITICAL" : "HIGH",
                count: inlineSecretItems.length,
                reason: `${inlineSecretItems.length} hardcoded secret/credential leak(s) detected in inline scripts (${Array.from(seenSecretTypes).join(", ")})`,
                redactedValue: "[REDACTED]",
                details: {
                    title: "Hardcoded Secrets in Client-Side JavaScript",
                    items: inlineSecretItems,
                    riskExplanation: "Private API keys, tokens, or private key blocks embedded in client-side scripts are publicly readable by every visitor and can lead to account takeover, unauthorized billing, or data breaches.",
                    solution: "1. Immediately revoke and rotate the exposed key(s).\n2. Move secret operations to a server-side backend or serverless proxy.\n3. Never ship private credentials in frontend bundles or inline HTML."
                }
            });
        }

        // =========================================
        // 8. NO FINDINGS
        // =========================================

        if (
            findings.length === 0
        ) {

            findings.push({

                category:
                    "SENSITIVE_DATA",

                type:
                    "NO_SENSITIVE_DATA",

                severity:
                    "LOW",

                count:
                    0,

                reason:
                    "No sensitive data patterns detected"
            });
        }


        return findings;
    }