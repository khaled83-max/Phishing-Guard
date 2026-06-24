/**
 * Phishing Guard - Content Script
 * 
 * Performs DOM content analysis, parses forms, monitors urgency language,
 * and handles the injection of the warning banner in Shadow DOM.
 */

// Polyfill to unify browser extension API namespaces between Chrome and Firefox
const ext = typeof chrome !== 'undefined' ? chrome : browser;

// Official domains list to compare page markings against (for brand impersonation check)
const officialBrandDomains = {
    'paypal': 'paypal.com',
    'google': 'google.com',
    'microsoft': 'microsoft.com',
    'apple': 'apple.com',
    'amazon': 'amazon.com',
    'netflix': 'netflix.com',
    'facebook': 'facebook.com',
    'twitter': 'twitter.com',
    'instagram': 'instagram.com',
    'linkedin': 'linkedin.com',
    'github': 'github.com',
    'chase': 'chase.com',
    'bankofamerica': 'bankofamerica.com',
    'wellsfargo': 'wellsfargo.com',
    'binance': 'binance.com',
    'coinbase': 'coinbase.com'
};

/**
 * Scans page form tags for credentials and security violations.
 * Checks for passwords, unencrypted transmission protocols, and cross-origin destinations.
 */
function analyzeForms() {
    const forms = document.getElementsByTagName('form');
    let hasPasswordForm = false;
    let hasInsecureForm = false;

    for (const form of forms) {
        // Search for password entry fields
        const passwords = form.querySelectorAll('input[type="password"]');
        if (passwords.length > 0) {
            hasPasswordForm = true;
        }

        // Search for action submission URL destination
        const action = form.getAttribute('action');
        if (action) {
            try {
                // Resolve relative URLs using base URL
                const actionUrl = new URL(action, window.location.href);

                // Violation 1: Password data submitted to a third-party host (Cross-Origin)
                if (passwords.length > 0 && actionUrl.origin !== window.location.origin) {
                    hasInsecureForm = true;
                }

                // Violation 2: Submitting data to an unencrypted HTTP destination from an HTTPS site
                if (window.location.protocol === 'https:' && actionUrl.protocol === 'http:') {
                    hasInsecureForm = true;
                }
            } catch (e) {
                // Invalid action URL string
            }
        }
    }
    
    return {
        hasPasswordForm,
        hasInsecureForm,
        formsCount: forms.length
    };
}

/**
 * Searches visible body text for high-pressure or urgency trigger phrasing.
 */
function analyzeUrgencyPhrasing() {
    const textContent = document.body.innerText.toLowerCase();
    let score = 0;
    
    const urgencyPatterns = [
        "immediate action required",
        "account suspended",
        "verify within 24 hours",
        "unauthorized access detected",
        "security breach",
        "confirm password",
        "locked out",
        "suspend your account",
        "action required",
        "urgent",
        "update billing",
        "avoid suspension",
        "temporary suspension",
        "restore your account"
    ];

    urgencyPatterns.forEach(phrase => {
        if (textContent.includes(phrase)) {
            score++;
        }
    });

    return {
        hasUrgencyLanguage: score > 0,
        urgencyScore: score
    };
}

/**
 * Scans headings, titles, and image logo alternative texts for popular brand marks.
 * If brand indicators exist but the site domain is unofficial, marks impersonation.
 */
function analyzeBrandImpersonation() {
    const hostname = window.location.hostname.toLowerCase();
    const pageTitle = document.title.toLowerCase();
    
    // Check first heading tags
    const firstHeading = document.body.querySelector('h1, h2')?.innerText?.toLowerCase() || '';
    
    const brands = [
        'paypal', 'google', 'microsoft', 'apple', 'amazon', 'netflix', 
        'facebook', 'chase', 'bank of america', 'wellsfargo', 'binance', 'coinbase'
    ];

    for (const brand of brands) {
        const key = brand.replace(/\s+/g, '');
        const officialDomain = officialBrandDomains[key];
        
        if (officialDomain) {
            // Check if brand keyword appears in text elements
            const matchesText = pageTitle.includes(brand) || firstHeading.includes(brand);
            
            // Check if brand keyword is referenced in page images (logo filenames or alternative text)
            let matchesLogo = false;
            const images = document.getElementsByTagName('img');
            for (const img of images) {
                const altText = img.getAttribute('alt')?.toLowerCase() || '';
                const srcPath = img.getAttribute('src')?.toLowerCase() || '';
                if (altText.includes(brand) || srcPath.includes(brand)) {
                    matchesLogo = true;
                    break;
                }
            }

            // Flag if brand text or logo is present on an unofficial domain name
            if ((matchesText || matchesLogo) && hostname !== officialDomain && !hostname.endsWith('.' + officialDomain)) {
                return true;
            }
        }
    }
    return false;
}

/**
 * Compiles description messages based on triggered threat categories.
 */
function getThreatReason(record) {
    if (record.safeBrowsing.status === 'dangerous') {
        return "Google Safe Browsing reputation engine flagged this page as social engineering or malware.";
    }

    const reasons = [];
    if (record.heuristics.brandImpersonationMatch) {
        reasons.push(`Impersonation: mimicking brand '${record.heuristics.brandImpersonationMatch}' on an unofficial domain`);
    }
    if (record.heuristics.typosquattingMatch) {
        reasons.push(`Typosquatting: domain is a typo variation of '${record.heuristics.typosquattingMatch.matchedBrand}'`);
    }
    if (record.heuristics.isIpAddress) {
        reasons.push("IP-based domain obfuscation bypasses DNS");
    }
    if (record.contentChecks.hasInsecureForm) {
        reasons.push("Data capture: unencrypted or cross-origin form target");
    }
    if (record.contentChecks.hasBrandImpersonation) {
        reasons.push("Visual spoofing: brand symbols detected on an unauthorized domain");
    }
    if (record.redirectCount > 2) {
        reasons.push("Redirect behavior: site routed through rapid URL redirects");
    }
    if (!record.sslStatus.isHttps) {
        reasons.push("Connection: raw unencrypted HTTP protocol");
    }

    return reasons.length > 0 ? "Flagged items: " + reasons.slice(0, 2).join(", ") + "." : "Heuristic scanning flagged multiple risk anomalies on this site.";
}

/**
 * Creates and injects a warning banner isolated in a Shadow DOM.
 * This guarantees the warning cannot be disabled by the webpage's styles.
 */
function injectWarningBanner(record) {
    // Avoid double banners
    if (document.getElementById('phishing-guard-banner-root')) {
        console.log("[Phishing Guard] Banner already exists on this page. Skipping injection.");
        return;
    }

    const rootContainer = document.createElement('div');
    rootContainer.id = 'phishing-guard-banner-root';

    // CRITICAL: `all: initial` resets `display` to `inline` for a div, so position:fixed
    // inside the shadow root has no block container. We must explicitly set display:block
    // on the host element in the outer document so it occupies full-width block space.
    rootContainer.style.cssText = [
        'all: initial',
        'display: block',
        'position: fixed',
        'top: 0',
        'left: 0',
        'width: 100%',
        'z-index: 2147483647'
    ].join(' !important; ') + ' !important;';
    console.log("[Phishing Guard] Shadow DOM host element created and styled.");

    // Attach Shadow Root (Isolated CSS namespace)
    const shadowRoot = rootContainer.attachShadow({ mode: 'open' });

    // CRITICAL: Use an inline <style> tag instead of a <link> element.
    // <link> inside Shadow DOM loads asynchronously — the banner has zero height
    // until the stylesheet arrives, making it invisible on fast navigations.
    // Inlining the CSS ensures the banner is fully styled the instant it's painted.
    const inlineStyle = document.createElement('style');
    inlineStyle.textContent = `
        :host { all: initial; }
        .pg-banner-wrapper {
            display: block;
            width: 100%;
            background-color: #0c0d12;
            border-bottom: 3px solid #ff3b30;
            box-shadow: 0 8px 32px rgba(0,0,0,0.6);
            box-sizing: border-box;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            animation: pgSlideDown 0.35s cubic-bezier(0.16, 1, 0.3, 1);
        }
        @keyframes pgSlideDown {
            from { transform: translateY(-100%); }
            to   { transform: translateY(0); }
        }
        .pg-banner-content {
            max-width: 1280px;
            margin: 0 auto;
            padding: 16px 24px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 24px;
            box-sizing: border-box;
        }
        .pg-banner-header {
            display: flex;
            align-items: flex-start;
            gap: 16px;
            flex-grow: 1;
        }
        .pg-banner-icon-container {
            background-color: rgba(255,59,48,0.15);
            border: 1px solid rgba(255,59,48,0.3);
            color: #ff453a;
            padding: 10px;
            border-radius: 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }
        .pg-banner-icon { width: 24px; height: 24px; }
        .pg-banner-message { color: #f2f2f7; font-size: 14px; line-height: 1.5; }
        .pg-banner-title {
            margin: 0 0 4px 0;
            font-size: 16px;
            font-weight: 700;
            color: #ff453a;
        }
        .pg-banner-subtitle { margin: 0 0 6px 0; font-size: 14px; color: #d1d1d6; }
        .pg-banner-subtitle strong { color: #ff453a; font-weight: 700; }
        .pg-banner-description { margin: 0; font-size: 13px; color: #a2a2a6; font-style: italic; }
        .pg-banner-actions { display: flex; gap: 12px; flex-shrink: 0; }
        .pg-btn {
            font-family: inherit;
            font-size: 13px;
            font-weight: 600;
            padding: 10px 18px;
            border-radius: 6px;
            cursor: pointer;
            border: 1px solid transparent;
            display: inline-flex;
            align-items: center;
            justify-content: center;
        }
        .pg-btn-danger { background: #ff3b30; color: #fff; }
        .pg-btn-danger:hover { background: #ff453a; box-shadow: 0 0 14px rgba(255,59,48,0.4); }
        .pg-btn-outline { background: transparent; color: #d1d1d6; border-color: rgba(255,255,255,0.15); }
        .pg-btn-outline:hover { background: rgba(255,255,255,0.05); color: #fff; }
        @media (max-width: 900px) {
            .pg-banner-content { flex-direction: column; padding: 16px; gap: 16px; }
            .pg-banner-actions { justify-content: flex-end; }
        }
    `;
    shadowRoot.appendChild(inlineStyle);

    // Create wrapper node
    const bannerWrapper = document.createElement('div');
    bannerWrapper.className = 'pg-banner-wrapper';

    bannerWrapper.innerHTML = `
        <div class="pg-banner-content">
            <div class="pg-banner-header">
                <div class="pg-banner-icon-container">
                    <svg class="pg-banner-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
                        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                        <path d="M12 8v4M12 16h.01"/>
                    </svg>
                </div>
                <div class="pg-banner-message">
                    <h2 class="pg-banner-title">Security Alert: Phishing Risk Detected</h2>
                    <p class="pg-banner-subtitle">
                        Phishing Guard analyzed this page and calculated a <strong>HIGH</strong> threat index of <strong>${record.riskScore}%</strong>.
                    </p>
                    <p class="pg-banner-description">
                        ${getThreatReason(record)}
                    </p>
                </div>
            </div>
            <div class="pg-banner-actions">
                <button id="pg-btn-ignore" class="pg-btn pg-btn-outline">Ignore &amp; Proceed</button>
                <button id="pg-btn-back" class="pg-btn pg-btn-danger">Get Me Out of Here</button>
            </div>
        </div>
    `;

    shadowRoot.appendChild(bannerWrapper);
    console.log("[Phishing Guard] Banner elements appended to Shadow DOM.");

    // Insert banner as the absolute first child of the body element
    if (document.body) {
        document.body.insertBefore(rootContainer, document.body.firstChild);
        document.body.style.paddingTop = '120px';
        console.log("[Phishing Guard] Shadow DOM host appended to document.body.");
    } else {
        console.warn("[Phishing Guard] document.body not found; failed to append host to viewport.");
    }

    // Interactive Button Handlers
    shadowRoot.getElementById('pg-btn-back').addEventListener('click', () => {
        // Go back in history if possible
        if (document.referrer) {
            window.location.href = document.referrer;
        } else {
            // Attempt to trigger back navigation
            window.history.back();
            // Close tab if history back is not available
            setTimeout(() => {
                ext.runtime.sendMessage({ action: "close_tab" });
            }, 300);
        }
    });

    shadowRoot.getElementById('pg-btn-ignore').addEventListener('click', () => {
        // Request background worker to whitelist the current domain
        ext.runtime.sendMessage({
            action: "whitelist_domain",
            url: window.location.href
        }, (response) => {
            if (response && response.success) {
                // Restore body padding and remove banner
                document.body.style.paddingTop = '';
                rootContainer.remove();
            }
        });
    });
}

/**
 * Initiates the DOM scanner analysis script.
 */
function runDOMScan() {
    console.log("[Phishing Guard] runDOMScan() started on:", window.location.href);
    const formResults = analyzeForms();
    const textResults = analyzeUrgencyPhrasing();
    const brandResults = analyzeBrandImpersonation();

    const scanData = {
        hasPasswordForm: formResults.hasPasswordForm,
        hasInsecureForm: formResults.hasInsecureForm,
        formsCount: formResults.formsCount,
        hasUrgencyLanguage: textResults.hasUrgencyLanguage,
        urgencyScore: textResults.urgencyScore,
        hasBrandImpersonation: brandResults
    };

    console.log("[Phishing Guard] DOM scan data compiled:", scanData);

    // Send the compiled DOM insights back to background.js
    ext.runtime.sendMessage({
        action: "analyze_content",
        url: window.location.href,
        contentChecks: scanData
    }, (response) => {
        if (ext.runtime.lastError) {
            console.warn("[Phishing Guard] sendMessage error:", ext.runtime.lastError.message);
            return;
        }
        console.log("[Phishing Guard] Response from background.js:", response);
        // If background indicates high threat risk, inject banner immediately from DOM scan response
        if (response && response.record && response.record.riskLevel === 'HIGH') {
            console.log("[Phishing Guard] HIGH risk confirmed from DOM scan response. Injecting banner.");
            injectWarningBanner(response.record);
        }
    });
}

// Listen for direct threat updates pushed from background worker (e.g. Safe Browsing async callback)
ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.action === "show_warning_banner" && message.record) {
        console.log("[Phishing Guard] Received show_warning_banner message. Score:", message.record.riskScore);
        injectWarningBanner(message.record);
        sendResponse({ success: true });
    }
});

// Run DOM parsing after document has finished loading
if (document.readyState === 'complete' || document.readyState === 'interactive') {
    runDOMScan();
} else {
    document.addEventListener('DOMContentLoaded', runDOMScan);
}
