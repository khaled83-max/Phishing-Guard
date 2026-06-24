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
    if (document.getElementById('phishing-guard-banner-root')) return;

    const rootContainer = document.createElement('div');
    rootContainer.id = 'phishing-guard-banner-root';
    
    // Attach Shadow Root (Isolated CSS namespace)
    const shadowRoot = rootContainer.attachShadow({ mode: 'open' });

    // Link the global content.css file within the shadow tree
    const stylesheetLink = document.createElement('link');
    stylesheetLink.rel = 'stylesheet';
    stylesheetLink.href = ext.runtime.getURL('content.css');
    shadowRoot.appendChild(stylesheetLink);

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
                <button id="pg-btn-ignore" class="pg-btn pg-btn-outline">Ignore & Proceed</button>
                <button id="pg-btn-back" class="pg-btn pg-btn-danger">Get Me Out of Here</button>
            </div>
        </div>
    `;

    shadowRoot.appendChild(bannerWrapper);
    
    // Insert banner as the absolute first child of the body element
    if (document.body) {
        document.body.insertBefore(rootContainer, document.body.firstChild);
        
        // Add scroll spacer padding to top of body so the fixed banner doesn't cover top site content
        document.body.style.paddingTop = '100px';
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

    // Send the compiled DOM insights back to background.js
    ext.runtime.sendMessage({
        action: "analyze_content",
        url: window.location.href,
        contentChecks: scanData
    }, (response) => {
        // If background indicates high threat risk, inject banner
        if (response && response.record && response.record.riskLevel === 'HIGH') {
            injectWarningBanner(response.record);
        }
    });
}

// Listen for direct threat updates from background worker (e.g. Safe Browsing callback finished later)
ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.action === "show_warning_banner" && message.record) {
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
