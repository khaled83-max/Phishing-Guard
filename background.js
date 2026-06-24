/**
 * Phishing Guard - Background Script
 * 
 * Implements real-time phishing detection heuristics, typosquatting checks,
 * redirect analysis, Google Safe Browsing lookups, and tab communication.
 * Compatible with Chrome MV3 (Service Workers) and Firefox MV2 (Persistent Scripts).
 */

// Polyfill to unify browser extension API namespaces between Chrome and Firefox
const ext = typeof chrome !== 'undefined' ? chrome : browser;

// Attempt to import configuration from config.js (Chrome MV3 Service Worker context)
try {
    importScripts('config.js');
} catch (e) {
    console.log("config.js importScripts skipped (expected in non-service worker contexts like Firefox).");
}

// In-memory cache for active tab risk ratings
// Structure: { tabId: { url, riskScore, riskLevel, heuristics, contentChecks, safeBrowsing, sslStatus, redirectCount } }
const tabRiskData = {};

// Cache for Safe Browsing API responses to respect rate limits and speed up rendering
const safeBrowsingCache = {};

// Legitimate brands list for typosquatting checks (Levenshtein) and brand impersonation checking
const protectedBrands = [
    'google', 'paypal', 'microsoft', 'apple', 'amazon', 'netflix', 
    'facebook', 'twitter', 'instagram', 'linkedin', 'github', 
    'chase', 'bankofamerica', 'wellsfargo', 'binance', 'coinbase'
];

// Official domains associated with protected brands
const officialBrandDomains = {
    'google': 'google.com',
    'paypal': 'paypal.com',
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

// Suspicious Top-Level Domains commonly used in phishing campaigns
const suspiciousTlds = new Set([
    'xyz', 'top', 'fit', 'work', 'click', 'tk', 'ml', 'ga', 'cf', 
    'gq', 'cc', 'ru', 'cn', 'info', 'live', 'download', 'gdn', 'loan', 'racing'
]);

// Suspicious URL keywords associated with social engineering
const suspiciousKeywords = [
    'signin', 'login', 'verify', 'verification', 'secure', 'account', 
    'update', 'banking', 'wallet', 'confirm', 'billing', 'support', 'claim'
];

/**
 * Calculates the Levenshtein distance between two strings.
 * Represents the minimum number of single-character edits required to change one string into another.
 * Used to detect subtle brand name typosquatting.
 */
function getLevenshteinDistance(a, b) {
    const matrix = [];
    
    // Increment along the first column of each row
    for (let i = 0; i <= b.length; i++) {
        matrix[i] = [i];
    }
    
    // Increment each column in the first row
    for (let j = 0; j <= a.length; j++) {
        matrix[0][j] = j;
    }
    
    // Populate the rest of the matrix
    for (let i = 1; i <= b.length; i++) {
        for (let j = 1; j <= a.length; j++) {
            if (b.charAt(i - 1) === a.charAt(j - 1)) {
                matrix[i][j] = matrix[i - 1][j - 1];
            } else {
                matrix[i][j] = Math.min(
                    matrix[i - 1][j - 1] + 1, // Substitution
                    matrix[i][j - 1] + 1,     // Insertion
                    matrix[i - 1][j] + 1      // Deletion
                );
            }
        }
    }
    return matrix[b.length][a.length];
}

/**
 * Extracts the primary domain name (excluding subdomains and TLDs).
 * Handles double-barreled TLDs like co.uk or com.br correctly.
 */
function extractMainDomainName(hostname) {
    const hostClean = hostname.toLowerCase().replace(/^www\./, '');
    const parts = hostClean.split('.');
    
    if (parts.length >= 2) {
        const tldIndex = parts.length - 1;
        let domainIndex = tldIndex - 1;
        
        // Handle common multi-part TLD suffixes (e.g., co.uk, com.au, org.nz)
        if (parts[domainIndex].length <= 3 && parts.length > 2) {
            domainIndex = tldIndex - 2;
        }
        return parts[domainIndex] || '';
    }
    return hostClean;
}

/**
 * Evaluates if a domain is a typosquatting attempt of a legitimate brand.
 */
function evaluateTyposquatting(hostname) {
    const mainDomain = extractMainDomainName(hostname);
    if (!mainDomain) return null;

    for (const brand of protectedBrands) {
        // If it's a perfect match for the brand keyword, it's either the legitimate site
        // or a subdomain of a malicious site (e.g., paypal.evil-site.com).
        // If the full hostname doesn't belong to the official domain, it's brand impersonation.
        if (mainDomain === brand) {
            return null; 
        }

        const distance = getLevenshteinDistance(mainDomain, brand);
        
        // Match minor character changes (1 or 2 deletions, insertions, or substitutions)
        // Adjust similarity based on length to reduce false positives on short words.
        if (distance > 0 && distance <= 2 && Math.abs(mainDomain.length - brand.length) <= 2) {
            return {
                matchedBrand: brand,
                distance: distance
            };
        }
    }
    return null;
}

/**
 * Checks if a protected brand keyword is being used on an unofficial domain.
 * Catches phishing URLs like "paypal-security-update.com" or "login-microsoft.xyz".
 */
function evaluateBrandImpersonation(hostname) {
    const hostLower = hostname.toLowerCase();
    
    for (const brand of protectedBrands) {
        if (hostLower.includes(brand)) {
            const officialDomain = officialBrandDomains[brand];
            // If the host is not the official domain, and does not end with .officialDomain (e.g., mail.google.com is OK)
            if (officialDomain && hostLower !== officialDomain && !hostLower.endsWith('.' + officialDomain)) {
                return brand;
            }
        }
    }
    return null;
}

/**
 * Evaluates whether a hostname is an IP Address (obfuscation technique).
 */
function checkIpObfuscation(hostname) {
    const ipv4Regex = /^(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
    return ipv4Regex.test(hostname) || hostname.startsWith('0x'); // Checks hex representation too
}

/**
 * Performs local URL-based heuristics parsing.
 */
function runUrlHeuristics(urlStr, record) {
    try {
        const url = new URL(urlStr);
        const hostname = url.hostname;

        // 1. IP address obfuscation
        record.heuristics.isIpAddress = checkIpObfuscation(hostname);

        // 2. Suspicious TLD check
        const hostParts = hostname.split('.');
        const tld = hostParts[hostParts.length - 1];
        record.heuristics.isSuspiciousTld = suspiciousTlds.has(tld);

        // 3. Excessive subdomains count
        const hostClean = hostname.replace(/^www\./, '');
        const partsCount = hostClean.split('.').length;
        record.heuristics.excessiveSubdomains = partsCount >= 4;

        // 4. Suspicious social engineering keywords in path or subdomain
        const pathAndSub = (url.pathname + hostname).toLowerCase();
        record.heuristics.hasSuspiciousKeywords = suspiciousKeywords.some(kw => pathAndSub.includes(kw));

        // 5. Typosquatting (Levenshtein Distance)
        record.heuristics.typosquattingMatch = evaluateTyposquatting(hostname);

        // 6. Brand impersonation in hostname
        record.heuristics.brandImpersonationMatch = evaluateBrandImpersonation(hostname);

    } catch (e) {
        console.error("Failed to parse URL for heuristics:", e);
    }
}

/**
 * Queries Google Safe Browsing API v4 for threat indicators.
 * Respects sync storage key overrides and local memory caching.
 */
async function checkSafeBrowsing(urlToCheck) {
    // Return cached result if available
    if (safeBrowsingCache[urlToCheck]) {
        return safeBrowsingCache[urlToCheck];
    }

    return new Promise((resolve) => {
        // Retrieve key from storage (user override), or fall back to build-time config
        ext.storage.sync.get("GOOGLE_SAFE_BROWSING_API_KEY", async (items) => {
            let apiKey = items.GOOGLE_SAFE_BROWSING_API_KEY;

            // Fallback to build-generated configuration if no user-supplied key
            if (!apiKey && typeof self.CONFIG !== 'undefined') {
                apiKey = self.CONFIG.GOOGLE_SAFE_BROWSING_API_KEY;
            }

            // Skip lookup if no key or default placeholder value is set
            if (!apiKey || apiKey === "your_google_safe_browsing_api_key_here") {
                const result = { status: 'skipped', details: 'Safe Browsing: skipped (no key)' };
                safeBrowsingCache[urlToCheck] = result;
                resolve(result);
                return;
            }

            const apiUrl = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${apiKey}`;
            const requestBody = {
                client: {
                    clientId: "phishing-guard-extension",
                    clientVersion: "1.0.0"
                },
                threatInfo: {
                    threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                    platformTypes: ["ANY_PLATFORM"],
                    threatEntryTypes: ["URL"],
                    threatEntries: [{ url: urlToCheck }]
                }
            };

            try {
                const response = await fetch(apiUrl, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(requestBody)
                });

                if (!response.ok) {
                    throw new Error(`HTTP Error Status: ${response.status}`);
                }

                const data = await response.json();
                let result = { status: 'safe', details: 'Legitimate (Clean rating)' };

                // If threat matches list is returned, mark domain as dangerous
                if (data.matches && data.matches.length > 0) {
                    const firstMatch = data.matches[0];
                    result = {
                        status: 'dangerous',
                        details: `Flagged: ${firstMatch.threatType} on ${firstMatch.platformType}`
                    };
                }

                safeBrowsingCache[urlToCheck] = result;
                resolve(result);

            } catch (error) {
                console.error("Safe Browsing API Request Failed:", error);
                resolve({ status: 'error', details: 'Lookup Error (API call failed)' });
            }
        });
    });
}

/**
 * Aggregates all threat signals to compute the threat score (0-100) and risk level.
 */
function evaluateRiskScore(record) {
    let score = 0;

    // --- URL Heuristics Layer ---
    if (record.heuristics.isIpAddress) score += 30; // High risk: obfuscated IP domains
    if (record.heuristics.isSuspiciousTld) score += 15; // Med-low risk: suspicious domain suffix
    if (record.heuristics.excessiveSubdomains) score += 15; // Med-low risk: deep nested subdomains
    if (record.heuristics.hasSuspiciousKeywords) score += 15; // Med-low risk: phishing keywords in path
    if (record.heuristics.typosquattingMatch) score += 35; // High risk: close edit distance to known brands
    if (record.heuristics.brandImpersonationMatch) score += 40; // Very high risk: brand name on unofficial domain

    // --- SSL Certificate Checks ---
    if (!record.sslStatus.isHttps) {
        score += 20; // Insecure connection HTTP
        // Extra security penalty if page contains input elements on HTTP
        if (record.contentChecks.hasPasswordForm || record.contentChecks.formsCount > 0) {
            score += 15;
        }
    }

    // --- Redirect Tracking ---
    // Increment risk score by +10 for each rapid navigation redirect (capped at +30)
    score += Math.min(record.redirectCount * 10, 30);

    // --- Page DOM Analysis ---
    if (record.contentChecks.hasPasswordForm) score += 25; // Form asking for sensitive credentials
    if (record.contentChecks.hasInsecureForm) score += 30; // Form sending data to HTTP endpoint or cross-origin
    if (record.contentChecks.hasBrandImpersonation) score += 35; // Visual spoofing indicators found in HTML
    
    // Add weight for urgency language keywords (max +25)
    score += Math.min(record.contentChecks.urgencyScore * 5, 25);

    // --- Reputation Lookup Override ---
    if (record.safeBrowsing.status === 'dangerous') {
        score = 100; // Immediate maximum rating override
    }

    // Cap the output score at 100%
    record.riskScore = Math.min(score, 100);

    // Classify into risk levels
    if (record.riskScore >= 60) {
        record.riskLevel = 'HIGH';
    } else if (record.riskScore >= 30) {
        record.riskLevel = 'MEDIUM';
    } else {
        record.riskLevel = 'LOW';
    }
}

/**
 * Initializes a clean risk tracker model for a newly loaded tab URL.
 */
function createDefaultRiskRecord(url) {
    return {
        url: url,
        riskScore: 0,
        riskLevel: 'LOW',
        redirectCount: 0,
        redirectChain: [url],
        heuristics: {
            isIpAddress: false,
            isSuspiciousTld: false,
            hasSuspiciousKeywords: false,
            excessiveSubdomains: false,
            typosquattingMatch: null,
            brandImpersonationMatch: null
        },
        contentChecks: {
            hasPasswordForm: false,
            hasInsecureForm: false,
            hasUrgencyLanguage: false,
            hasBrandImpersonation: false,
            urgencyScore: 0,
            formsCount: 0
        },
        safeBrowsing: {
            status: 'pending',
            details: 'Safe Browsing check executing...'
        },
        sslStatus: {
            isHttps: url.startsWith('https://'),
            details: url.startsWith('https://') ? 'Secure Connection (HTTPS)' : 'Insecure Connection (HTTP)'
        }
    };
}

/**
 * Sends a message to the active content script if the page evaluates to HIGH risk.
 */
function notifyTabIfHighRisk(tabId) {
    const record = tabRiskData[tabId];
    if (!record || record.riskLevel !== 'HIGH') return;

    // Check if the domain is whitelisted by the user
    try {
        const hostname = new URL(record.url).hostname;
        ext.storage.local.get("whitelistedDomains", (items) => {
            const list = items.whitelistedDomains || [];
            if (list.includes(hostname)) {
                console.log(`Bypassing banner for whitelisted domain: ${hostname}`);
                return;
            }

            /**
             * Attempt to send show_warning_banner message to the content script.
             * In MV3, there is a race condition where the service worker (background)
             * may compute the risk score before the content script has finished
             * registering its runtime.onMessage listener. We retry once after 500ms
             * to cover that window. The content script guards against double banners.
             */
            function attemptSend() {
                ext.tabs.sendMessage(tabId, {
                    action: "show_warning_banner",
                    record: record
                }, () => {
                    if (ext.runtime.lastError) {
                        console.log("Tab banner injection: content script not ready, will retry in 500ms.");
                        // Single retry after 500ms delay
                        setTimeout(() => {
                            ext.tabs.sendMessage(tabId, {
                                action: "show_warning_banner",
                                record: record
                            }, () => {
                                if (ext.runtime.lastError) {
                                    console.log("Tab banner injection: retry also failed (tab may have navigated away).");
                                }
                            });
                        }, 500);
                    }
                });
            }

            attemptSend();
        });
    } catch (e) {
        console.error("Error preparing tab notification:", e);
    }
}

/**
 * Updates the extension icon badge to reflect the current risk level.
 * Uses chrome.action (MV3) with a fallback to chrome.browserAction (MV2/Firefox).
 */
function updateTabBadge(tabId, riskLevel) {
    // Resolve the correct API surface across Chrome MV3 and Firefox MV2
    const actionApi = (ext.action) ? ext.action : ext.browserAction;
    if (!actionApi) return;

    if (riskLevel === 'HIGH') {
        actionApi.setBadgeText({ tabId: tabId, text: '!' });
        actionApi.setBadgeBackgroundColor({ tabId: tabId, color: '#FF0000' });
    } else if (riskLevel === 'MEDIUM') {
        actionApi.setBadgeText({ tabId: tabId, text: '!' });
        actionApi.setBadgeBackgroundColor({ tabId: tabId, color: '#FFA500' });
    } else {
        // LOW / clean — green checkmark for positive confirmation
        actionApi.setBadgeText({ tabId: tabId, text: '✓' });
        actionApi.setBadgeBackgroundColor({ tabId: tabId, color: '#34C759' });
    }
}

/**
 * Listeners for Redirect Chain Tracking using the webNavigation API.
 */
ext.webNavigation.onBeforeNavigate.addListener((details) => {
    // Focus only on top-level main frame navigation events
    if (details.frameId === 0) {
        const tabId = details.tabId;
        
        // If we don't have a record yet, create one
        if (!tabRiskData[tabId]) {
            tabRiskData[tabId] = createDefaultRiskRecord(details.url);
        }
    }
});

ext.webNavigation.onCommitted.addListener((details) => {
    if (details.frameId === 0) {
        const tabId = details.tabId;
        const currentUrl = details.url;

        // Ignore internal extension pages or chrome protocols
        if (currentUrl.startsWith('chrome://') || currentUrl.startsWith('about:') || currentUrl.startsWith('moz-extension://') || currentUrl.startsWith('chrome-extension://')) {
            return;
        }

        // Check if transition is a redirect (server or client side)
        const isRedirect = details.transitionQualifiers.includes('server_redirect') || 
                           details.transitionQualifiers.includes('client_redirect');

        if (isRedirect && tabRiskData[tabId]) {
            tabRiskData[tabId].redirectCount = (tabRiskData[tabId].redirectCount || 0) + 1;
            tabRiskData[tabId].redirectChain.push(currentUrl);
            tabRiskData[tabId].url = currentUrl;
        } else {
            // Standard user-initiated navigation. Initialize a clean slate tracker.
            tabRiskData[tabId] = createDefaultRiskRecord(currentUrl);
            // Clear any stale badge from the previous page immediately
            updateTabBadge(tabId, 'LOW');
        }

        const record = tabRiskData[tabId];

        // Process URL-based heuristics instantly
        runUrlHeuristics(currentUrl, record);

        // Update SSL status
        record.sslStatus.isHttps = currentUrl.startsWith('https://');
        record.sslStatus.details = record.sslStatus.isHttps 
            ? 'Secure Connection (HTTPS)' 
            : 'Insecure Connection (HTTP)';

        // Perform Google Safe Browsing Lookup
        checkSafeBrowsing(currentUrl).then((apiResult) => {
            record.safeBrowsing = apiResult;
            evaluateRiskScore(record);
            updateTabBadge(tabId, record.riskLevel);
            notifyTabIfHighRisk(tabId);
        });
    }
});

/**
 * Handle incoming messaging events from the content script and popup.
 */
ext.runtime.onMessage.addListener((request, sender, sendResponse) => {
    // 1. Tab content parsing feedback (DOM Analysis results)
    if (request.action === "analyze_content" && sender.tab) {
        const tabId = sender.tab.id;
        
        if (!tabRiskData[tabId]) {
            tabRiskData[tabId] = createDefaultRiskRecord(sender.tab.url || request.url);
        }
        
        // Update content scan parameters
        tabRiskData[tabId].contentChecks = request.contentChecks;
        
        // Re-evaluate risk profile
        evaluateRiskScore(tabRiskData[tabId]);

        // Update icon badge to reflect the final score including DOM content results
        updateTabBadge(tabId, tabRiskData[tabId].riskLevel);

        // Trigger banner display immediately if threat levels are high
        notifyTabIfHighRisk(tabId);

        sendResponse({ success: true, record: tabRiskData[tabId] });
    }

    // 2. Active tab status polling (requested by popup UI)
    else if (request.action === "get_tab_status") {
        const tabId = request.tabId;
        const record = tabRiskData[tabId];
        
        if (record) {
            sendResponse({ record: record });
        } else {
            // Fallback for default tabs where script is inactive or loading
            sendResponse({ record: createDefaultRiskRecord(request.url || "") });
        }
    }

    // 3. User clicked 'Ignore and Proceed' on warning banner
    else if (request.action === "whitelist_domain" && sender.tab) {
        try {
            const hostname = new URL(request.url).hostname;
            ext.storage.local.get("whitelistedDomains", (items) => {
                const list = items.whitelistedDomains || [];
                if (!list.includes(hostname)) {
                    list.push(hostname);
                    ext.storage.local.set({ whitelistedDomains: list }, () => {
                        console.log(`Domain whitelisted by user: ${hostname}`);
                        sendResponse({ success: true });
                    });
                } else {
                    sendResponse({ success: true });
                }
            });
        } catch (e) {
            console.error("Failed to whitelist domain:", e);
            sendResponse({ success: false, error: e.message });
        }
        return true; // Keep message channel open for async response
    }

    return true; // Keep channel open for asynchronous responses
});

// Clear tab memory cache when tab is closed to prevent memory leaks
ext.tabs.onRemoved.addListener((tabId) => {
    if (tabRiskData[tabId]) {
        delete tabRiskData[tabId];
    }
});
