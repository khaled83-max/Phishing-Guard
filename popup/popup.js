/**
 * Phishing Guard - Popup Interface Logic
 * 
 * Interacts with background.js to pull security status for the active tab,
 * manages view toggling, updates SVG threat ratings, and reads/writes settings.
 */

// Polyfill to unify browser extension API namespaces between Chrome and Firefox
const ext = typeof chrome !== 'undefined' ? chrome : browser;

// DOM Elements
const viewDashboard = document.getElementById('view-dashboard');
const viewSettings = document.getElementById('view-settings');
const btnSettings = document.getElementById('btn-settings');
const btnSettingsBack = document.getElementById('btn-settings-back');

const txtHostname = document.getElementById('txt-hostname');
const txtScore = document.getElementById('txt-score');
const txtThreatBadge = document.getElementById('txt-threat-badge');
const meterFill = document.getElementById('meter-fill');
const fileWarningNotice = document.getElementById('file-warning-notice');

// Checklist Item nodes
const chkHeuristics = document.getElementById('chk-heuristics');
const descHeuristics = document.getElementById('desc-heuristics');

const chkSafebrowsing = document.getElementById('chk-safebrowsing');
const descSafebrowsing = document.getElementById('desc-safebrowsing');

const chkSsl = document.getElementById('chk-ssl');
const descSsl = document.getElementById('desc-ssl');

const chkDom = document.getElementById('chk-dom');
const descDom = document.getElementById('desc-dom');

// Settings Elements
const inputApiKey = document.getElementById('input-api-key');
const btnSaveKey = document.getElementById('btn-save-key');
const saveStatus = document.getElementById('save-status');
const whitelistList = document.getElementById('whitelist-list');

// Constants for circular SVG meter
const METER_RADIUS = 58;
const METER_CIRCUMFERENCE = 2 * Math.PI * METER_RADIUS; // 364.42

/**
 * Updates the SVG circular progress dial.
 */
function updateProgressDial(score, level) {
    // Calculate SVG circle dashoffset
    const offset = METER_CIRCUMFERENCE - (score / 100) * METER_CIRCUMFERENCE;
    meterFill.style.strokeDashoffset = offset;

    // Apply color status tokens based on calculated risk rating
    let color = 'var(--color-low)';
    if (level === 'HIGH') {
        color = 'var(--color-high)';
    } else if (level === 'MEDIUM') {
        color = 'var(--color-medium)';
    }

    meterFill.style.stroke = color;
    txtScore.innerText = `${score}%`;
    txtThreatBadge.innerText = `${level} RISK`;
    txtThreatBadge.style.color = color;
}

/**
 * Maps risk severity status states to specific CSS styling tokens.
 */
function applyChecklistItemStatus(element, descriptionElement, status, descriptionText) {
    // Reset classes
    element.className = 'checklist-item';
    const indicator = element.querySelector('.status-indicator');
    indicator.className = 'status-indicator';

    if (status === 'safe') {
        element.classList.add('item-safe');
        indicator.classList.add('status-safe');
    } else if (status === 'warning') {
        element.classList.add('item-warning');
        indicator.classList.add('status-warning');
    } else if (status === 'danger') {
        element.classList.add('item-danger');
        indicator.classList.add('status-danger');
    } else if (status === 'skipped') {
        element.classList.add('item-skipped');
        indicator.classList.add('status-skipped');
    }

    descriptionElement.innerText = descriptionText;
}

/**
 * Evaluates risk results to render status mappings for each checklist item.
 */
function updateChecklist(record) {
    // 1. URL Heuristics Checklist Element
    let urlStatus = 'safe';
    let urlMsg = 'No suspicious URL patterns identified.';

    if (record.heuristics.isIpAddress) {
        urlStatus = 'danger';
        urlMsg = 'Hostname uses suspicious IP address obfuscation.';
    } else if (record.heuristics.brandImpersonationMatch) {
        urlStatus = 'danger';
        urlMsg = `Suspected brand spoofing of '${record.heuristics.brandImpersonationMatch}'.`;
    } else if (record.heuristics.typosquattingMatch) {
        urlStatus = 'danger';
        urlMsg = `Typosquatting variant of '${record.heuristics.typosquattingMatch.matchedBrand}'.`;
    } else if (record.heuristics.excessiveSubdomains || record.heuristics.isSuspiciousTld || record.heuristics.hasSuspiciousKeywords) {
        urlStatus = 'warning';
        const triggers = [];
        if (record.heuristics.excessiveSubdomains) triggers.push('deep subdomains');
        if (record.heuristics.isSuspiciousTld) triggers.push('uncommon TLD');
        if (record.heuristics.hasSuspiciousKeywords) triggers.push('phishing keywords');
        urlMsg = `Suspicious factors: ${triggers.join(', ')}.`;
    }
    applyChecklistItemStatus(chkHeuristics, descHeuristics, urlStatus, urlMsg);

    // 2. SSL Checklist Element
    const sslStatus = record.sslStatus.isHttps ? 'safe' : 'danger';
    applyChecklistItemStatus(chkSsl, descSsl, sslStatus, record.sslStatus.details);

    // 3. Page Content Scan (DOM)
    let domStatus = 'safe';
    let domMsg = 'No fake forms or high-urgency keywords found.';

    if (record.contentChecks.hasInsecureForm) {
        domStatus = 'danger';
        domMsg = 'Detected forms submitting data to third-party domains.';
    } else if (record.contentChecks.hasPasswordForm) {
        domStatus = 'warning';
        domMsg = 'Form with credentials found. Verify URL before submitting.';
        if (record.contentChecks.hasBrandImpersonation) {
            domStatus = 'danger';
            domMsg = 'Brand markings found on unauthorized domain with password forms.';
        }
    } else if (record.contentChecks.hasBrandImpersonation) {
        domStatus = 'warning';
        domMsg = 'Brand graphics detected on an unofficial domain name.';
    } else if (record.contentChecks.hasUrgencyLanguage) {
        domStatus = 'warning';
        domMsg = 'High volume of panic-inducing scare words found.';
    }
    applyChecklistItemStatus(chkDom, descDom, domStatus, domMsg);

    // 4. Safe Browsing Check
    let sbStatus = 'safe';
    let sbMsg = 'Legitimate (Clean rating)';

    if (record.safeBrowsing.status === 'dangerous') {
        sbStatus = 'danger';
        sbMsg = record.safeBrowsing.details;
    } else if (record.safeBrowsing.status === 'skipped') {
        sbStatus = 'skipped';
        sbMsg = 'Safe Browsing: skipped (no key)';
    } else if (record.safeBrowsing.status === 'error') {
        sbStatus = 'skipped';
        sbMsg = 'Lookup Failed (Connection Error)';
    } else if (record.safeBrowsing.status === 'pending') {
        sbStatus = 'skipped';
        sbMsg = 'Lookup executing...';
    }
    applyChecklistItemStatus(chkSafebrowsing, descSafebrowsing, sbStatus, sbMsg);
}

/**
 * Hydrates dashboard UI items with active tab status record.
 */
function updateDashboardUI(record) {
    try {
        const url = new URL(record.url);
        txtHostname.innerText = url.hostname;
    } catch (e) {
        txtHostname.innerText = record.url || "Local File/Tab";
    }

    updateProgressDial(record.riskScore, record.riskLevel);
    updateChecklist(record);
}

/**
 * Loads whitelist list and displays remove actions.
 */
function loadWhitelistUI() {
    ext.storage.local.get("whitelistedDomains", (items) => {
        const list = items.whitelistedDomains || [];
        whitelistList.innerHTML = '';

        if (list.length === 0) {
            whitelistList.innerHTML = '<li class="whitelist-empty">No whitelisted domains found.</li>';
            return;
        }

        list.forEach(domain => {
            const li = document.createElement('li');
            li.className = 'whitelist-item';
            
            const span = document.createElement('span');
            span.innerText = domain;
            li.appendChild(span);

            const removeBtn = document.createElement('button');
            removeBtn.className = 'btn-remove';
            removeBtn.innerText = 'Remove';
            removeBtn.addEventListener('click', () => {
                removeDomainFromWhitelist(domain);
            });
            li.appendChild(removeBtn);

            whitelistList.appendChild(li);
        });
    });
}

/**
 * Removes a domain from local bypass storage settings.
 */
function removeDomainFromWhitelist(domain) {
    ext.storage.local.get("whitelistedDomains", (items) => {
        const list = items.whitelistedDomains || [];
        const index = list.indexOf(domain);
        if (index > -1) {
            list.splice(index, 1);
            ext.storage.local.set({ whitelistedDomains: list }, () => {
                loadWhitelistUI();
            });
        }
    });
}

/**
 * Initializes and retrieves data for the popup.
 */
function init() {
    // 1. Fetch active tab details
    ext.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        if (tabs && tabs[0]) {
            const activeTab = tabs[0];
            
            // Show caution details if viewing raw filesystem documents
            if (activeTab.url && activeTab.url.startsWith("file://")) {
                fileWarningNotice.classList.remove('hidden');
            } else {
                fileWarningNotice.classList.add('hidden');
            }
            
            // Ask background thread for cached results for this tabId
            ext.runtime.sendMessage({
                action: "get_tab_status",
                tabId: activeTab.id,
                url: activeTab.url
            }, (response) => {
                if (response && response.record) {
                    updateDashboardUI(response.record);
                }
            });
        }
    });

    // 2. Load API key override configuration settings
    ext.storage.sync.get("GOOGLE_SAFE_BROWSING_API_KEY", (items) => {
        if (items.GOOGLE_SAFE_BROWSING_API_KEY) {
            inputApiKey.value = items.GOOGLE_SAFE_BROWSING_API_KEY;
        }
    });

    // 3. Set up event listeners for toggling screens
    btnSettings.addEventListener('click', () => {
        viewDashboard.classList.add('hidden');
        viewSettings.classList.remove('hidden');
        loadWhitelistUI();
    });

    btnSettingsBack.addEventListener('click', () => {
        viewSettings.classList.add('hidden');
        viewDashboard.classList.remove('hidden');
        // Refresh active tab statistics on back transition
        init();
    });

    // 4. Set up settings save handler
    btnSaveKey.addEventListener('click', () => {
        const key = inputApiKey.value.trim();
        ext.storage.sync.set({ GOOGLE_SAFE_BROWSING_API_KEY: key }, () => {
            saveStatus.classList.remove('hidden');
            setTimeout(() => {
                saveStatus.classList.add('hidden');
            }, 3000);
        });
    });
}

document.addEventListener('DOMContentLoaded', init);
