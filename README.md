# Phishing Guard: Real-Time Phishing Detection Browser Extension

**Phishing Guard** is a lightweight, privacy-respecting cross-browser extension (Google Chrome + Mozilla Firefox compatible) that analyzes webpages in real-time to detect social engineering and credential-theft phishing campaigns. 

Built with vanilla JavaScript, this project features an advanced client-side security heuristics engine, DOM parsing filters, redirect chain analysis, and Google Safe Browsing API integration. It works out-of-the-box using local heuristic scoring and supports secure API key injection via build-time scripts or user settings sync storage.

---

## 🚀 Key Features & Detection Heuristics

Phishing Guard uses a multi-layered analysis pipeline to assess domain and page threat profiles:

| Layer | Security Metric | Heuristic / Mechanics | Threat Weight |
|---|---|---|---|
| **URL Heuristics** | IP Obfuscation | Identifies raw IPv4 addresses or hexadecimal format hostnames bypassing DNS. | `+30%` |
| | Typosquatting | Computes Levenshtein distance on the main domain vs. popular brands. | `+35%` |
| | Brand Impersonation | Scans for brand keywords in unofficial domains (e.g. `paypal-update.xyz`). | `+40%` |
| | Deep Subdomains | Flags nested subdomain patterns (>= 4 dots) used to mimic brand portals. | `+15%` |
| | Suspicious TLDs | Blocks common spam/phishing suffixes (e.g. `.xyz`, `.top`, `.tk`, `.ml`, `.fit`). | `+15%` |
| **SSL Validation** | Connection Type | Flags unencrypted raw `HTTP` connection contexts. | `+20%` |
| | Insecure Forms | Penalizes forms capturing passwords or inputs over unencrypted protocols. | `+15%` |
| **DOM Parsing** | Urgency Keywords | Scans visible text for panic trigger words ("immediate action", "verify account"). | `+5% per match` |
| | Form Hijacking | Checks for cross-origin form submissions (credentials sent to external host). | `+30%` |
| | Logo Mismatches | Detects official brand logos loaded on unverified third-party domains. | `+35%` |
| **Reputation Check** | Safe Browsing API | Queries Google Cloud's Safe Browsing API v4 for blacklisted links. | `Override to 100%` |
| **Redirect Tracker** | Navigation Chains | Counts rapid redirects from a single origin (e.g. tracking links or shorteners). | `+10% per hop` |

### Threat Scale Ratings
* **LOW RISK** (<30% Score): No warning banner displayed. Safe status in dashboard.
* **MEDIUM RISK** (30% - 59% Score): Warnings visible in popup checklist. Caution advised.
* **HIGH RISK** (>=60% Score): Automatic injection of a warning banner in Shadow DOM.

---

## 🛠️ Project File Structure

```
phishing-detection-extension/
├── manifest.json            # Manifest V3 for Google Chrome (and Chromium browsers)
├── manifest.firefox.json    # Manifest V2 fallback for Mozilla Firefox
├── background.js            # Background service worker (Chrome) & script (Firefox)
├── content.js               # Content script injected in webpages for DOM analysis
├── content.css              # Warning banner stylesheet (injected into Shadow DOM)
├── popup/
│   ├── popup.html           # Dark-mode extension dashboard
│   ├── popup.css            # Premium glassmorphic styling
│   └── popup.js             # Dashboard UI logic and API settings
├── tests/
│   ├── test_clean.html      # Sandbox: Legitimate webpage simulation
│   ├── test_medium.html     # Sandbox: Suspicious portal simulation (Medium rating)
│   └── test_high.html       # Sandbox: Phishing login mockup (High rating)
├── .env.example             # Environment variable template
├── .gitignore               # Excludes secrets and generated files from git
└── README.md                # Project documentation
```

---

## 🔒 Configuration & API Key Security

To ensure zero leakage of confidential credentials, Phishing Guard separates environment keys from codebase bundles using a two-step build process:

### 1. Build-Time Injection (Offline Config)
1. Copy `.env.example` to a new file named `.env`:
   ```bash
   cp .env.example .env
   ```
2. Open `.env` and assign your Google Safe Browsing API Key:
   ```env
   GOOGLE_SAFE_BROWSING_API_KEY=your_actual_api_key_here
   ```
3. Run the compiler script `build.py`:
   ```bash
   python build.py
   ```
   This generates `config.js` which loads environment variables into `self.CONFIG` for the extension worker.
   > [!WARNING]
   > Both `.env` and `config.js` are in `.gitignore` and must never be committed to git.

### 2. Sync Storage Runtime Override
Users can bypass build-time configuration or enter their own API key directly within the extension's **Settings Page** (Gear Icon on top-right).
* Values saved here are committed to `chrome.storage.sync` and take priority over `config.js`.
* If no key is set anywhere, Safe Browsing lookup is bypassed silently, logging `"Safe Browsing: skipped (no key)"` to the checklist.

---

## 📥 Installation Guide

### Loading in Google Chrome (Manifest V3)
1. Clone this repository locally.
2. Ensure you have run `python build.py` to create the `config.js` file.
3. Open Google Chrome and navigate to: `chrome://extensions/`.
4. Enable **Developer mode** in the top right corner.
5. Click **Load unpacked** in the top left corner.
6. Select the project root folder.

### Loading in Mozilla Firefox (Manifest V2)
Firefox enforces Manifest V2 configurations for persistent background scripts.
1. Rename `manifest.firefox.json` to `manifest.json` inside the project folder (back up Chrome's first or load from a separate build branch).
2. Open Mozilla Firefox and navigate to: `about:debugging#/runtime/this-firefox`.
3. Click **Load Temporary Add-on...** on the right side.
4. Select any file within the directory (e.g. `manifest.json`).

---

## 🧪 Testing and Verification

Phishing Guard includes 3 offline test files in the `/tests/` directory to demonstrate the detection flow without visiting real malicious pages:

1. **`test_clean.html`**: A standard blog article layout. Load the page, click the extension icon, and observe a **0% LOW RISK** green meter with a clean checklist.
2. **`test_medium.html`**: A credentials login page containing urgency warning banners. Open the page and click the extension icon to view a **40% MEDIUM RISK** yellow warning.
3. **`test_high.html`**: A spoofed login form mimicking PayPal. Loading the file triggers the following:
   * **Domain Impersonation** (brand name on unofficial domain).
   * **Insecure Form Transmission** (inputs sending data to external action endpoints).
   * **Urgency text filters**.
   * An **isolated warning banner** immediately slides down from the top of the viewport.
   * Clicking the extension popup reveals a **95% HIGH RISK** red meter with a detailed threat checklist.

---

## 🛡️ License

This project is open-source and available under the [MIT License](LICENSE).
