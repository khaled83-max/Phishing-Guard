# 🛡️ Phishing Guard

![Chrome MV3](https://img.shields.io/badge/Chrome-MV3-4285F4?style=flat-square&logo=google-chrome&logoColor=white)
![Firefox MV2](https://img.shields.io/badge/Firefox-MV2-FF7139?style=flat-square&logo=firefox-browser&logoColor=white)
![Vanilla JS](https://img.shields.io/badge/Built%20with-Vanilla%20JS-F7DF1E?style=flat-square&logo=javascript&logoColor=black)
![Privacy Respecting](https://img.shields.io/badge/Privacy-Respecting-2ecc71?style=flat-square&logo=shield&logoColor=white)
![Portfolio Project](https://img.shields.io/badge/Type-Portfolio%20Project-9b59b6?style=flat-square)
![License: MIT](https://img.shields.io/badge/License-MIT-lightgrey?style=flat-square)

**Phishing Guard** is a cross-browser extension (Chrome MV3 + Firefox MV2) that detects phishing attempts in real-time using a multi-layered local heuristics engine, DOM content analysis, redirect chain tracking, and optional Google Safe Browsing API v4 integration.

Zero data collection — all analysis runs locally in the browser. No telemetry. No external servers.

---

## 📸 Demo Screenshots

| Clean Page | Medium Risk |
|---|---|
| ![Clean Page - LOW RISK](docs/screenshots/screenshot_clean.png) | ![Medium Risk Detection](docs/screenshots/screenshot_medium.png) |

| HIGH RISK Banner | Extension Popup |
|---|---|
| ![HIGH RISK Banner](docs/screenshots/screenshot_high.png) | ![Extension Popup - HIGH RISK](docs/screenshots/screenshot_popup.png) |

| Real Website — GREEN Badge (github.com) |
|---|
| ![Extension on a real website showing LOW RISK green status on github.com](docs/screenshots/Real-website.png) |

> **Note:** Replace placeholder paths with actual screenshots taken during testing. Screenshots should be captured from the three test pages provided in `/tests/`.

---

## ✨ Features

- 🔴 **Red badge** on the extension icon for HIGH risk pages
- 🟠 **Orange badge** for MEDIUM risk pages
- 🟢 **Green badge** for LOW risk / clean pages
- 🚨 **Crimson warning banner** injected via Shadow DOM — completely isolated from page CSS, impossible for a malicious page to hide or override
- 🚪 **"Get Me Out of Here"** emergency button redirects the user away from the dangerous page
- ✅ **"Ignore & Proceed"** whitelist action dismisses the banner and remembers safe choices
- 📊 **Detailed popup dashboard** with animated threat score gauge (0–100%) and per-vector status
- 🔍 **Security checklist**: URL Analysis · Safe Browsing · SSL · Page Content Scan
- 🌐 **Google Safe Browsing API v4** integration — optional, graceful fallback if no key is set
- 🔒 **Cross-browser** — Chrome Manifest V3 service worker + Firefox Manifest V2 persistent script
- 🔐 **Zero data collection** — all heuristics run entirely locally in the browser process

---

## 🔒 Configuration & Security

Phishing Guard uses a secure build-time pipeline to prevent API key leakage:

### Step-by-step: `.env` → `build.py` → `config.js`

```
1. Developer copies .env.example → .env
2. Developer adds their Google Safe Browsing API key to .env
3. Developer runs: python build.py
4. build.py reads .env and writes config.js, assigning self.CONFIG = { ... }
5. background.js calls importScripts('config.js') on startup (Chrome MV3 service worker)
6. Firefox MV2: config.js is listed first in the background scripts array, loaded globally
```

### Why `.env` and `config.js` are never committed

Both files are explicitly listed in `.gitignore`. The `.env` file contains secret keys. The `config.js` file is a generated build artifact that would expose those keys in the repository. Neither should ever be committed.

### `.env.example` for contributors

The `.env.example` file is committed and serves as a template:

```env
GOOGLE_SAFE_BROWSING_API_KEY=your_google_safe_browsing_api_key_here
```

Contributors copy this file and fill in their own credentials locally.

### Runtime Key Override via Popup Settings

Users can enter their Google Safe Browsing API key directly in the extension's **Settings panel** (gear icon, top right of the popup). The key is stored in `chrome.storage.sync` and takes priority over `config.js` at runtime. If no key is configured anywhere, the Safe Browsing lookup is silently skipped and the checklist shows `"Safe Browsing: skipped (no key)"`.

---

## 🗂️ Project Architecture

```
phishing-detection-extension/
│
├── manifest.json              # Chrome Manifest V3 — service worker entry
├── manifest.firefox.json      # Firefox Manifest V2 — persistent background scripts
│
├── background.js              # Core security engine (service worker / background page)
│                              # URL heuristics · Levenshtein typosquatting · Safe Browsing
│                              # redirect tracking · badge updates · tab messaging
│
├── content.js                 # Content script — injected into every page
│                              # DOM analysis · form scanning · urgency keywords
│                              # brand impersonation detection · Shadow DOM banner injection
│
├── content.css                # Banner stylesheet (kept for reference; styles are now inlined
│                              # directly in content.js for synchronous rendering)
│
├── config.js                  # GENERATED — produced by build.py, git-ignored
├── build.py                   # Build script: reads .env, writes config.js
├── serve.py                   # Local HTTP server for sandbox testing (port 3000)
│
├── .env                       # LOCAL ONLY — git-ignored, contains API keys
├── .env.example               # Committed template for contributors
├── .gitignore                 # Excludes .env, config.js, __pycache__, etc.
│
├── popup/
│   ├── popup.html             # Extension popup markup (dashboard + settings panel)
│   ├── popup.css              # Glassmorphic dark-mode styling
│   └── popup.js              # Dashboard logic — badge polling, gauge, checklist, whitelist
│
├── icons/
│   ├── icon16.png             # Extension icon — 16×16
│   ├── icon48.png             # Extension icon — 48×48
│   └── icon128.png            # Extension icon — 128×128
│
├── tests/
│   ├── test_clean.html        # Sandbox: benign page, no suspicious signals
│   ├── test_medium.html       # Sandbox: password form + urgency language
│   └── test_high.html         # Sandbox: PayPal impersonation + cross-origin form
│
└── docs/
    ├── ARCHITECTURE.md        # Full message-passing flow and system design
    └── screenshots/           # Add your own testing screenshots here
        └── .gitkeep
```

For the full message-passing sequence diagram, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## 🔍 Detection Methods

### 1. IP-Based URL Detection
Identifies hostnames that are raw IPv4 addresses (e.g. `http://192.168.1.1/login`) or hexadecimal representations (e.g. `0xC0A80101`). Attackers use these to bypass DNS-based reputation systems.

### 2. Typosquatting via Levenshtein Distance
Computes the edit distance between the main domain label and each brand in the protected list. Domains within 1–2 character edits of a known brand are flagged (e.g. `paypa1.com`, `microsofft.com`).

**Protected brands:** `google` · `paypal` · `microsoft` · `apple` · `amazon` · `netflix` · `facebook` · `twitter` · `instagram` · `linkedin` · `github` · `chase` · `bankofamerica` · `wellsfargo` · `binance` · `coinbase`

### 3. Suspicious TLD Blacklist
Flags domains using top-level domains frequently associated with phishing campaigns:

`.xyz` · `.top` · `.fit` · `.work` · `.click` · `.tk` · `.ml` · `.ga` · `.cf` · `.gq` · `.cc` · `.ru` · `.cn` · `.info` · `.live` · `.download` · `.gdn` · `.loan` · `.racing`

### 4. Excessive Subdomain Detection
Flags domains with 4 or more subdomain levels (e.g. `secure.login.account.paypal.evil.com`) — a pattern used to bury legitimate-looking brand names deep in the hostname.

### 5. Suspicious Keyword Scanning
Scans the URL path and subdomain string for social-engineering trigger words:
`signin` · `login` · `verify` · `verification` · `secure` · `account` · `update` · `banking` · `wallet` · `confirm` · `billing` · `support` · `claim`

### 6. Cross-Origin Form Submission Detection
Checks if a `<form>` containing a `<input type="password">` submits to a different domain than the current page — the primary credential-stealing technique in phishing kits.

### 7. Password Field on HTTP Detection
Flags pages that display a password input form while running over unencrypted HTTP, indicating credentials would be transmitted in plaintext.

### 8. Urgency Keyword Scanning
Scans visible page text for manipulation phrases designed to pressure users into hasty action:

> `"immediate action required"` · `"account suspended"` · `"verify within 24 hours"` · `"unauthorized access detected"` · `"security breach"` · `"locked out"` · `"suspend your account"` · `"action required"` · `"urgent"` · `"avoid suspension"` · `"restore your account"`

### 9. Brand Impersonation Keyword Detection
Scans page titles, heading text, and image `alt` / `src` attributes for brand names. If a brand indicator appears on a domain that is not the official brand domain, visual spoofing is flagged.

### 10. Redirect Chain Tracking
Uses the `webNavigation` API to count rapid server-side and client-side redirects from a single origin. Redirect chains are a common technique in phishing campaigns using link-shorteners or tracking proxies.

### 11. Google Safe Browsing API v4 (Optional)
Queries the Google Cloud Safe Browsing `threatMatches:find` endpoint for the current URL against `MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`, and `POTENTIALLY_HARMFUL_APPLICATION` threat types. Requires an API key. Responses are cached in memory to respect rate limits.

---

## 📊 Risk Scoring

All active signals are aggregated into a single threat score from **0 to 100**:

| Signal | Weight |
|---|---|
| IP address obfuscation | +30 |
| Typosquatting match (Levenshtein) | +35 |
| Brand impersonation in hostname (URL) | +40 |
| Excessive subdomains | +15 |
| Suspicious TLD | +15 |
| Suspicious keywords in URL | +15 |
| Unencrypted HTTP connection | +20 |
| Password form on HTTP page | +15 (extra) |
| Redirect hop | +10 per hop (max +30) |
| Password form present | +25 |
| Cross-origin form submission | +30 |
| Brand impersonation in page content | +35 |
| Urgency keyword | +5 per match (max +25) |
| **Google Safe Browsing match** | **Override to 100** |

### Risk Levels

| Level | Score Range | Badge | Behaviour |
|---|---|---|---|
| 🟢 **LOW** | 0 – 29 | Green `✓` | No action |
| 🟠 **MEDIUM** | 30 – 59 | Orange `!` | Checklist warnings in popup |
| 🔴 **HIGH** | 60 – 100 | Red `!` | Crimson banner injected into page |

---

## 📥 Installation

### Chrome (Manifest V3)

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/phishing-guard.git
cd phishing-guard

# 2. Configure your API key (optional)
cp .env.example .env
# Edit .env and add: GOOGLE_SAFE_BROWSING_API_KEY=your_key_here

# 3. Run the build script to generate config.js
python build.py
```

4. Open Chrome and navigate to `chrome://extensions/`
5. Enable **Developer mode** (top right toggle)
6. Click **Load unpacked** and select the project folder

### Firefox (Manifest V2)

```bash
# Replace the default manifest with the Firefox variant
cp manifest.json manifest.chrome.json   # Back up Chrome manifest
cp manifest.firefox.json manifest.json  # Activate Firefox manifest
```

1. Open Firefox and navigate to `about:debugging#/runtime/this-firefox`
2. Click **Load Temporary Add-on…**
3. Select any file inside the project directory (e.g. `manifest.json`)

---

## 🧪 Local Testing

Start the local HTTP sandbox server from the project root:

```bash
python serve.py
```

The server starts at `http://localhost:3000`. Open each test page and observe the results:

| Test Page | URL | Expected Result |
|---|---|---|
| **Clean** | `http://localhost:3000/tests/test_clean.html` | 🟢 LOW RISK — green `✓` badge, clean checklist |
| **Medium** | `http://localhost:3000/tests/test_medium.html` | 🟠/🔴 MEDIUM or HIGH — orange or red `!` badge, password form + urgency warnings |
| **High** | `http://localhost:3000/tests/test_high.html` | 🔴 HIGH RISK — red `!` badge, crimson banner slides in automatically |

> **Note on HTTP penalty:** Because `localhost:3000` runs over plain HTTP, all three test pages receive a +20 SSL penalty plus a +15 forms-on-HTTP penalty. This means `test_clean.html` scores ~0–20 (LOW), while `test_medium.html` and `test_high.html` score significantly higher than they would on HTTPS.

> **`file://` protocol:** If you open test pages by double-clicking them instead of using `serve.py`, the extension popup will display a yellow notice: *"To scan local files, enable 'Allow access to file URLs' in chrome://extensions"*. Use `serve.py` to avoid this.

---

## 🛡️ License

This project is open-source and available under the [MIT License](LICENSE).
