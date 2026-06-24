# Phishing Guard — Architecture & Design

This document describes the internal message-passing flow, Shadow DOM isolation strategy, and the secure API key pipeline used by the extension.

---

## 1. Component Overview

```
┌─────────────────────────────────────────────────────────┐
│                    Chrome / Firefox                     │
│                                                         │
│  ┌──────────────┐     messages     ┌─────────────────┐  │
│  │ background.js│◄────────────────►│   content.js    │  │
│  │ (service     │                  │ (injected into  │  │
│  │  worker /    │                  │  every page)    │  │
│  │  bg page)    │                  └────────┬────────┘  │
│  │              │     messages              │            │
│  │              │◄──────────────────────────┘            │
│  │              │                                        │
│  │              │     messages     ┌─────────────────┐  │
│  │              │◄────────────────►│    popup.js     │  │
│  └──────────────┘                  │ (extension UI)  │  │
│                                    └─────────────────┘  │
└─────────────────────────────────────────────────────────┘
```

---

## 2. Full Message-Passing Sequence

```
Browser                background.js           content.js              popup.js
   │                        │                       │                      │
   │── page load ──────────►│                       │                      │
   │                        │                       │                      │
   │   [webNavigation       │                       │                      │
   │    .onCommitted]       │                       │                      │
   │                        │── runUrlHeuristics()  │                      │
   │                        │── checkSafeBrowsing() │                      │
   │                        │   (async, ~500ms)     │                      │
   │                        │── evaluateRiskScore() │                      │
   │                        │── updateTabBadge()    │                      │
   │                        │                       │                      │
   │                        │  [if HIGH risk]       │                      │
   │                        │── sendMessage ────────►                      │
   │                        │   "show_warning_      │                      │
   │                        │    banner"            │                      │
   │                        │                       │── injectWarningBanner│
   │                        │                       │   (Shadow DOM)       │
   │                        │                       │                      │
   │   [content script      │                       │                      │
   │    finishes loading]   │                       │                      │
   │                        │◄── sendMessage ───────│                      │
   │                        │    "analyze_content"  │                      │
   │                        │    { contentChecks }  │                      │
   │                        │                       │                      │
   │                        │── updateContentChecks │                      │
   │                        │── evaluateRiskScore() │                      │
   │                        │── updateTabBadge()    │                      │
   │                        │── notifyTabIfHighRisk │                      │
   │                        │                       │                      │
   │                        │── sendResponse ───────►                      │
   │                        │   { record }          │                      │
   │                        │                       │                      │
   │                        │    [if HIGH from DOM] │                      │
   │                        │                       │── injectWarningBanner│
   │                        │                       │   (guard: already    │
   │                        │                       │    injected? skip)   │
   │                        │                       │                      │
   │   [user opens popup]   │                       │                      │
   │                        │◄────────────────────────────── sendMessage ──│
   │                        │                         "get_tab_status"     │
   │                        │                         { tabId }            │
   │                        │                                              │
   │                        │──────────────────────────────► sendResponse ─│
   │                        │                         { record }           │
   │                        │                                              │
   │                        │                                updateDashboard│
   │                        │                                updateChecklist│
   │                        │                                updateGauge   │
```

### Key timing notes

- **First score** (URL-only) is computed synchronously as soon as `webNavigation.onCommitted` fires.
- **Safe Browsing** result arrives asynchronously (~200–800 ms). The badge and `notifyTabIfHighRisk` are called again once it resolves.
- **DOM scan** runs via `content.js` after `DOMContentLoaded`. Results are sent to `background.js` via `analyze_content`, which re-evaluates the score and calls `notifyTabIfHighRisk` a second time.
- **Banner injection guard:** `injectWarningBanner()` checks for `#phishing-guard-banner-root` before doing anything, preventing duplicate banners across both delivery paths.
- **MV3 race condition:** `notifyTabIfHighRisk` attempts `sendMessage` immediately and retries after 500 ms if the content script listener is not yet registered.

---

## 3. Message Action Reference

| Action | Direction | Payload | Description |
|---|---|---|---|
| `analyze_content` | content → background | `{ url, contentChecks }` | DOM scan results sent after page loads |
| `show_warning_banner` | background → content | `{ record }` | Instructs content script to inject the banner |
| `get_tab_status` | popup → background | `{ tabId, url }` | Popup requests current risk record |
| `whitelist_domain` | content → background | `{ url }` | User clicked "Ignore & Proceed" on the banner |
| `close_tab` | content → background | — | User clicked "Get Me Out of Here" with no history |

---

## 4. Shadow DOM Banner Isolation

The warning banner is injected using the [Shadow DOM](https://developer.mozilla.org/en-US/docs/Web/API/Web_components/Using_shadow_DOM) API to achieve complete style isolation from the host page.

```
document.body
└── <div id="phishing-guard-banner-root">  ← host element (in outer document)
    │   style: position:fixed; z-index:2147483647; display:block; width:100%
    │
    └── #shadow-root (open)                ← isolated namespace
        ├── <style>...</style>             ← inlined CSS (synchronous, no flash)
        └── <div class="pg-banner-wrapper">
                ├── banner content
                └── action buttons
```

### Why each design decision was made

| Decision | Reason |
|---|---|
| Shadow DOM attachment | Malicious pages cannot override banner styles via CSS selectors or `!important` |
| Inline `<style>` instead of `<link>` | `<link>` inside Shadow DOM loads asynchronously — the banner would have zero height until the stylesheet arrived, making it invisible on fast navigations |
| `position: fixed` on host via JS | CSS inside Shadow DOM does not affect the host element's layout in the outer document. Position and z-index must be set directly on the host via `element.style` |
| `all: initial` + explicit `display: block` | `all: initial` resets `display` to `inline` for a div (its spec-defined initial value). Without `display: block`, the host has no block width, so `width: 100%` has nothing to fill |
| `z-index: 2147483647` | Maximum 32-bit integer — guarantees the banner layers above any sticky navbar or modal the host page may use |
| Duplicate injection guard | `document.getElementById('phishing-guard-banner-root')` checked at the start of `injectWarningBanner()` — prevents a double banner from both the DOM-scan response path and the direct `show_warning_banner` message path |

---

## 5. Secure API Key Pipeline

```
Developer workstation
│
├── .env                      ← Local only, git-ignored
│   └── GOOGLE_SAFE_BROWSING_API_KEY=AIza...
│
├── build.py                  ← Run once before loading extension
│   └── reads .env → writes config.js
│
├── config.js                 ← Generated artifact, git-ignored
│   └── self.CONFIG = { GOOGLE_SAFE_BROWSING_API_KEY: "AIza..." }
│
└── background.js             ← Reads config at startup
    ├── [Chrome MV3]  importScripts('config.js')  → self.CONFIG available
    └── [Firefox MV2] config.js listed first in manifest scripts array
                              → self.CONFIG available as global
```

### Runtime override (highest priority)

```
User opens popup → Settings panel → enters API key → clicks Save
↓
chrome.storage.sync.set({ GOOGLE_SAFE_BROWSING_API_KEY: key })
↓
background.js reads storage.sync FIRST before falling back to self.CONFIG
↓
User-supplied key takes priority over build-time config.js value
```

### Priority chain (highest → lowest)

```
1. chrome.storage.sync  (user entered via popup settings)
2. self.CONFIG          (generated from .env via build.py)
3. Skip Safe Browsing   (no key configured anywhere)
```
