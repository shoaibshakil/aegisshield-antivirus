/**
 * AegisShield Browser Companion - Background Service Worker (Manifest V3)
 * Intercepts tab navigation in Chrome / Edge and verifies URLs against AegisShield Antivirus
 */

const EXCLUDED_PREFIXES = [
  'chrome://',
  'chrome-extension://',
  'edge://',
  'about:',
  'http://localhost',
  'http://127.0.0.1',
];

// Cache verified clean domains to keep navigation instantaneous (<1ms)
const verifiedCleanDomains = new Set(['google.com', 'youtube.com', 'microsoft.com', 'github.com', 'wikipedia.org']);

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  // Only intercept main frame top-level user navigations
  if (details.frameId !== 0) return;

  const targetUrl = details.url;
  if (!targetUrl || EXCLUDED_PREFIXES.some((prefix) => targetUrl.startsWith(prefix))) {
    return;
  }

  try {
    const urlObj = new URL(targetUrl);
    const hostname = urlObj.hostname.toLowerCase();

    if (verifiedCleanDomains.has(hostname)) {
      return;
    }

    // Call AegisShield local native antivirus engine
    const response = await fetch('http://localhost:3000/api/ai/check-url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: targetUrl }),
    });

    if (response.ok) {
      const verdict = await response.json();

      if (!verdict.isSafe) {
        console.warn('[AegisShield Web Shield] Blocked malicious navigation:', targetUrl, verdict);

        const blockedPageUrl = chrome.runtime.getURL(
          `blocked.html?url=${encodeURIComponent(targetUrl)}&category=${encodeURIComponent(verdict.category || 'Malicious / Phishing Site')}&risk=${encodeURIComponent(verdict.riskLevel || 'High')}&reason=${encodeURIComponent(verdict.reason || 'Flagged by AegisShield AI Phishing Shield')}`
        );

        await chrome.tabs.update(details.tabId, { url: blockedPageUrl });
      } else {
        // Cache domain as clean for session
        if (hostname.split('.').length >= 2) {
          verifiedCleanDomains.add(hostname);
        }
      }
    }
  } catch (err) {
    // If desktop antivirus app is closed, silently permit navigation without disrupting user
  }
});
