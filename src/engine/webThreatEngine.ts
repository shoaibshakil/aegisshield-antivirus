/**
 * AegisShield Web Threat & Phishing Detection Engine
 * High-precision offline heuristic URL analysis, typosquatting evaluation,
 * and malicious domain pattern classification.
 */

// Major brands commonly targeted by phishing campaigns
const BRAND_TARGETS = [
  'microsoft', 'google', 'paypal', 'apple', 'amazon',
  'steamcommunity', 'steam', 'discord', 'netflix', 'facebook',
  'instagram', 'whatsapp', 'telegram', 'binance', 'coinbase',
  'metamask', 'kraken', 'ledger', 'trezor', 'chase',
  'wellsfargo', 'bankofamerica', 'roblox', 'epicgames',
  'outlook', 'office365', 'adobe', 'twitter', 'github',
  'icloud', 'dropbox', 'docusign', 'phantom', 'trustwallet',
  'paytm', 'phonepe', 'hdfc', 'icici', 'sbi'
];

// High-abuse TLDs frequently utilized for cheap/disposable malware and phishing campaigns
const HIGH_RISK_TLDS = new Set([
  'xyz', 'top', 'click', 'buzz', 'club', 'surf', 'monster',
  'fit', 'rest', 'cam', 'kim', 'work', 'gq', 'cf', 'ml',
  'ga', 'cc', 'to', 'ru', 'su', 'shop', 'quest', 'live',
  'tk', 'icu', 'vip', 'bond', 'beauty', 'sbs', 'cfd'
]);

// Suspicious auth & credential harvesting trigger keywords
const PHISHING_KEYWORDS = [
  'login', 'signin', 'verify', 'verification', 'account', 'security',
  'checkpoint', 'authenticate', 'update-password', 'confirm-identity',
  'wallet', 'seedphrase', 'privatekey', 'restore-wallet', 'metamask',
  'free-nitro', 'nitro-gift', 'steam-promo', 'claim-gift', 'free-gift',
  'airdrop', 'claim-token', 'security-alert', 'unusual-activity',
  'billing-update', 'suspended-account', 'unlock-account', 'otp', 'kyc',
  'password-reset', 'recovery-phrase', 'connect-wallet'
];

// Ephemeral tunnel domains frequently abused for zero-day phishing
const EPHEMERAL_TUNNEL_HOSTS = ['trycloudflare.com', 'ngrok.io', 'ngrok-free.app', 'serveo.net', 'localtunnel.me'];

// Dangerous executable payload extensions
const MALWARE_EXTENSIONS = ['.exe', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.iso', '.hta', '.msi', '.dll'];

// Trusted top-level root domains
const TRUSTED_ROOTS = new Set([
  'google.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com', 'googlevideo.com', 'gvt1.com', 'gvt2.com', 'gmail.com',
  'microsoft.com', 'msftconnecttest.com', 'windowsupdate.com', 'windows.com', 'live.com', 'bing.com', 'office.com', 'office.net',
  'office365.com', 'msn.com', 'azureedge.net', 'msecnd.net', 'trafficmanager.net', 'aka.ms', 'visualstudio.com', 'skype.com',
  'github.com', 'github.io', 'githubusercontent.com', 'npmjs.org', 'jsdelivr.net', 'unpkg.com',
  'apple.com', 'icloud.com', 'amazon.com', 'amazonaws.com', 'cloudfront.net', 'fastly.net', 'akamaiedge.net', 'akamai.net',
  'youtube.com', 'wikipedia.org', 'cloudflare.com', 'mozilla.org', 'firefox.com',
  'steamcommunity.com', 'steampowered.com', 'steamstatic.com', 'steamcontent.com',
  'discord.com', 'discordapp.com', 'discord.gg', 'netflix.com',
  'whatsapp.com', 'telegram.org', 'openai.com', 'anthropic.com',
  'paypal.com', 'binance.com', 'coinbase.com', 'reddit.com', 'stackoverflow.com',
  'nvidia.com', 'amd.com', 'intel.com', 'antigravity.dev', 'antigravity.google'
]);

export interface WebThreatVerdict {
  isSafe: boolean;
  riskScore: number; // 0 - 100
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  category: string;
  reason: string;
  recommendation: string;
  domain: string;
  indicators: string[];
  online: boolean;
}

/**
 * Calculates Levenshtein edit distance between two strings
 */
function levenshteinDistance(a: string, b: string): number {
  const matrix: number[][] = [];
  for (let i = 0; i <= b.length; i++) matrix[i] = [i];
  for (let j = 0; j <= a.length; j++) matrix[0][j] = j;

  for (let i = 1; i <= b.length; i++) {
    for (let j = 1; j <= a.length; j++) {
      if (b.charAt(i - 1) === a.charAt(j - 1)) {
        matrix[i][j] = matrix[i - 1][j - 1];
      } else {
        matrix[i][j] = Math.min(
          matrix[i - 1][j - 1] + 1, // substitution
          Math.min(matrix[i][j - 1] + 1, matrix[i - 1][j] + 1) // insertion / deletion
        );
      }
    }
  }
  return matrix[b.length][a.length];
}

/**
 * Normalizes common homoglyph substitutions used in deceptive phishing
 */
function normalizeHomoglyphs(str: string): string {
  return str
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/5/g, 's')
    .replace(/3/g, 'e')
    .replace(/@/g, 'a');
}

/**
 * Evaluates any URL or domain with heuristic threat algorithms
 */
export function evaluateWebThreat(rawUrl: string): WebThreatVerdict {
  let targetUrl = rawUrl.trim();
  const lowerRaw = targetUrl.toLowerCase();
  if (lowerRaw.startsWith('data:text/html') || lowerRaw.startsWith('javascript:')) {
    return {
      isSafe: false,
      riskScore: 95,
      riskLevel: 'critical',
      category: 'Script / HTML Data URI Exploit',
      reason: 'Deceptive executable data: or javascript: URI detected (used for client-side credential overlays).',
      recommendation: 'Block navigation immediately.',
      domain: 'inline-uri',
      indicators: ['dangerous_uri_scheme'],
      online: false,
    };
  }
  if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
    targetUrl = 'https://' + targetUrl;
  }

  let hostname = '';
  let pathname = '';
  let hasUserinfoSpoof = false;
  try {
    const parsed = new URL(targetUrl);
    hostname = parsed.hostname.toLowerCase();
    pathname = (parsed.pathname + parsed.search).toLowerCase();
    if (parsed.username || parsed.password) {
      hasUserinfoSpoof = true;
    }
  } catch {
    const stripped = targetUrl.toLowerCase().replace(/^https?:\/\//, '');
    const slashIdx = stripped.indexOf('/');
    const queryIdx = stripped.indexOf('?');
    const splitAt = slashIdx >= 0 ? slashIdx : queryIdx >= 0 ? queryIdx : stripped.length;
    const authority = stripped.slice(0, splitAt);
    // Handle user:pass@host spoofing trick if URL threw
    const atIdx = authority.lastIndexOf('@');
    hostname = (atIdx >= 0 ? authority.slice(atIdx + 1) : authority).split(':')[0];
    pathname = stripped.slice(splitAt);
  }

  // Strip leading www.
  const cleanDomain = hostname.replace(/^www\./, '');
  const indicators: string[] = [];
  let threatScore = 0;
  let category = 'Legitimate Domain';

  if (hasUserinfoSpoof) {
    threatScore += 75;
    indicators.push('url_userinfo_spoof');
    category = 'Deceptive Authority Spoof (@ Trick)';
  }

  if (EPHEMERAL_TUNNEL_HOSTS.some((h) => cleanDomain === h || cleanDomain.endsWith('.' + h))) {
    threatScore += 45;
    indicators.push('ephemeral_tunnel_host');
    category = 'Ephemeral Tunnel Phishing / Dropper';
  }

  // 1. Check exact trusted domain roots
  for (const trusted of TRUSTED_ROOTS) {
    if (cleanDomain === trusted || cleanDomain.endsWith('.' + trusted)) {
      return {
        isSafe: true,
        riskScore: 0,
        riskLevel: 'low',
        category: 'Verified Safe Domain',
        reason: 'Domain belongs to a verified enterprise authority or certified service.',
        recommendation: 'Safe to navigate.',
        domain: cleanDomain,
        indicators: ['verified_authority'],
        online: false,
      };
    }
  }

  // 2. Check for Raw Public IP Navigation
  const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(cleanDomain);
  if (isIpv4) {
    const isPrivate =
      cleanDomain.startsWith('127.') ||
      cleanDomain.startsWith('10.') ||
      cleanDomain.startsWith('192.168.') ||
      cleanDomain.startsWith('172.16.') ||
      cleanDomain === 'localhost';

    if (!isPrivate) {
      threatScore += 75;
      indicators.push('raw_public_ip');
      category = 'Malicious Host / C2 IP';
    }
  }

  // 3. Punycode / IDN Homograph Attack Check (e.g. xn--paypa1-...)
  if (cleanDomain.includes('xn--')) {
    threatScore += 55;
    indicators.push('punycode_idn_homograph');
    category = 'IDN Homograph Phishing Attack';
  }

  // 4. Extract TLD
  const parts = cleanDomain.split('.');
  const tld = parts.length > 1 ? parts[parts.length - 1] : '';
  const isHighRiskTld = HIGH_RISK_TLDS.has(tld);
  if (isHighRiskTld) {
    threatScore += 30;
    indicators.push(`high_risk_tld_${tld}`);
  }

  // 4. Typosquatting & Brand Impersonation Checks
  const normalizedDomain = normalizeHomoglyphs(cleanDomain);
  for (const brand of BRAND_TARGETS) {
    // If brand appears in domain, but domain is NOT the brand's verified root
    if (cleanDomain.includes(brand) || normalizedDomain.includes(brand)) {
      const isLegitBrand =
        cleanDomain === `${brand}.com` ||
        cleanDomain === `${brand}.org` ||
        cleanDomain === `${brand}.net` ||
        cleanDomain.endsWith(`.${brand}.com`);

      if (!isLegitBrand) {
        threatScore += 65;
        indicators.push(`brand_impersonation_${brand}`);
        category = 'Typosquatted Brand Phish';
        break;
      }
    }

    // Levenshtein distance check for subtle misspellings (e.g. micr0soft, amzon)
    for (const part of parts.slice(0, -1)) {
      if (part.length >= 4 && Math.abs(part.length - brand.length) <= 2) {
        const dist = levenshteinDistance(part, brand);
        if (dist === 1 || (dist === 2 && part.length >= 7)) {
          threatScore += 70;
          indicators.push(`typosquat_similarity_${brand}`);
          category = 'Typosquatted Deceptive Phish';
          break;
        }
      }
    }
  }

  // 5. Phishing Keywords in Hostname or Path
  let keywordHits = 0;
  for (const kw of PHISHING_KEYWORDS) {
    if (cleanDomain.includes(kw) || pathname.includes(kw)) {
      keywordHits++;
      indicators.push(`phishing_keyword_${kw}`);
    }
  }
  if (keywordHits >= 2) {
    threatScore += 45;
    category = 'Credential Harvester / Phish';
  } else if (keywordHits === 1) {
    threatScore += 25;
  }

  // 6. Suspicious Subdomain Chaining (e.g. paypal.com.verify-user.account-alert.xyz)
  if (parts.length >= 4) {
    threatScore += 35;
    indicators.push('excessive_subdomains');
    category = 'Deceptive Subdomain Cloaking';
  }

  // 7. Malicious Executable Payload in URL Path
  for (const ext of MALWARE_EXTENSIONS) {
    if (pathname.endsWith(ext) || pathname.includes(`${ext}?`)) {
      threatScore += 60;
      indicators.push(`executable_download_${ext}`);
      category = 'Drive-by Malware Dropper';
      break;
    }
  }

  // 8. Shannon Entropy / DGA (Domain Generation Algorithm) check
  if (parts[0] && parts[0].length >= 12) {
    const chars = parts[0];
    const consonantCount = (chars.match(/[bcdfghjklmnpqrstvwxyz0-9]/gi) || []).length;
    const ratio = consonantCount / chars.length;
    if (ratio > 0.85) {
      threatScore += 35;
      indicators.push('dga_random_consonants');
    }
  }

  // Cap threat score at 100
  const finalScore = Math.min(100, Math.max(0, threatScore));
  const isSafe = finalScore < 50;

  let riskLevel: 'low' | 'medium' | 'high' | 'critical' = 'low';
  if (finalScore >= 75) riskLevel = 'critical';
  else if (finalScore >= 50) riskLevel = 'high';
  else if (finalScore >= 25) riskLevel = 'medium';

  let reason = '';
  let recommendation = '';

  if (isSafe) {
    reason = 'Domain structure exhibits standard web safety characteristics with no known malicious heuristics.';
    recommendation = 'Safe to browse.';
  } else {
    reason = `Flagged for ${category}. Detected indicators: ${indicators.slice(0, 3).join(', ')}.`;
    recommendation = 'AegisShield Web Shield advises blocking navigation immediately to prevent credential theft or malware download.';
  }

  return {
    isSafe,
    riskScore: finalScore,
    riskLevel,
    category: isSafe ? 'Legitimate Domain' : category,
    reason,
    recommendation,
    domain: cleanDomain,
    indicators,
    online: false,
  };
}

