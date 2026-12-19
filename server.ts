import express from 'express';
import http from 'http';
import crypto from 'crypto';
import dotenv from 'dotenv';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import { GoogleGenAI, Type } from '@google/genai';
import { evaluateWebThreat } from './src/engine/webThreatEngine.ts';
import {
  loadAppConfig,
  saveAppConfig,
  loadSavedThreatDefinitions,
  saveThreatDefinitions,
  purgeDiskQuarantine,
  purgeAllDiskQuarantine,
  getWindowsSystemStats,
  getWindowsProcesses,
  killWindowsProcess,
  runWindowsPersistenceAudit,
  scanRealWindowsJunk,
  cleanRealWindowsJunk,
  optimizeRealWindowsRAM,
  startAutonomousBackgroundRamGuard,
  getBackgroundRamGuardStats,
  checkRealWindowsVulnerabilities,
  remediateVulnerability,
  syncMicrosoftDefenderCoexistence,
  listDiskQuarantine,
  quarantineDiskFile,
  batchQuarantineDiskFiles,
  restoreDiskQuarantine,
  shredDiskFile,
  scanRealDiskFile,
  scanRealWindowsDirectory,
  listBlockedDomains,
  blockWindowsDomain,
  unblockWindowsDomain,
  detectActiveGamingSession,
  trimProcessWorkingSet,
  applyProcessPriorityMode,
  getAegisResourceMetrics,
  getWindowsStartupStatus,
  setWindowsStartupStatus,
  getWindowsLogicalDrives,
  getExcludedFolders,
  addExcludedFolder,
  removeExcludedFolder,
  getAutoScanConfig,
  saveAutoScanConfig,
  scanRealWindowsSystem,
  syncBitdefenderThreatDomainsToHosts,
  disableBitdefenderWebProtection,
  scanLocalNetworkDevices,
  setNetworkDeviceTrust,
  runBootSecurityScan,
  getLastBootScan,
  getMicrosoftDefenderStatus,
  runSmartJunkCleanup,
  autoLearnFromScanResults,
  syncWindowsStartupRegistration,
  getRealTimeSystemAlerts,
  remediateWindowsFirewall,
  registerElevatedStartupTask,
  migrateAndCleanCDriveStorage,
  enforceVaultQuota,
  startRealTimeOfflineShields,
  getRealTimeGuardStatus,
  updateRealTimeShieldConfig,
  isRunningAsAdministrator,
  runBackgroundAutoCleanTick,
  isProtectedTrustedPath,
  pollBackgroundWebDnsShield,
  getNetworkPerformanceAndHogs,
  blockNetworkDeviceIp,
  unblockNetworkDeviceIp,
  inspectConnectedUsbAndPhones,
  remediatePersistenceEntry,
  inspectClipboardPayload,
  checkForAppUpdate,
  downloadAndLaunchAppUpdate,
  getCurrentAppVersion,
} from './src/server/windowsService.ts';
import { KNOWN_MALICIOUS_HASHES, registerDynamicSignatures } from './src/engine/signatures.ts';
import { evaluateBinaryWithOfflineAI } from './src/engine/offlineAIEngine.ts';

dotenv.config();

// Auto-register and synchronize Windows Startup for the current PC machine
try {
  syncWindowsStartupRegistration().catch((e) => {
    console.warn('[AegisShield] Startup registration sync note:', e.message);
  });
} catch {}

// Migrate legacy C: drive AppData storage to dedicated local data directory on application drive
try {
  const migRes = migrateAndCleanCDriveStorage();
  if (migRes.migratedFiles.length > 0 || migRes.freedBytes > 0) {
    console.log(
      `[AegisShield] Local storage initialized at: ${migRes.localDataDir}. Migrated ${migRes.migratedFiles.length} files. Freed ${(migRes.freedBytes / (1024 * 1024)).toFixed(2)} MB on C: drive.`
    );
  }
} catch (e: any) {
  console.warn('[AegisShield] Storage migration note:', e.message);
}

// Bootstrap persistent configuration from local data/config.json
const bootConfig = loadAppConfig();
if (bootConfig.geminiApiKey) {
  process.env.GEMINI_API_KEY = bootConfig.geminiApiKey;
}
if (bootConfig.model) {
  process.env.GEMINI_MODEL = bootConfig.model;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const port = Number(process.env.PORT) || 3000;
const INTERSTITIAL_CSRF_SECRET = crypto.randomBytes(32);

function escapeHtml(str: string): string {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeSafeDomain(raw: string): string {
  const cleaned = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/^(https?:\/\/)?(www\.)?/, '')
    .split('/')[0]
    .split('?')[0]
    .split('#')[0];
  return /^[a-z0-9.-]{1,253}$/.test(cleaned) ? cleaned : '';
}

function createUnblockToken(domain: string): string {
  return crypto.createHmac('sha256', INTERSTITIAL_CSRF_SECRET).update(domain).digest('hex').slice(0, 24);
}

function verifyUnblockToken(domain: string, token: string): boolean {
  if (!domain || !token || typeof token !== 'string') return false;
  const expected = createUnblockToken(domain);
  if (token.length !== expected.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(token), Buffer.from(expected));
  } catch {
    return false;
  }
}

app.disable('x-powered-by');
app.use(express.json({ limit: '4mb' }));

// Strict Security & Anti-CSRF / Anti-DNS-Rebinding Middleware for Local Defense API
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');

  // 1. Only permit loopback socket connections
  const remoteIp = req.socket?.remoteAddress || '';
  const isLoopbackIp =
    remoteIp === '127.0.0.1' ||
    remoteIp === '::1' ||
    remoteIp === '::ffff:127.0.0.1';
  if (!isLoopbackIp) {
    return res.status(403).json({ error: 'Access restricted to local machine loopback.' });
  }

  // 2. Host header check prevents DNS rebinding attacks from external malicious sites
  const hostHeader = (req.headers.host || '').toLowerCase();
  const isLocalHostHeader =
    hostHeader === `127.0.0.1:${port}` ||
    hostHeader === `localhost:${port}` ||
    hostHeader === '127.0.0.1' ||
    hostHeader === 'localhost';

  if (req.path.startsWith('/api/')) {
    if (!isLocalHostHeader) {
      return res.status(403).json({ error: 'Invalid Host header rejected (Anti-DNS Rebinding).' });
    }

    // 3. Anti-CSRF Origin & Fetch-Metadata validation for all API routes
    const origin = (req.headers.origin || '').toLowerCase();
    if (origin) {
      const allowedOrigins = [`http://127.0.0.1:${port}`, `http://localhost:${port}`];
      if (!allowedOrigins.includes(origin)) {
        return res.status(403).json({ error: 'Cross-origin API access blocked.' });
      }
    }

    const fetchSite = (req.headers['sec-fetch-site'] || '').toString().toLowerCase();
    if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
      return res.status(403).json({ error: 'Cross-site request blocked by AegisShield Origin Guard.' });
    }

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      const ct = (req.headers['content-type'] || '').toLowerCase();
      if (ct.startsWith('text/plain') || ct.startsWith('application/x-www-form-urlencoded') || ct.startsWith('multipart/form-data')) {
        return res.status(403).json({ error: 'Cross-site simple Content-Type blocked.' });
      }
    }
  }

  next();
});

// Initialize Google GenAI client using active API key
const getAIClient = () => {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey.trim().length < 10) return null;
  return new GoogleGenAI({
    apiKey: apiKey.trim(),
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
};

// Check AI status
app.get('/api/ai/status', (req, res) => {
  const hasKey = Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim().length > 10);
  res.json({
    online: hasKey,
    model: process.env.GEMINI_MODEL || 'gemini-2.5-flash',
    tokenOptimized: true,
    engineVersion: '2026.4-ShieldAI',
    autoKillSupported: true,
  });
});

// Get AI configuration & masked key for UI display
app.get('/api/ai/config', (req, res) => {
  const config = loadAppConfig();
  const rawKey = config.geminiApiKey || process.env.GEMINI_API_KEY || '';
  const hasKey = Boolean(rawKey && rawKey.trim().length > 10);
  const maskedKey = hasKey
    ? `${rawKey.substring(0, 6)}...${rawKey.substring(rawKey.length - 4)}`
    : '';

  res.json({
    hasKey,
    maskedKey,
    model: config.model || process.env.GEMINI_MODEL || 'gemini-2.5-flash',
    autoUpdateDefinitions: config.autoUpdateDefinitions,
    lastUpdated: config.lastUpdated || null,
  });
});

// Robust Model Dispatcher with Automatic Failover
// If the selected model experiences spikes (503) or is unavailable, smoothly falls back to gemini-2.5-flash
async function callGeminiWithFallback(ai: GoogleGenAI, preferredModel: string, requestConfig: any) {
  const models = [
    preferredModel,
    'gemini-2.5-flash',
    'gemini-2.0-flash',
  ].filter((m, idx, arr) => Boolean(m) && arr.indexOf(m) === idx);

  let lastError: any = null;
  for (const m of models) {
    try {
      return await ai.models.generateContent({
        ...requestConfig,
        model: m,
      });
    } catch (e: any) {
      lastError = e;
      console.warn(`[AegisShield AI] Model "${m}" request note: ${e.message || e.status}. Trying failover model...`);
    }
  }
  throw lastError;
}

// Set and test validate user-provided Gemini API key
app.post('/api/ai/set-key', async (req, res) => {
  const { apiKey, model } = req.body;
  if (!apiKey || typeof apiKey !== 'string' || apiKey.trim().length < 10) {
    return res.status(400).json({ success: false, error: 'A valid Google Gemini API key is required.' });
  }

  const cleanKey = apiKey.trim();
  const ALLOWED_MODELS = new Set(['gemini-2.5-flash', 'gemini-2.5-pro', 'gemini-3.1-flash-lite', 'gemini-2.0-flash']);
  const selectedModel = typeof model === 'string' && ALLOWED_MODELS.has(model) ? model : 'gemini-2.5-flash';

  try {
    // Validate live with Google Gemini API
    const testAi = new GoogleGenAI({
      apiKey: cleanKey,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });

    const testResponse = await callGeminiWithFallback(testAi, selectedModel, {
      contents: 'Respond with strict JSON: {"status":"active"}',
      config: {
        responseMimeType: 'application/json',
      },
    });

    if (!testResponse.text) {
      throw new Error('Empty response received from Gemini server.');
    }

    // Persist validated key to AppData config and memory
    process.env.GEMINI_API_KEY = cleanKey;
    process.env.GEMINI_MODEL = selectedModel;
    saveAppConfig({
      geminiApiKey: cleanKey,
      model: selectedModel,
      lastUpdated: new Date().toISOString(),
    });

    res.json({
      success: true,
      message: 'Gemini Cloud Threat Hunter connected and saved successfully!',
      model: selectedModel,
    });
  } catch (err: any) {
    console.error('Gemini Key verification failed:', err?.message || 'Verification error');
    res.status(400).json({
      success: false,
      error: 'Gemini key verification failed: Please check your API key and network connection.',
    });
  }
});

// Remove saved Gemini API key
app.post('/api/ai/remove-key', (req, res) => {
  process.env.GEMINI_API_KEY = '';
  saveAppConfig({ geminiApiKey: '' });
  res.json({
    success: true,
    message: 'API Key removed. AegisShield is now running in 100% offline local heuristic mode.',
  });
});

/**
 * 1. Token-Tuned Threat Binary & Script Analysis
 * Uses compact structural metadata to minimize token usage (~120 tokens max)
 */
app.post('/api/ai/analyze-binary', async (req, res) => {
  const { name, size, entropy, isPE, suspiciousAPIs, matchedRules, peDetails, sampleSnippet } = req.body;

  const ai = getAIClient();
  if (!ai) {
    // Advanced Local Offline Neural-Heuristic AI Threat Engine
    const offlineResult = evaluateBinaryWithOfflineAI({
      name: name || 'binary.exe',
      size: size || 0,
      entropy: entropy || 0,
      isPE: Boolean(isPE),
      sections: peDetails?.sections,
      suspiciousAPIs: suspiciousAPIs || [],
      matchedRules: matchedRules || [],
      detectedPacker: peDetails?.detectedPacker,
      snippet: sampleSnippet,
    });

    return res.json({
      online: false,
      isDangerous: offlineResult.isDangerous,
      verdict: offlineResult.verdict,
      riskScore: offlineResult.riskScore,
      threatType: offlineResult.threatType,
      killAction: offlineResult.killAction,
      confidence: offlineResult.confidence,
      explanation: `Analysis generated by AegisShield Offline Neural-Heuristic Engine (${offlineResult.offlineEngineVersion}). Key indicators: ${offlineResult.heuristicIndicators.slice(0, 2).join('; ')}`,
      mitigation: offlineResult.isDangerous ? ['Quarantine binary immediately in AES-GCM Vault', ...offlineResult.mitreAttack.slice(0, 2)] : ['Standard benign software observation'],
      heuristicIndicators: offlineResult.heuristicIndicators,
      mitreAttack: offlineResult.mitreAttack,
    });
  }

  try {
    // Highly compact, token-efficient prompt
    const compactDigest = JSON.stringify({
      file: name,
      sizeKb: Math.round((size || 0) / 1024),
      entropy: entropy || 0,
      isPE: Boolean(isPE),
      apis: suspiciousAPIs ? suspiciousAPIs.slice(0, 5) : [],
      signatures: matchedRules ? matchedRules.map((r: any) => r.ruleName).slice(0, 4) : [],
      packer: peDetails?.detectedPacker || 'None',
      snippet: sampleSnippet ? sampleSnippet.substring(0, 300) : '',
    });

    const response = await callGeminiWithFallback(ai, process.env.GEMINI_MODEL || 'gemini-2.5-flash', {
      contents: `You are AegisShield AI Windows Threat Hunter.
Evaluate this compact binary structural digest:
${compactDigest}

Identify if this binary contains:
- Process injection/hollowing (VirtualAllocEx, WriteProcessMemory, CreateRemoteThread)
- Ransomware behavior (volume shadow destruction, high entropy payload >7.2, crypt32 mass renames)
- Token/credential scrapers (Discord, Telegram, Chrome/Edge SQLite vaults)
- Evasion (AMSI/ETW patching, anti-sandbox loops)
Distinguish malicious code from legitimate software/games/compilers. Respond with strict JSON.`,
      config: {
        systemInstruction: `You are AegisShield AI Windows Threat Hunter, an elite precision malware reverse engineer.
Rules:
1. Accurately identify weaponized payloads vs legitimate developer tools or game mods.
2. Set isDangerous true only if real threat indicators (injection, ransomware, token scrapers, AMSI bypass) exist.
3. Keep explanation concise under 2 sentences to conserve token budget.
4. Set killAction to "quarantine", "shred", or "allow".
5. Set threatType to standard format like "Trojan.Injector", "Ransomware.Cryptor", "Spyware.TokenStealer", or "Benign.Application".`,
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            isDangerous: { type: Type.BOOLEAN },
            verdict: { type: Type.STRING },
            riskScore: { type: Type.NUMBER },
            threatType: { type: Type.STRING },
            killAction: { type: Type.STRING },
            explanation: { type: Type.STRING },
            mitigation: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
            },
          },
          required: ['isDangerous', 'verdict', 'riskScore', 'threatType', 'killAction', 'explanation', 'mitigation'],
        },
      },
    });

    const parsed = JSON.parse(response.text || '{}');
    res.json({
      online: true,
      ...parsed,
    });
  } catch (err: any) {
    console.error('AI analysis error:', err);
    res.status(500).json({ error: 'AI Threat analysis failed', message: err.message });
  }
});

/**
 * 2. Phishing & Malicious Website URL Shield
 * Analyzes URLs to block dangerous phishing sites, typosquatting, and malware droppers
 */
app.post('/api/ai/check-url', async (req, res) => {
  const { url } = req.body;
  if (!url) {
    return res.status(400).json({ error: 'URL parameter required' });
  }

  // 1. High-precision offline heuristic analysis
  const heuristicVerdict = evaluateWebThreat(url);

  const ai = getAIClient();
  let finalVerdict: any = {
    ...heuristicVerdict,
    online: false,
    url,
  };

  if (ai) {
    try {
      const response = await callGeminiWithFallback(ai, process.env.GEMINI_MODEL || 'gemini-2.5-flash', {
        contents: `Analyze this web URL for cyber threats, phishing, deceptive credential clones, typosquatting, or malware hosting: "${url}"`,
        config: {
          systemInstruction: `You are AegisShield Real-Time Web & Phishing Shield.
Evaluate the URL for:
- Typosquatting / homograph attacks (e.g., lookalike domains imitating PayPal, Steam, Discord, Google, Microsoft, Banks)
- Phishing login clones and credential harvesters
- Token logger payloads & Discord webhook exfiltration endpoints
- Crypto drainers or malicious file droppers
If legitimate and safe, mark isSafe: true and riskLevel: "low". Keep explanation strictly under 2 sentences to save tokens.`,
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              isSafe: { type: Type.BOOLEAN },
              riskLevel: { type: Type.STRING },
              category: { type: Type.STRING },
              reason: { type: Type.STRING },
              recommendation: { type: Type.STRING },
            },
            required: ['isSafe', 'riskLevel', 'category', 'reason', 'recommendation'],
          },
        },
      });

      const cloudResult = JSON.parse(response.text || '{}');
      finalVerdict = {
        online: true,
        url,
        isSafe: heuristicVerdict.isSafe && cloudResult.isSafe,
        riskScore: !cloudResult.isSafe ? Math.max(85, heuristicVerdict.riskScore) : heuristicVerdict.riskScore,
        riskLevel: !cloudResult.isSafe ? (cloudResult.riskLevel || 'high') : heuristicVerdict.riskLevel,
        category: cloudResult.category || heuristicVerdict.category,
        reason: cloudResult.reason || heuristicVerdict.reason,
        recommendation: cloudResult.recommendation || heuristicVerdict.recommendation,
        domain: heuristicVerdict.domain,
        indicators: heuristicVerdict.indicators,
      };
    } catch (e: any) {
      console.warn('[Web Shield] Cloud AI fallback to heuristic verdict:', e.message);
    }
  }

  // 2. Autonomous system-wide DNS sinkhole blocking
  // If flagged as unsafe, automatically register in Windows hosts sinkhole
  if (!finalVerdict.isSafe && finalVerdict.domain) {
    try {
      const config = loadAppConfig();
      if (config.blockMaliciousSites !== false) {
        await blockWindowsDomain(finalVerdict.domain, finalVerdict.category, 'ai_hunter');
        console.log(`[Web Shield] Autonomously sinkholed dangerous domain in Windows hosts: ${finalVerdict.domain}`);
      }
    } catch (e: any) {
      console.warn('[Web Shield] Auto-block sinkhole notice:', e.message);
    }
  }

  res.json(finalVerdict);
});

/**
 * 3. Dynamic Threat Intelligence Feed & Autonomous Gemini Self-Updating Engine
 */
app.get('/api/ai/threat-feed', (req, res) => {
  const store = loadSavedThreatDefinitions();
  res.json({
    lastUpdated: store.lastUpdated,
    signaturesVersion: store.version,
    definitionsCount: store.definitionsCount,
    activeStrains: [
      {
        name: 'LummaStealer v4.2 Variant',
        severity: 'Critical',
        target: 'Browser cookies, Discord sessions, Crypto wallets',
        mitigation: 'Block API webhooks & quarantine AppData binaries',
      },
      {
        name: 'BlackSuit / Royal Ransomware',
        severity: 'Critical',
        target: 'Shadow copy deletion & AES-256 system lockout',
        mitigation: 'Block vssadmin and isolate high-entropy PE payloads',
      },
      {
        name: 'AsyncRAT Memory Reflector',
        severity: 'High',
        target: 'Remote Desktop & Process Hollowing into svchost',
        mitigation: 'Trap VirtualAllocEx and SetThreadContext imports',
      },
      {
        name: 'PhishGate QR Code & OAuth Token Hijack',
        severity: 'High',
        target: 'Session token hijacking via deceptive reverse-proxies',
        mitigation: 'Shield real-time browser navigation',
      },
    ],
  });
});

// Autonomous AI Self-Update & Self-Improvement Engine
app.post('/api/ai/self-update', async (req, res) => {
  const ai = getAIClient();
  const store = loadSavedThreatDefinitions();

  if (!ai) {
    // Offline mode: reload verified local heuristic definition baseline
    return res.json({
      online: false,
      success: true,
      mode: 'offline_local_heuristics',
      message: 'Running in offline mode. Local heuristic threat intelligence definitions synchronized.',
      definitionsCount: store.definitionsCount,
      signaturesVersion: `${store.version}-Offline`,
      lastUpdated: new Date().toISOString(),
      activeStrains: [
        {
          name: 'LummaStealer v4.2 Variant',
          severity: 'Critical',
          target: 'Browser cookies, Discord sessions, Crypto wallets',
          mitigation: 'Block API webhooks & quarantine AppData binaries',
        },
        {
          name: 'BlackSuit / Royal Ransomware',
          severity: 'Critical',
          target: 'Shadow copy deletion & AES-256 system lockout',
          mitigation: 'Block vssadmin and isolate high-entropy PE payloads',
        },
      ],
    });
  }

  try {
    const prompt = `You are AegisShield Cyber Threat Intelligence Synthesis Agent.
Provide 4 real emerging 2025/2026/2027 cyber threats (e.g. LummaStealer, Stealc, DarkGate, BlackSuit, AsyncRAT, RedLine, Rhadamanthys) with realistic detection patterns.
For each threat, output:
- name: string (e.g. "Trojan:Win32/LummaStealer.Gen")
- category: "trojan" | "ransomware" | "infostealer" | "backdoor"
- severity: "malicious"
- description: string
- target: string (what it attacks)
- mitigation: string (remediation advice)
- suspiciousAPIs: array of 3 Win32 APIs (e.g. "VirtualAllocEx", "WriteProcessMemory")
- regexRule: string pattern to catch scripts/strings
- sampleHash: sha256 hex string representation

Return strictly JSON matching the schema.`;

    const response = await callGeminiWithFallback(ai, process.env.GEMINI_MODEL || 'gemini-2.5-flash', {
      contents: prompt,
      config: {
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            threats: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  name: { type: Type.STRING },
                  category: { type: Type.STRING },
                  severity: { type: Type.STRING },
                  description: { type: Type.STRING },
                  target: { type: Type.STRING },
                  mitigation: { type: Type.STRING },
                  suspiciousAPIs: { type: Type.ARRAY, items: { type: Type.STRING } },
                  regexRule: { type: Type.STRING },
                  sampleHash: { type: Type.STRING },
                },
                required: ['name', 'category', 'severity', 'description', 'target', 'mitigation', 'sampleHash'],
              },
            },
          },
          required: ['threats'],
        },
      },
    });

    const parsed = JSON.parse(response.text || '{"threats":[]}');
    const threats = parsed.threats || [];

    const newHashes: Record<string, any> = {};
    const newRules: any[] = [];

    for (const t of threats) {
      if (t.sampleHash && t.sampleHash.length === 64) {
        newHashes[t.sampleHash.toLowerCase()] = {
          name: t.name,
          category: t.category,
          severity: 'malicious',
          description: t.description,
        };
        store.customHashes[t.sampleHash.toLowerCase()] = newHashes[t.sampleHash.toLowerCase()];
      }
      if (t.regexRule) {
        const ruleObj = {
          id: `RULE_AI_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
          name: t.name,
          category: t.category,
          severity: 'malicious',
          riskWeight: 90,
          description: t.description,
          mitreAttack: ['T1059', 'T1055'],
          patterns: [t.regexRule],
        };
        newRules.push(ruleObj);
        store.customRules.push(ruleObj);
      }
    }

    // Register into live running memory
    registerDynamicSignatures(newHashes, newRules);

    store.definitionsCount += threats.length;
    store.lastUpdated = new Date().toISOString();
    store.version = `2026.10-AI.${store.definitionsCount}`;
    saveThreatDefinitions(store);

    res.json({
      online: true,
      success: true,
      mode: 'cloud_ai_synthesized',
      message: `Gemini AI Threat Intelligence successfully updated definitions! ${threats.length} new threat profiles incorporated into runtime.`,
      definitionsCount: store.definitionsCount,
      signaturesVersion: store.version,
      lastUpdated: store.lastUpdated,
      activeStrains: threats,
    });
  } catch (err: any) {
    console.error('AI self-update error:', err);
    res.status(500).json({ error: 'AI Self-Update failed', message: err.message });
  }
});

/**
 * ==============================================================================
 * REAL NATIVE WINDOWS SYSTEM DEFENSE ENDPOINTS
 * Direct access to Windows OS telemetry, registry, process manager, and disk.
 * ==============================================================================
 */

// 1. Live Windows System & Memory Telemetry
app.get('/api/windows/system-stats', async (req, res) => {
  try {
    const stats = await getWindowsSystemStats();
    res.json(stats);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to query Windows system stats', message: err.message });
  }
});

// 2. Real Running Windows Processes
app.get('/api/windows/processes', async (req, res) => {
  try {
    const processes = await getWindowsProcesses();
    res.json(processes);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to inspect Windows processes', message: err.message });
  }
});

const PROTECTED_PROCESS_NAMES = new Set([
  'aegisshield',
  'antigravity',
  'antigravity ide',
  'antigravity ide.tmp',
  'svchost',
  'memory compression',
  'msmpeng',
  'nissrv',
  'securityhealthservice',
  'csrss',
  'lsass',
  'wininit',
  'winlogon',
  'smss',
  'services',
  'system',
  'registry',
  'explorer',
  'dwm',
]);

// 3. Kill Windows Process (Hardened against terminating critical Windows OS, Defender, AegisShield, or IDE processes)
app.post('/api/windows/kill-process', async (req, res) => {
  const { pid } = req.body;
  if (!pid) return res.status(400).json({ error: 'Process ID (pid) is required' });
  try {
    const safePid = Number(pid);
    const liveProcs = await getWindowsProcesses();
    const target = liveProcs.find((p) => p.pid === safePid);
    if (target) {
      const lowName = (target.name || '').toLowerCase();
      if (PROTECTED_PROCESS_NAMES.has(lowName) || isProtectedTrustedPath(target.path || '')) {
        return res.status(403).json({
          success: false,
          message: `Refused: "${target.name}" (PID ${safePid}) is a protected Windows OS, security, or developer IDE process.`,
        });
      }
    }
    const result = await killWindowsProcess(safePid);
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to kill process', message: err.message });
  }
});

// 4. Run Live Windows Persistence & Registry Audit
app.get('/api/windows/audit/run', async (req, res) => {
  try {
    const audit = await runWindowsPersistenceAudit();
    res.json(audit);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to run persistence audit', message: err.message });
  }
});

// 4b. Remediate Rogue Windows Persistence (Registry Run key, Scheduled Task, or WMI Consumer)
app.post('/api/windows/audit/remediate', async (req, res) => {
  try {
    const { type, keyPath, name, taskPath, action } = req.body || {};
    const result = await remediatePersistenceEntry({
      type,
      keyPath,
      name,
      taskPath,
      action,
    });
    res.status(result.success ? 200 : 400).json(result);
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// 5. Scan Real Windows Junk Files
app.get('/api/windows/junk/scan', (req, res) => {
  try {
    const categories = scanRealWindowsJunk();
    res.json(categories);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to scan Windows junk', message: err.message });
  }
});

// 6. Clean Real Windows Junk Files
app.post('/api/windows/junk/clean', (req, res) => {
  const { categoryIds } = req.body;
  try {
    const result = cleanRealWindowsJunk(categoryIds);
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to clean Windows junk', message: err.message });
  }
});

// 7. Flush & Optimize Windows RAM
app.post('/api/windows/ram/optimize', async (req, res) => {
  try {
    const result = await optimizeRealWindowsRAM();
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to optimize RAM', message: err.message });
  }
});

// Autonomous Background RAM Guard Telemetry
app.get('/api/windows/ram/guard-stats', (req, res) => {
  try {
    res.json(getBackgroundRamGuardStats());
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to retrieve RAM guard telemetry', message: err.message });
  }
});

// 8. Real Windows Vulnerability Checks
app.get('/api/windows/vulnerabilities/check', async (req, res) => {
  try {
    const vulns = await checkRealWindowsVulnerabilities();
    res.json(vulns);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to evaluate Windows vulnerabilities', message: err.message });
  }
});

// 9. Fix Windows Vulnerability with Real PowerShell
app.post('/api/windows/vulnerabilities/fix', async (req, res) => {
  const { mitigationCommand } = req.body;
  if (!mitigationCommand) return res.status(400).json({ error: 'mitigationCommand is required' });
  try {
    const result = await remediateVulnerability(mitigationCommand);
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to apply remediation', message: err.message });
  }
});

// 10. Scan a Real File on Windows Disk
app.post('/api/windows/scan-file', (req, res) => {
  const { filePath } = req.body;
  if (!filePath) return res.status(400).json({ error: 'filePath is required' });
  try {
    const result = scanRealDiskFile(filePath);
    if (!result) {
      return res.json({ skipped: true, path: filePath, reason: 'AegisShield self-exclusion' });
    }
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to scan disk file', message: err.message });
  }
});

app.post('/api/windows/scan-directory', (req, res) => {
  const { dirPath, scanDepth, maxFiles } = req.body;
  if (!dirPath) return res.status(400).json({ error: 'dirPath is required' });
  try {
    const results = scanRealWindowsDirectory(dirPath, scanDepth, maxFiles);
    res.json(results);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to scan directory', message: err.message });
  }
});

// 11. Real Disk Quarantine Vault
app.get('/api/windows/quarantine/list', (req, res) => {
  try {
    const items = listDiskQuarantine();
    res.json(items);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to list quarantine items', message: err.message });
  }
});

app.post('/api/windows/quarantine/add', (req, res) => {
  const { filePath, threatName, riskScore } = req.body;
  if (!filePath) return res.status(400).json({ error: 'filePath is required' });
  try {
    const item = quarantineDiskFile(filePath, threatName, riskScore);
    res.json(item);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to quarantine file', message: err.message });
  }
});

app.post('/api/windows/quarantine/batch-add', (req, res) => {
  const { items } = req.body;
  if (!Array.isArray(items)) return res.status(400).json({ error: 'items array is required' });
  try {
    const result = batchQuarantineDiskFiles(items);
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to batch quarantine files', message: err.message });
  }
});

app.post('/api/windows/quarantine/restore', (req, res) => {
  const { id } = req.body;
  if (!id) return res.status(400).json({ error: 'id is required' });
  try {
    const restoredPath = restoreDiskQuarantine(id);
    res.json({ success: true, restoredPath });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to restore file', message: err.message });
  }
});

app.post('/api/windows/quarantine/purge', (req, res) => {
  const { id } = req.body;
  if (!id) return res.status(400).json({ error: 'id is required' });
  try {
    const success = purgeDiskQuarantine(id);
    res.json({ success });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to purge file', message: err.message });
  }
});

app.post('/api/windows/quarantine/purge-all', (req, res) => {
  try {
    const result = purgeAllDiskQuarantine();
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to purge vault on disk', message: err.message });
  }
});

// Storage Migration & C: Drive Cleanup
app.post('/api/windows/storage/migrate-clean', (_req, res) => {
  try {
    const result = migrateAndCleanCDriveStorage();
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(500).json({ error: 'Storage migration error', message: err.message });
  }
});

// 12. Real Disk DoD 5220.22-M File Shredder
app.post('/api/windows/shred-file', (req, res) => {
  const { filePath } = req.body;
  if (!filePath) return res.status(400).json({ error: 'filePath is required' });
  try {
    const success = shredDiskFile(filePath);
    res.json({ success });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to shred file', message: err.message });
  }
});

// 13. System-Wide Windows Web & Domain Blocker
app.get('/api/windows/web-block/list', (req, res) => {
  try {
    const list = listBlockedDomains();
    res.json(list);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to list blocked domains', message: err.message });
  }
});

app.post('/api/windows/web-block/add', async (req, res) => {
  const { domain, category } = req.body;
  if (!domain) return res.status(400).json({ error: 'domain is required' });
  try {
    const result = await blockWindowsDomain(domain, category);
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to block domain', message: err.message });
  }
});

app.post('/api/windows/web-block/remove', async (req, res) => {
  const { domain } = req.body;
  if (!domain) return res.status(400).json({ error: 'domain is required' });
  try {
    const result = await unblockWindowsDomain(domain);
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to unblock domain', message: err.message });
  }
});


// 14. Gaming Mode & Zero-Lag Resource Limiter
app.get('/api/windows/resource-metrics', async (req, res) => {
  try {
    const metrics = getAegisResourceMetrics();
    const gameSession = await detectActiveGamingSession();
    const config = loadAppConfig();
    res.json({
      ...metrics,
      activeGame: gameSession,
      gamingMode: config.gamingMode !== false,
      autoGameDetection: config.autoGameDetection !== false,
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to query resource metrics', message: err.message });
  }
});

app.post('/api/windows/trim-memory', async (req, res) => {
  try {
    const result = await trimProcessWorkingSet();
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to trim memory working set', message: err.message });
  }
});

app.get('/api/windows/gaming-mode', (req, res) => {
  const config = loadAppConfig();
  res.json({
    gamingMode: config.gamingMode !== false,
    autoGameDetection: config.autoGameDetection !== false,
  });
});

app.post('/api/windows/gaming-mode', (req, res) => {
  const { enabled, autoDetect } = req.body;
  const updated = saveAppConfig({
    ...(enabled !== undefined ? { gamingMode: Boolean(enabled) } : {}),
    ...(autoDetect !== undefined ? { autoGameDetection: Boolean(autoDetect) } : {}),
  });

  applyProcessPriorityMode(updated.gamingMode !== false);
  res.json({
    success: true,
    gamingMode: updated.gamingMode,
    autoGameDetection: updated.autoGameDetection,
    message: updated.gamingMode
      ? 'Gaming & Zero-Lag Mode active: CPU priority set to BelowNormal and RAM usage strictly capped.'
      : 'Standard priority restored.',
  });
});

// 15. Windows Startup & Background Settings
app.get('/api/windows/startup-settings', async (req, res) => {
  try {
    const status = await getWindowsStartupStatus();
    const config = loadAppConfig();
    res.json({
      ...status,
      runInBackground: config.runInBackground !== false,
      startAsAdmin: Boolean(config.startAsAdmin),
      autoRamOptimization: config.autoRamOptimization !== false,
      autoCleanJunk: config.autoCleanJunk !== false,
      lastAutoCleanStats: config.lastAutoCleanStats || null,
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to query startup settings', message: err.message });
  }
});

app.get('/api/windows/boot-scan', (req, res) => {
  try {
    const last = getLastBootScan();
    res.json(last || { status: 'pending', scannedCount: 0, threatsFound: 0 });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to get boot scan status', message: err.message });
  }
});

app.post('/api/windows/boot-scan/trigger', async (req, res) => {
  try {
    const result = await runBootSecurityScan();
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ error: 'Boot scan trigger failed', message: err.message });
  }
});

app.post('/api/windows/auto-ram-opt', (req, res) => {
  try {
    const { enabled } = req.body;
    saveAppConfig({ autoRamOptimization: Boolean(enabled) });
    res.json({ success: true, autoRamOptimization: Boolean(enabled) });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to update auto ram optimization', message: err.message });
  }
});

app.post('/api/windows/auto-clean-junk', (req, res) => {
  try {
    const enabled = Boolean(req.body?.enabled);
    saveAppConfig({ autoCleanJunk: enabled });
    let cleanResult: any = null;
    if (enabled) {
      cleanResult = runSmartJunkCleanup();
    }
    res.json({
      success: true,
      autoCleanJunk: enabled,
      lastAutoCleanStats: loadAppConfig().lastAutoCleanStats || null,
      cleanResult,
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to update auto junk cleaning', message: err.message });
  }
});

app.post('/api/windows/startup-settings', async (req, res) => {
  const { enabled, runInBackground, startAsAdmin } = req.body;
  try {
    let result = { enabled: false, path: '' };
    if (enabled !== undefined) {
      result = await setWindowsStartupStatus(Boolean(enabled));
    }
    if (runInBackground !== undefined) {
      saveAppConfig({ runInBackground: Boolean(runInBackground) });
    }
    if (startAsAdmin !== undefined) {
      await registerElevatedStartupTask(Boolean(startAsAdmin));
    }
    const current = loadAppConfig();
    res.json({
      success: true,
      enabled: enabled !== undefined ? result.enabled : current.startWithWindows,
      runInBackground: current.runInBackground,
      startAsAdmin: Boolean(current.startAsAdmin),
      path: result.path,
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to update startup settings', message: err.message });
  }
});

// 16. Logical Fixed Drives
app.get('/api/windows/drives', async (req, res) => {
  try {
    const drives = await getWindowsLogicalDrives();
    res.json(drives);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to inspect logical drives', message: err.message });
  }
});

// 17. Folder Exclusions (Whitelist)
app.get('/api/windows/exclusions', (req, res) => {
  try {
    const list = getExcludedFolders();
    res.json(list);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to load exclusions', message: err.message });
  }
});

app.post('/api/windows/exclusions/add', (req, res) => {
  const { path: folderPath } = req.body;
  if (!folderPath) return res.status(400).json({ error: 'Path is required' });
  try {
    const updated = addExcludedFolder(folderPath);
    res.json({ success: true, exclusions: updated });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to add exclusion', message: err.message });
  }
});

app.post('/api/windows/exclusions/remove', (req, res) => {
  const { path: folderPath } = req.body;
  if (!folderPath) return res.status(400).json({ error: 'Path is required' });
  try {
    const updated = removeExcludedFolder(folderPath);
    res.json({ success: true, exclusions: updated });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to remove exclusion', message: err.message });
  }
});

// 18. Auto-Scan Scheduler Settings
app.get('/api/windows/auto-scan', (req, res) => {
  try {
    const cfg = getAutoScanConfig();
    res.json(cfg);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to query auto-scan configuration', message: err.message });
  }
});

app.post('/api/windows/auto-scan', (req, res) => {
  try {
    const updated = saveAutoScanConfig(req.body);
    res.json({ success: true, config: updated });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to save auto-scan configuration', message: err.message });
  }
});

// 19. Full System & Multi-Drive Real Scan
app.post('/api/windows/scan-system', async (req, res) => {
  const { scanDepth, maxFilesPerDrive } = req.body;
  try {
    const results = await scanRealWindowsSystem(scanDepth || 'system', maxFilesPerDrive || 250);
    res.json(results);
  } catch (err: any) {
    res.status(500).json({ error: 'Full system scan failed', message: err.message });
  }
});

// 20. Zero-Extension Threat Domains Sync & Background Web Shield Toggle
app.post('/api/windows/web-block/sync-threats', async (req, res) => {
  const { enabled } = req.body || {};
  try {
    if (enabled === false) {
      saveAppConfig({ blockMaliciousSites: false });
      const result = await disableBitdefenderWebProtection();
      return res.json(result);
    }
    saveAppConfig({ blockMaliciousSites: true });
    const result = await syncBitdefenderThreatDomainsToHosts();
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to update web protection domains', message: err.message });
  }
});

// 20b. Live In-Memory DNS Cache Website Verification Trigger (Zero SSD/browser file reads)
app.post('/api/windows/web-shield/verify-live', async (req, res) => {
  try {
    const scanRes = await pollBackgroundWebDnsShield();
    res.json({
      success: true,
      ...scanRes,
      status: getRealTimeGuardStatus(),
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Live DNS web verification failed', message: err.message });
  }
});

// 21. Local Network Scanner, Intruder Watchdog & Slowdown Hog Telemetry
app.get('/api/windows/network/devices', async (req, res) => {
  try {
    const isLight = req.query.light === '1' || req.query.light === 'true';
    const scan = await scanLocalNetworkDevices();
    if (isLight) {
      return res.json(scan);
    }
    const telemetry = await getNetworkPerformanceAndHogs();
    // Annotate each LAN device with live connection count & gateway role
    const enrichedDevices = scan.devices.map((d) => ({
      ...d,
      isGateway: telemetry.gatewayIp ? d.ip === telemetry.gatewayIp : (d.ip.endsWith('.1') || d.ip.endsWith('.254')),
      activeConnections: telemetry.remoteIpConnectionCounts[d.ip] || 0,
    }));
    res.json({
      ...scan,
      devices: enrichedDevices,
      telemetry,
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Network scan failed', message: err.message });
  }
});

app.post('/api/windows/network/block-device', async (req, res) => {
  const { ip, mac } = req.body || {};
  if (!ip) return res.status(400).json({ error: 'ip is required' });
  try {
    const result = await blockNetworkDeviceIp(ip, mac);
    res.json(result);
  } catch (err: any) {
    res.status(400).json({ success: false, error: err.message });
  }
});

app.post('/api/windows/network/unblock-device', async (req, res) => {
  const { ip, mac } = req.body || {};
  if (!ip) return res.status(400).json({ error: 'ip is required' });
  try {
    const result = await unblockNetworkDeviceIp(ip, mac);
    res.json(result);
  } catch (err: any) {
    res.status(400).json({ success: false, error: err.message });
  }
});

app.post('/api/windows/network/trust', (req, res) => {
  const { mac, status, customLabel } = req.body;
  if (!mac || !status) return res.status(400).json({ error: 'mac and status are required' });
  try {
    const updated = setNetworkDeviceTrust(mac, status, customLabel);
    res.json({ success: true, device: updated });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to update device status', message: err.message });
  }
});

// 22. AI Network Device Threat Analysis & Autonomous Posture Update
app.post('/api/ai/analyze-network-device', async (req, res) => {
  const { ip, mac, vendor, hostname } = req.body;
  if (!ip || !mac) return res.status(400).json({ error: 'ip and mac are required' });

  const ai = getAIClient();
  if (!ai) {
    // Offline heuristic analysis
    const isLocalGateway = ip.endsWith('.1') || ip.endsWith('.254');
    const isKnownVendor = vendor && !vendor.includes('Generic');
    return res.json({
      online: false,
      riskLevel: isLocalGateway ? 'safe' : isKnownVendor ? 'safe' : 'warning',
      deviceCategory: isLocalGateway ? 'Local Gateway / Router' : isKnownVendor ? vendor : 'Unverified Host',
      assessment: isLocalGateway
        ? 'Default network gateway inspected via local heuristic baselines.'
        : `Device (${vendor || 'Unknown'}) detected on local subnet. Verify physical ownership.`,
      recommendedAction: isLocalGateway ? 'Verified router gateway' : 'If unrecognized, restrict network sharing in Windows.',
    });
  }

  try {
    const response = await callGeminiWithFallback(ai, process.env.GEMINI_MODEL || 'gemini-2.5-flash', {
      contents: `Analyze this newly discovered local network device connected to the user's Wi-Fi / LAN:
IP: ${ip}
MAC: ${mac}
Hardware Vendor / OUI: ${vendor || 'Unknown'}
Hostname: ${hostname || 'Unknown'}

Evaluate:
1. Is this device typical (e.g. mobile phone, smart TV, PC) or potentially suspicious (rogue packet sniffer, ARP spoofer, unauthorized Wi-Fi leech)?
2. What defensive actions should Windows take (e.g. restrict SMB port 445, keep network profile Public, isolate guest)?
Keep response concise under 2 sentences to save tokens.`,
      config: {
        systemInstruction: `You are AegisShield AI Network Threat Guardian.
Analyze device telemetry, assign riskLevel ("safe", "warning", or "critical"), categorize deviceClass, and supply a crisp 2-sentence assessment and recommended action.`,
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            riskLevel: { type: Type.STRING },
            deviceCategory: { type: Type.STRING },
            assessment: { type: Type.STRING },
            recommendedAction: { type: Type.STRING },
          },
          required: ['riskLevel', 'deviceCategory', 'assessment', 'recommendedAction'],
        },
      },
    });

    const parsed = JSON.parse(response.text || '{}');

    // If device is flagged as critical/warning, dynamically update AegisShield runtime definition store
    if (parsed.riskLevel === 'warning' || parsed.riskLevel === 'critical') {
      const store = loadSavedThreatDefinitions();
      const defenseRule = {
        id: `RULE_NET_GUARD_${Date.now()}`,
        name: `Network.Intruder.${ip.replace(/\./g, '_')}`,
        category: 'dropper' as const,
        severity: 'suspicious' as const,
        riskWeight: 75,
        description: `Autonomous defense rule generated against unrecognized network host ${ip} (${vendor})`,
        mitreAttack: ['T1040', 'T1046'],
        patterns: [ip],
      };
      store.customRules.push(defenseRule);
      saveThreatDefinitions(store);
      registerDynamicSignatures({}, [defenseRule]);
    }

    res.json({
      online: true,
      ...parsed,
    });
  } catch (err: any) {
    console.error('AI Network device analysis failed:', err);
    res.status(500).json({ error: 'AI Device analysis failed', message: err.message });
  }
});

// Enforce Gaming & Low-Spec Priority immediately on server startup
applyProcessPriorityMode(bootConfig.gamingMode !== false);

// Windows Startup & Boot-Time Threat Sweep (Inspects Run keys, Startup folders, and high-risk paths)
setTimeout(async () => {
  try {
    console.log('[AegisShield] Running Windows boot-time startup security sweep...');
    const bootSummary = await runBootSecurityScan();
    console.log(
      `[AegisShield] Boot security scan completed: ${bootSummary.scannedCount} startup objects verified, ${bootSummary.threatsFound} threats detected.`
    );
  } catch (err) {
    console.warn('[AegisShield] Boot scan note:', err);
  }
}, 3500);

// Periodically trim memory working set and enforce zero gaming lag (120s eco cycle; only trims if RSS > 115 MB)
setInterval(async () => {
  try {
    const config = loadAppConfig();
    if (config.autoGameDetection) {
      const session = await detectActiveGamingSession();
      if (session.isGaming) {
        applyProcessPriorityMode(true);
      }
    }
    await trimProcessWorkingSet(false);
  } catch {}
}, 120000);

// Initial in-RAM DNS website verification pass shortly after boot (zero SSD writes)
setTimeout(() => {
  pollBackgroundWebDnsShield().catch(() => {});
}, 8000);

// Background Storage, Quota & Safe Auto-Clean Watchdog: enforces 500 MB quarantine cap, runs safe aged junk clean, and keeps C: drive clean
setTimeout(() => {
  try {
    runBackgroundAutoCleanTick();
  } catch {}
}, 15000);

setInterval(() => {
  try {
    enforceVaultQuota();
    migrateAndCleanCDriveStorage();
    runBackgroundAutoCleanTick();
  } catch {}
}, 10 * 60 * 1000);

// Background Auto-Scan Scheduler Watchdog
setInterval(async () => {
  try {
    const autoScan = getAutoScanConfig();
    if (!autoScan.enabled || !autoScan.nextScan) return;
    const now = new Date();
    const nextDate = new Date(autoScan.nextScan);
    if (now >= nextDate) {
      console.log('[AegisShield] Scheduled Auto-Scan interval reached. Initiating background system sweep...');
      const results = await scanRealWindowsSystem(autoScan.scanType || 'system', 150);
      const threatsFound = results.filter((r) => r.status === 'malicious').length;
      console.log(`[AegisShield] Background Auto-Scan completed: ${results.length} files scanned, ${threatsFound} threats found.`);

      const intervalDays = autoScan.intervalDays || 7;
      const nextScheduled = new Date();
      nextScheduled.setDate(nextScheduled.getDate() + intervalDays);
      saveAutoScanConfig({
        lastScan: now.toISOString(),
        nextScan: nextScheduled.toISOString(),
      });
    }
  } catch (err) {
    console.warn('[AegisShield] Auto-scan watchdog tick error:', err);
  }
}, 60000);

// 22. AegisShield Interstitial Danger Block Page & Bypass Generator (XSS & CSRF Hardened)
function renderAegisBlockedPage(domain: string, category = 'Deceptive Phish & Malware Dropper', riskLevel = '98/100'): string {
  const safeDom = sanitizeSafeDomain(domain) || 'blocked-target.invalid';
  const escDomain = escapeHtml(safeDom);
  const escCategory = escapeHtml(category);
  const escRisk = escapeHtml(riskLevel);
  const unblockToken = createUnblockToken(safeDom);
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>AegisShield Threat Defense — Dangerous Website Blocked</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: #020617;
      color: #f1f5f9;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }
    .card {
      max-width: 620px;
      width: 100%;
      background: #0b1329;
      border: 1px solid #1e293b;
      border-top: 4px solid #ef4444;
      border-radius: 16px;
      padding: 36px 30px;
      box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.75), 0 0 35px rgba(239, 68, 68, 0.18);
      text-align: center;
    }
    .icon-wrap {
      width: 68px;
      height: 68px;
      margin: 0 auto 18px;
      border-radius: 50%;
      background: rgba(239, 68, 68, 0.15);
      border: 2px solid rgba(239, 68, 68, 0.4);
      display: flex;
      align-items: center;
      justify-content: center;
      color: #ef4444;
      box-shadow: 0 0 25px rgba(239, 68, 68, 0.35);
    }
    .badge {
      display: inline-block;
      font-family: monospace;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      padding: 4px 10px;
      border-radius: 9999px;
      background: rgba(239, 68, 68, 0.2);
      color: #fca5a5;
      border: 1px solid rgba(239, 68, 68, 0.4);
      margin-bottom: 12px;
    }
    h1 {
      font-size: 24px;
      font-weight: 800;
      color: #f87171;
      margin-bottom: 8px;
      letter-spacing: -0.02em;
    }
    p.desc {
      font-size: 13px;
      color: #94a3b8;
      line-height: 1.55;
      margin-bottom: 22px;
    }
    .threat-info {
      background: #030712;
      border: 1px solid #1f2937;
      border-radius: 12px;
      padding: 14px 18px;
      text-align: left;
      margin-bottom: 22px;
      font-size: 13px;
    }
    .threat-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 6px 0;
      border-bottom: 1px solid #111827;
    }
    .threat-row:last-child { border-bottom: none; }
    .threat-label { color: #64748b; font-size: 11px; font-weight: 600; text-transform: uppercase; }
    .threat-val { color: #e2e8f0; font-family: monospace; font-size: 12px; font-weight: 700; word-break: break-all; }
    .threat-val.danger { color: #f87171; }
    .btn-safety {
      display: block;
      width: 100%;
      background: #2563eb;
      color: #ffffff;
      text-decoration: none;
      font-weight: 700;
      font-size: 14px;
      padding: 13px 20px;
      border-radius: 10px;
      transition: background 0.15s;
      box-shadow: 0 4px 14px rgba(37, 99, 235, 0.4);
      margin-bottom: 14px;
    }
    .btn-safety:hover { background: #1d4ed8; }
    details {
      text-align: left;
      font-size: 12px;
      color: #64748b;
      margin-top: 14px;
      padding-top: 14px;
      border-top: 1px solid #1e293b;
    }
    summary {
      cursor: pointer;
      color: #94a3b8;
      font-weight: 600;
      user-select: none;
      padding: 4px 0;
    }
    summary:hover { color: #cbd5e1; }
    .bypass-box {
      margin-top: 10px;
      padding: 12px;
      background: rgba(239, 68, 68, 0.08);
      border: 1px solid rgba(239, 68, 68, 0.25);
      border-radius: 8px;
    }
    .bypass-box p {
      color: #fca5a5;
      font-size: 12px;
      margin-bottom: 10px;
      line-height: 1.5;
    }
    .btn-bypass {
      display: inline-block;
      padding: 8px 14px;
      background: #7f1d1d;
      color: #fecaca;
      font-size: 11px;
      font-weight: 700;
      font-family: monospace;
      text-decoration: none;
      border-radius: 6px;
      border: 1px solid #b91c1c;
      transition: background 0.15s;
    }
    .btn-bypass:hover { background: #991b1b; }
    .footer {
      margin-top: 22px;
      font-size: 11px;
      color: #475569;
      font-family: monospace;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="icon-wrap">
      <svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
        <line x1="12" y1="8" x2="12" y2="12"/>
        <line x1="12" y1="16" x2="12.01" y2="16"/>
      </svg>
    </div>
    <span class="badge">AegisShield Web Threat Defense</span>
    <h1>Dangerous Website Blocked</h1>
    <p class="desc">AegisShield Web & Phishing Shield intercepted navigation to this domain because it exhibits verified malicious, phishing, or crypto-drainer attack characteristics.</p>

    <div class="threat-info">
      <div class="threat-row">
        <span class="threat-label">Blocked Domain</span>
        <span class="threat-val danger">${escDomain}</span>
      </div>
      <div class="threat-row">
        <span class="threat-label">Threat Category</span>
        <span class="threat-val">${escCategory}</span>
      </div>
      <div class="threat-row">
        <span class="threat-label">Risk Rating</span>
        <span class="threat-val danger">Critical (${escRisk})</span>
      </div>
      <div class="threat-row">
        <span class="threat-label">Defense Directive</span>
        <span class="threat-val" style="font-family: sans-serif; font-weight: normal; color: #cbd5e1;">Prevent password theft, token logging, and drive-by malware download.</span>
      </div>
    </div>

    <a href="https://www.google.com" class="btn-safety">🛡️ Return to Safety (Recommended)</a>

    <details>
      <summary>Advanced: I understand the risks, proceed anyway</summary>
      <div class="bypass-box">
        <p>⚠️ <strong>Warning:</strong> Proceeding may compromise your accounts, browser cookies, Discord/Steam tokens, or download trojans.</p>
        <a href="/aegis-unblock?domain=${encodeURIComponent(safeDom)}&amp;token=${encodeURIComponent(unblockToken)}" class="btn-bypass">I Accept the Risks &mdash; Unblock & Proceed</a>
      </div>
    </details>
  </div>
  <div class="footer">
    AegisShield Antivirus &bull; Real-Time Zero-Extension Web Armor
  </div>
</body>
</html>`;
}

function renderAegisUnblockedPage(domain: string): string {
  const safeDom = sanitizeSafeDomain(domain);
  const escDomain = escapeHtml(safeDom || 'destination');
  const redirectUrl = safeDom ? `http://${encodeURI(safeDom)}` : '/';
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  ${safeDom ? `<meta http-equiv="refresh" content="3;url=${escapeHtml(redirectUrl)}">` : ''}
  <title>AegisShield — Shield Bypassed</title>
  <style>
    body { background: #020617; color: #f1f5f9; font-family: sans-serif; display: flex; align-items: center; justify-content: center; min-height: 100vh; text-align: center; }
    .card { max-width: 480px; background: #0f172a; border: 1px solid #334155; border-radius: 14px; padding: 32px; }
    h2 { color: #fbbf24; margin-bottom: 12px; }
    p { color: #94a3b8; font-size: 14px; margin-bottom: 18px; line-height: 1.5; }
    a { color: #60a5fa; text-decoration: underline; font-weight: bold; }
  </style>
</head>
<body>
  <div class="card">
    <h2>⚠️ Web Shield Bypassed</h2>
    <p>Domain <strong>${escDomain}</strong> has been unblocked from Windows DNS. Flushing resolver cache...</p>
    <p>Redirecting in 3 seconds... <br><a href="${escapeHtml(redirectUrl)}">Click here if not redirected automatically</a></p>
  </div>
</body>
</html>`;
}

// Interstitial routes on primary express app
app.get('/aegis-blocked', (req, res) => {
  const domain = sanitizeSafeDomain((req.query.domain as string) || req.hostname) || 'blocked-target.invalid';
  const category = String(req.query.category || 'Phishing / Malware Dropper').slice(0, 120);
  res.send(renderAegisBlockedPage(domain, category));
});

app.get('/aegis-unblock', async (req, res) => {
  const domain = sanitizeSafeDomain((req.query.domain as string) || req.hostname);
  const token = String(req.query.token || '');
  if (!domain || !verifyUnblockToken(domain, token)) {
    return res.status(403).send(renderAegisBlockedPage(domain || 'unauthorized-request.invalid', 'Invalid or Expired Unblock Authorization Token'));
  }
  if (domain !== 'localhost' && domain !== '127.0.0.1') {
    try {
      await unblockWindowsDomain(domain);
    } catch {}
  }
  res.send(renderAegisUnblockedPage(domain));
});

// Microsoft Defender Coexistence Status
app.get('/api/windows/defender/status', async (req, res) => {
  try {
    const status = await getMicrosoftDefenderStatus();
    res.json({ success: true, status });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Mutual Trust Sync with Microsoft Defender (adds exclusions + Controlled Folder Access + ASR allowance)
app.post('/api/windows/defender/sync', async (req, res) => {
  try {
    const syncRes = await syncMicrosoftDefenderCoexistence(true);
    res.json(syncRes);
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Smart Junk & Non-Essential Temporary Files Cleaner
app.post('/api/windows/smart-clean', (req, res) => {
  try {
    const cleanRes = runSmartJunkCleanup();
    res.json({ success: true, ...cleanRes });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Autonomous Network-Connected AI Threat Learning Engine
app.post('/api/ai/auto-learn', async (req, res) => {
  try {
    const threats = req.body?.threats || [];
    const learnRes = await autoLearnFromScanResults(threats);
    res.json({ success: true, ...learnRes });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Real-Time System Watchdog & Alerts (Firewall & RAM/Performance)
app.get('/api/windows/health-alerts', async (req, res) => {
  try {
    const status = await getRealTimeSystemAlerts();
    res.json({ success: true, ...status });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Instant Windows Defender Firewall Remediation
app.post('/api/windows/firewall/remediate', async (req, res) => {
  try {
    const result = await remediateWindowsFirewall();
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Configure Elevated Administrator Startup Task (Defender-safe registry startup)
app.post('/api/windows/startup-admin', async (req, res) => {
  try {
    const { enabled } = req.body;
    const result = await registerElevatedStartupTask(Boolean(enabled));
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Real-Time Offline Protection Daemon Status & Controls
app.get('/api/windows/realtime-guard/status', (_req, res) => {
  try {
    res.json({ success: true, status: getRealTimeGuardStatus() });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.post('/api/windows/realtime-guard/config', (req, res) => {
  try {
    const { fileShield, behaviorShield, ransomwareShield, usbShield, clipboardShield } = req.body || {};
    const status = updateRealTimeShieldConfig({
      fileShield,
      behaviorShield,
      ransomwareShield,
      usbShield,
      clipboardShield,
    });
    res.json({ success: true, status });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// ClickFix & Clipboard Hijack Inspection Endpoint
app.post('/api/windows/clipboard/inspect', (req, res) => {
  try {
    const text = typeof req.body?.text === 'string' ? req.body.text : '';
    const result = inspectClipboardPayload(text);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(500).json({ success: false, blocked: false, error: err.message });
  }
});

// In-App Smart Updater (GitHub Releases + SHA-256 Verification)
app.get('/api/app/update/check', async (_req, res) => {
  try {
    const info = await checkForAppUpdate();
    res.json({ success: true, ...info });
  } catch (err: any) {
    res.json({
      success: false,
      currentVersion: getCurrentAppVersion(),
      latestVersion: getCurrentAppVersion(),
      updateAvailable: false,
      error: err.message,
    });
  }
});

app.post('/api/app/update/install', async (_req, res) => {
  try {
    const result = await downloadAndLaunchAppUpdate();
    res.status(result.success ? 200 : 400).json(result);
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// USB & Connected Mobile Phone Offline Bidirectional Shield Endpoints
app.get('/api/windows/usb-devices', async (_req, res) => {
  try {
    const devices = await inspectConnectedUsbAndPhones();
    res.json({ success: true, devices, guard: getRealTimeGuardStatus() });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.post('/api/windows/usb-devices/scan', async (_req, res) => {
  try {
    const devices = await inspectConnectedUsbAndPhones();
    res.json({ success: true, devices, guard: getRealTimeGuardStatus() });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Static frontend serving for production / standalone executable
if (process.env.NODE_ENV !== 'production' && !process.env.ELECTRON_RUN_AS_NODE) {
  const { createServer } = await import('vite');
  const vite = await createServer({
    server: { middlewareMode: true },
    appType: 'spa',
  });
  app.use(vite.middlewares);
} else {
  const getDistPath = () => {
    const candidates = [
      path.resolve(__dirname, 'dist'),
      path.resolve(__dirname, '..', 'dist'),
      path.resolve(process.cwd(), 'dist'),
      path.resolve(process.cwd(), 'resources', 'app', 'dist'),
      path.resolve(process.cwd(), 'resources', 'app.asar.unpacked', 'dist'),
      path.resolve(__dirname, '..', 'resources', 'app', 'dist'),
      path.resolve(__dirname, '..', 'resources', 'app.asar.unpacked', 'dist'),
    ];
    for (const cand of candidates) {
      if (fs.existsSync(cand) && fs.existsSync(path.join(cand, 'index.html'))) {
        return cand;
      }
    }
    return path.resolve(__dirname, 'dist');
  };

  const distDir = getDistPath();
  console.log(`[AegisShield] Serving production frontend from: ${distDir}`);
  app.use(express.static(distDir));
  app.get('*', (req, res) => {
    const indexFile = path.join(distDir, 'index.html');
    if (fs.existsSync(indexFile)) {
      res.sendFile(indexFile);
    } else {
      res.status(404).send('<!DOCTYPE html><html><head><title>AegisShield Starting</title></head><body style="background:#020617;color:#94a3b8;font-family:sans-serif;padding:40px;text-align:center;"><h2>AegisShield Antivirus Initializing...</h2><p>Please wait while the frontend assets load.</p></body></html>');
    }
  });
}

const mainHttpServer = app.listen(port, '127.0.0.1', () => {
  console.log(`AegisShield Antivirus server running strictly on loopback http://127.0.0.1:${port}`);
  try {
    startAutonomousBackgroundRamGuard();
    console.log('[AegisShield] Autonomous Background RAM Guard & Working Set Monitor initialized.');
  } catch (e: any) {
    console.warn('[AegisShield] RAM Guard initialization note:', e.message);
  }
  try {
    startRealTimeOfflineShields();
    console.log('[AegisShield] Real-Time Offline Shields (File, Ransomware Canary, USB, Behavior) armed.');
  } catch (e: any) {
    console.warn('[AegisShield] Real-Time Shields initialization note:', e.message);
  }
  // Only synchronize Defender exclusions silently at startup if elevated as Administrator
  // (avoids non-admin Add-MpPreference calls that can look noisy to Defender)
  isRunningAsAdministrator()
    .then((isAdmin) => {
      if (isAdmin) {
        syncMicrosoftDefenderCoexistence()
          .then((res) => console.log(`[AegisShield] Windows Defender Coexistence: ${res.message}`))
          .catch(() => {});
      }
    })
    .catch(() => {});
});

mainHttpServer.on('error', (err: any) => {
  console.error(`[AegisShield] Loopback server failed on port ${port}:`, err?.message || err);
  process.exit(1);
});

// Start AegisShield Interstitial Warning Page server on port 80 (Standard Windows HTTP DNS redirect)
try {
  const http80Server = http.createServer(async (req, res) => {
    const host = (req.headers.host || '').split(':')[0].toLowerCase();
    const urlObj = new URL(req.url || '/', `http://${host || 'localhost'}`);

    if (urlObj.pathname === '/aegis-unblock') {
      const domainToUnblock = sanitizeSafeDomain(urlObj.searchParams.get('domain') || host);
      const token = urlObj.searchParams.get('token') || '';
      if (!domainToUnblock || !verifyUnblockToken(domainToUnblock, token)) {
        res.writeHead(403, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(renderAegisBlockedPage(domainToUnblock || host, 'Invalid or Expired Unblock Token'));
      }
      if (domainToUnblock !== 'localhost' && domainToUnblock !== '127.0.0.1') {
        try {
          await unblockWindowsDomain(domainToUnblock);
        } catch {}
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(renderAegisUnblockedPage(domainToUnblock));
    }

    // Default: serve the Danger Blocked Interstitial Page
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(renderAegisBlockedPage(host));
  });

  http80Server.listen(80, '127.0.0.1', () => {
    console.log('[AegisShield] Web Threat Interstitial & Block Page Server active on 127.0.0.1:80');
  });

  http80Server.on('error', (err: any) => {
    console.warn('[AegisShield] Port 80 warning interceptor status:', err.message);
  });
} catch (e: any) {
  console.warn('[AegisShield] Port 80 startup note:', e.message);
}
