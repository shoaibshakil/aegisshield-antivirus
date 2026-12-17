/**
 * AegisShield AI Client & Threat Intelligence Integration
 * Connects to server-side Gemini threat analysis, URL safety shield, and live threat definition updates.
 */

import type { ScanResult } from './types.ts';

export interface AIAnalysisResult {
  online: boolean;
  isDangerous: boolean;
  verdict: string;
  riskScore: number;
  threatType: string;
  killAction: 'quarantine' | 'shred' | 'allow';
  explanation: string;
  mitigation: string[];
}

export interface URLCheckResult {
  online: boolean;
  url: string;
  isSafe: boolean;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  category: string;
  reason: string;
  recommendation: string;
}

export interface ThreatFeedData {
  lastUpdated: string;
  signaturesVersion: string;
  definitionsCount: number;
  activeStrains: {
    name: string;
    severity: string;
    target: string;
    mitigation: string;
  }[];
}

export interface AISettings {
  autoKill: boolean;
  tokenOptimized: boolean;
  autoUpdateDefinitions: boolean;
  blockMaliciousSites: boolean;
}

const SETTINGS_KEY = 'aegisshield_ai_settings';

export function loadAISettings(): AISettings {
  try {
    const raw = localStorage.getItem(SETTINGS_KEY);
    if (raw) return JSON.parse(raw);
  } catch (e) {
    console.warn('Could not load AI settings from storage', e);
  }
  return {
    autoKill: true,
    tokenOptimized: true,
    autoUpdateDefinitions: true,
    blockMaliciousSites: true,
  };
}

export function saveAISettings(settings: AISettings) {
  try {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
  } catch (e) {
    console.warn('Could not save AI settings', e);
  }
}

let cachedAIStatus: { online: boolean; model: string; engineVersion: string } | null = null;
let cachedAIConfig: AIKeyConfig | null = null;

/**
 * Checks AI service status from server with boot-time retry resiliency
 */
export async function getAIStatus(retries = 5, delayMs = 300): Promise<{ online: boolean; model: string; engineVersion: string }> {
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch('/api/ai/status');
      if (res.ok) {
        const data = await res.json();
        cachedAIStatus = data;
        return data;
      }
    } catch {
      // Backend may still be binding to port 3000 during initial PC startup
    }
    if (attempt < retries) {
      await new Promise((r) => setTimeout(r, delayMs));
    }
  }

  if (cachedAIStatus) return cachedAIStatus;
  return { online: false, model: 'gemini-2.5-flash', engineVersion: 'Offline Heuristics' };
}

/**
 * Calls token-tuned Gemini threat analysis on a scanned binary or script
 */
export async function analyzeWithGemini(scanResult: ScanResult): Promise<AIAnalysisResult> {
  let sampleSnippet = '';
  if (scanResult.fileObj && scanResult.fileObj.size < 50000) {
    try {
      sampleSnippet = await scanResult.fileObj.text();
    } catch {
      // Binary file text preview
    }
  }

  const payload = {
    name: scanResult.name,
    size: scanResult.size,
    entropy: scanResult.entropy,
    isPE: scanResult.details.isPE,
    peDetails: scanResult.details.peInfo,
    suspiciousAPIs: scanResult.details.suspiciousAPIs,
    matchedRules: scanResult.details.matchedRules,
    sampleSnippet: sampleSnippet.substring(0, 400),
  };

  const res = await fetch('/api/ai/analyze-binary', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });

  if (!res.ok) {
    throw new Error(`AI analysis endpoint returned status ${res.status}`);
  }

  return await res.json();
}

/**
 * Checks a URL for phishing and malware threats
 */
export async function inspectUrlSecurity(url: string): Promise<URLCheckResult> {
  const res = await fetch('/api/ai/check-url', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url }),
  });

  if (!res.ok) {
    throw new Error(`URL inspection endpoint returned status ${res.status}`);
  }

  return await res.json();
}

/**
 * Fetches the latest live zero-day threat intelligence feed
 */
export async function fetchThreatFeed(): Promise<ThreatFeedData> {
  const res = await fetch('/api/ai/threat-feed');
  if (!res.ok) {
    throw new Error('Failed to fetch threat feed');
  }
  return await res.json();
}

export interface AIKeyConfig {
  hasKey: boolean;
  maskedKey: string;
  model: string;
  autoUpdateDefinitions: boolean;
  lastUpdated: string | null;
}

/**
 * Retrieves AI Key status & configuration from the server with boot-time retry logic.
 * Ensures the API key never appears missing on PC restart while the server initializes.
 */
export async function getAIConfig(retries = 6, delayMs = 350): Promise<AIKeyConfig> {
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch('/api/ai/config');
      if (res.ok) {
        const data: AIKeyConfig = await res.json();
        cachedAIConfig = data;
        return data;
      }
    } catch {
      // Backend is still initializing during Windows boot
    }
    if (attempt < retries) {
      await new Promise((r) => setTimeout(r, delayMs));
    }
  }

  if (cachedAIConfig) return cachedAIConfig;

  return {
    hasKey: false,
    maskedKey: '',
    model: 'gemini-2.5-flash',
    autoUpdateDefinitions: true,
    lastUpdated: null,
  };
}

/**
 * Saves and verifies a Google Gemini API Key live
 */
export async function setAIKey(
  apiKey: string,
  model = 'gemini-2.5-flash'
): Promise<{ success: boolean; message: string; model?: string }> {
  const res = await fetch('/api/ai/set-key', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ apiKey, model }),
  });
  const data = await res.json();
  if (!res.ok || !data.success) {
    throw new Error(data.error || 'Failed to verify Gemini API Key');
  }

  cachedAIConfig = null;
  cachedAIStatus = null;
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent('aegis-ai-config-updated'));
  }

  return data;
}

/**
 * Deletes the configured Gemini API Key and resets to local offline heuristics
 */
export async function removeAIKey(): Promise<{ success: boolean; message: string }> {
  const res = await fetch('/api/ai/remove-key', {
    method: 'POST',
  });
  const data = await res.json();

  cachedAIConfig = null;
  cachedAIStatus = null;
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent('aegis-ai-config-updated'));
  }

  return data;
}

export interface SelfUpdateResult {
  online: boolean;
  success: boolean;
  mode: string;
  message: string;
  definitionsCount: number;
  signaturesVersion: string;
  lastUpdated: string;
  activeStrains: any[];
}

/**
 * Triggers autonomous threat intelligence self-updating & engine self-improvement
 */
export async function triggerSelfUpdate(): Promise<SelfUpdateResult> {
  const res = await fetch('/api/ai/self-update', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.message || 'AI self-update failed');
  }
  return await res.json();
}
