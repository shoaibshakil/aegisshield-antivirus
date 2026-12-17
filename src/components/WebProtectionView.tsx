import React, { useState, useEffect } from 'react';
import {
  Globe,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  ExternalLink,
  ArrowRight,
  Sparkles,
  CheckCircle2,
  Lock,
  Trash2,
  Plus,
  Compass,
  Laptop,
  Check,
} from 'lucide-react';
import { inspectUrlSecurity, type URLCheckResult } from '../engine/aiShield.ts';
import {
  listBlockedDomains,
  blockWindowsDomain,
  unblockWindowsDomain,
  syncAegisThreatDomains,
  fetchRealTimeGuardStatus,
  verifyLiveDnsWebDomains,
  type BlockedDomainRecord,
  type RealTimeGuardStatus,
} from '../engine/windowsApi.ts';

const SAMPLE_URLS = [
  {
    label: 'Typosquatting Windows Login Phish',
    url: 'https://login.micros0ft-security-update.com/verify-credentials',
    type: 'Deceptive Phish',
  },
  {
    label: 'Discord / Steam Token Grabber',
    url: 'https://discord-nitro-gift-claim2026.xyz/steam-free-promo',
    type: 'Malware Dropper',
  },
  {
    label: 'Fake Banking Security Verification',
    url: 'https://paypal-account-unusual-activity-confirm.net/login',
    type: 'Credential Harvester',
  },
  {
    label: 'Legitimate Safe Website',
    url: 'https://github.com/microsoft/terminal',
    type: 'Safe Domain',
  },
];

export const WebProtectionView: React.FC = () => {
  const [urlInput, setUrlInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<URLCheckResult | null>(null);
  const [guardEnabled, setGuardEnabled] = useState(true);

  // System-wide Blocked Domains State
  const [blockedDomains, setBlockedDomains] = useState<BlockedDomainRecord[]>([]);
  const [newBlockInput, setNewBlockInput] = useState('');
  const [blockingDomain, setBlockingDomain] = useState(false);
  const [blockToast, setBlockToast] = useState<string | null>(null);
  const [liveWebGuard, setLiveWebGuard] = useState<RealTimeGuardStatus | null>(null);
  const [verifyingDns, setVerifyingDns] = useState(false);

  const loadBlockedList = async () => {
    try {
      const [list, guard] = await Promise.all([
        listBlockedDomains(),
        fetchRealTimeGuardStatus(),
      ]);
      setBlockedDomains(list);
      if (guard) setLiveWebGuard(guard);
    } catch {}
  };

  useEffect(() => {
    loadBlockedList();
    const timer = setInterval(() => {
      fetchRealTimeGuardStatus().then((g) => { if (g) setLiveWebGuard(g); }).catch(() => {});
    }, 10000);
    return () => clearInterval(timer);
  }, []);

  const handleVerifyLiveDnsNow = async () => {
    setVerifyingDns(true);
    try {
      const res = await verifyLiveDnsWebDomains();
      if (res.status) setLiveWebGuard(res.status);
      setBlockToast(`Background DNS Verification checked ${res.checked} newly resolved domains (${res.blocked} blocked).`);
      setTimeout(() => setBlockToast(null), 5000);
    } catch (err: any) {
      setBlockToast(err.message || 'DNS verification check failed');
    } finally {
      setVerifyingDns(false);
    }
  };

  const handleBlockDomain = async (domainToBlock: string, category?: string) => {
    if (!domainToBlock.trim()) return;
    setBlockingDomain(true);
    setBlockToast(null);
    try {
      const res = await blockWindowsDomain(domainToBlock.trim(), category);
      setBlockToast(res.message);
      setNewBlockInput('');
      await loadBlockedList();
    } catch (err: any) {
      setBlockToast(err.message || 'Failed to block domain');
    } finally {
      setBlockingDomain(false);
      setTimeout(() => setBlockToast(null), 5000);
    }
  };

  const [syncingThreats, setSyncingThreats] = useState(false);

  const handleSyncThreats = async () => {
    setSyncingThreats(true);
    try {
      const res = await syncAegisThreatDomains();
      setBlockToast(res.message);
      await loadBlockedList();
    } catch (err: any) {
      setBlockToast(err.message || 'Failed to sync threat domains');
    } finally {
      setSyncingThreats(false);
      setTimeout(() => setBlockToast(null), 6000);
    }
  };

  const handleUnblockDomain = async (domain: string) => {
    try {
      await unblockWindowsDomain(domain);
      setBlockToast(`Domain [${domain}] unblocked.`);
      await loadBlockedList();
      setTimeout(() => setBlockToast(null), 3500);
    } catch (err: any) {
      console.error('Failed to unblock domain:', err);
    }
  };

  const handleCheckUrl = async (urlToCheck?: string) => {
    const target = (urlToCheck || urlInput).trim();
    if (!target) return;
    setLoading(true);
    setResult(null);

    try {
      const data = await inspectUrlSecurity(target);
      setResult(data);
    } catch (err) {
      console.error('URL check failed', err);
      // Fallback
      setResult({
        online: false,
        url: target,
        isSafe: false,
        riskLevel: 'high',
        category: 'Suspicious.WebSafetyCheck',
        reason: 'Network verification could not complete. Proceed with extreme caution.',
        recommendation: 'Do not enter passwords or download binaries from this domain.',
      });
    } finally {
      setLoading(false);
    }
  };

  const handleSelectSample = (sampleUrl: string) => {
    setUrlInput(sampleUrl);
    handleCheckUrl(sampleUrl);
  };

  return (
    <div className="space-y-3.5">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-2.5 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-bold text-slate-100">Web & Phishing Shield</h2>
            <span className="text-[10px] font-mono text-blue-400 font-semibold">[Real-Time AI URL Guard]</span>
          </div>
          <p className="text-[11px] text-slate-400 mt-0.5 max-w-2xl">
            Stops dangerous websites, typosquatted login portals, and drive-by malware download links before they execute on Windows.
          </p>
        </div>

        {/* Protection Status Switch */}
        <div className="flex items-center gap-3 bg-slate-900 border border-slate-800 px-3.5 py-1.5 rounded-lg self-start sm:self-auto">
          <div className={`w-2 h-2 rounded-full ${guardEnabled ? 'bg-emerald-400 animate-pulse' : 'bg-slate-500'}`} />
          <span className="text-xs font-semibold text-slate-200">
            {guardEnabled ? 'Web Shield Active' : 'Web Shield Disabled'}
          </span>
          <button
            onClick={() => setGuardEnabled(!guardEnabled)}
            className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded transition-colors ${
              guardEnabled ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-800/60' : 'bg-slate-800 text-slate-400'
            }`}
          >
            {guardEnabled ? 'ON' : 'OFF'}
          </button>
        </div>
      </div>

      {/* URL Input Bar */}
      <div className="p-3 bg-slate-950/70 border border-slate-800 rounded-lg space-y-2">
        <label className="text-[11px] font-bold uppercase tracking-wider text-slate-300 block font-mono">
          Enter Website URL or Domain to Verify
        </label>

        <div className="flex flex-col sm:flex-row gap-2">
          <div className="relative flex-1">
            <Globe className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleCheckUrl()}
              placeholder="e.g., https://login.micros0ft-security-update.com/verify"
              className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-blue-500 font-mono"
            />
          </div>

          <button
            onClick={() => handleCheckUrl()}
            disabled={loading || !urlInput.trim()}
            className="flex items-center justify-center gap-1.5 px-4 py-1.5 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg transition-colors shadow-sm shrink-0 font-sans"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>{loading ? 'AI Inspecting…' : 'Inspect Safety'}</span>
          </button>
        </div>

        {/* Quick Sample Chips */}
        <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
          <span className="text-[10px] text-slate-400 font-mono shrink-0">Test Samples:</span>
          {SAMPLE_URLS.map((sample, idx) => (
            <button
              key={idx}
              onClick={() => handleSelectSample(sample.url)}
              className="text-[10px] px-2 py-0.5 bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 rounded transition-colors text-left flex items-center gap-1 font-mono"
            >
              <span className="text-blue-400">{sample.type}:</span>
              <span className="truncate max-w-[160px] text-slate-400">{sample.label}</span>
            </button>
          ))}
        </div>
      </div>

      {/* Result Display */}
      {result && (
        <div
          className={`p-6 rounded-xl border animate-in fade-in duration-150 ${
            result.isSafe
              ? 'bg-emerald-950/20 border-emerald-800/40'
              : 'bg-red-950/25 border-red-800/50'
          }`}
        >
          <div className="flex items-start gap-4">
            <div
              className={`w-12 h-12 rounded-xl flex items-center justify-center shrink-0 ${
                result.isSafe
                  ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                  : 'bg-red-500/20 text-red-400 border border-red-500/30'
              }`}
            >
              {result.isSafe ? (
                <ShieldCheck className="w-6 h-6" />
              ) : (
                <ShieldAlert className="w-6 h-6" />
              )}
            </div>

            <div className="space-y-3 flex-1">
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="text-base font-bold text-slate-100">
                    {result.isSafe ? 'Website Verified Safe' : 'DANGEROUS WEBSITE BLOCKED'}
                  </h3>
                  <span
                    className={`text-[11px] font-mono font-bold uppercase px-2 py-0.5 rounded ${
                      result.isSafe
                        ? 'bg-emerald-900/60 text-emerald-300'
                        : 'bg-red-900/60 text-red-300'
                    }`}
                  >
                    Risk Level: {result.riskLevel}
                  </span>
                </div>
                <p className="text-xs font-mono text-slate-400 mt-0.5 break-all">
                  {result.url}
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs bg-slate-950/60 p-3.5 rounded-lg border border-slate-800/80">
                <div>
                  <span className="text-[10px] text-slate-400 uppercase tracking-wider block font-mono">
                    Threat Category
                  </span>
                  <span className="font-semibold text-slate-200 mt-0.5 block">
                    {result.category}
                  </span>
                </div>
                <div>
                  <span className="text-[10px] text-slate-400 uppercase tracking-wider block font-mono">
                    Action Advice
                  </span>
                  <span
                    className={`font-semibold mt-0.5 block ${
                      result.isSafe ? 'text-emerald-400' : 'text-red-400'
                    }`}
                  >
                    {result.recommendation}
                  </span>
                </div>
              </div>

              <div>
                <span className="text-[11px] text-slate-400 uppercase tracking-wider block font-mono mb-1">
                  AI Security Assessment
                </span>
                <p className="text-xs text-slate-300 leading-relaxed bg-slate-950/40 p-3 rounded border border-slate-800/50">
                  {result.reason}
                </p>
              </div>

              {!result.isSafe && (
                <div className="pt-2 flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-t border-slate-800">
                  <span className="text-[11px] text-slate-400">
                    Defend your system against this malicious domain:
                  </span>
                  <div className="flex items-center gap-2">
                    <a
                      href={`http://127.0.0.1:3000/aegis-blocked?domain=${encodeURIComponent(result.url.replace(/^https?:\/\//i, '').split('/')[0])}&category=${encodeURIComponent(result.category)}`}
                      target="_blank"
                      rel="noreferrer"
                      className="flex items-center justify-center gap-1.5 px-3 py-1.5 bg-slate-900 hover:bg-slate-800 text-red-300 border border-red-800/50 rounded-lg text-xs font-semibold transition-colors"
                      title="Preview how AegisShield intercepts and shows danger page in browser"
                    >
                      <ExternalLink className="w-3.5 h-3.5" />
                      <span>Preview Block Page</span>
                    </a>
                    <button
                      onClick={() => handleBlockDomain(result.url, result.category)}
                      disabled={blockingDomain}
                      className="flex items-center justify-center gap-1.5 px-3.5 py-1.5 bg-red-600 hover:bg-red-500 text-white rounded-lg text-xs font-semibold shadow-sm transition-colors self-start sm:self-auto shrink-0"
                    >
                      <Lock className="w-3.5 h-3.5" />
                      <span>{blockingDomain ? 'Writing Windows Block...' : 'Block Domain on All Windows Browsers'}</span>
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {blockToast && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-800/50 rounded-lg text-emerald-300 text-xs flex items-center gap-2 animate-in fade-in">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{blockToast}</span>
        </div>
      )}

      {/* Hero Feature 1: Passive Background Website & DNS Verifier + Zero-Extension Sinkhole */}
      <div className="p-4 bg-slate-950/80 border border-cyan-900/40 rounded-xl space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2 border-b border-slate-800/80">
          <div>
            <h3 className="text-xs font-bold text-slate-100 flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-cyan-400" />
              <span>Background Website &amp; DNS Resolver Verifier</span>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-950/90 text-emerald-300 border border-emerald-700/50">
                In-RAM · Zero Disk Reads
              </span>
            </h3>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Passively verifies domains resolved by Windows DNS in RAM every 30s and auto-blocks phishing or malicious links across all browsers without touching SSD browser history files.
            </p>
          </div>
          <button
            onClick={handleVerifyLiveDnsNow}
            disabled={verifyingDns}
            className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded-lg text-xs font-semibold shrink-0 self-start sm:self-auto"
          >
            {verifyingDns ? 'Verifying DNS…' : 'Verify Visited Sites Now'}
          </button>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 font-mono text-xs">
          <div className="p-2.5 bg-slate-900/70 rounded-lg border border-slate-800/70">
            <span className="text-[10px] text-slate-400 block">Domains Verified (Session)</span>
            <span className="text-cyan-300 font-bold">{liveWebGuard?.webUrlsVerifiedCount || 0} Sites</span>
          </div>
          <div className="p-2.5 bg-slate-900/70 rounded-lg border border-slate-800/70">
            <span className="text-[10px] text-slate-400 block">Auto-Sinkholed Threats</span>
            <span className="text-red-400 font-bold">{liveWebGuard?.webThreatsBlockedCount || 0} Blocked</span>
          </div>
          <div className="p-2.5 bg-slate-900/70 rounded-lg border border-slate-800/70 col-span-2 sm:col-span-1">
            <span className="text-[10px] text-slate-400 block">Storage Wear Protection</span>
            <span className="text-emerald-400 font-bold">
              {liveWebGuard?.storageMediaType || 'SSD/NVMe'} · Zero History I/O
            </span>
          </div>
        </div>

        {liveWebGuard?.recentWebVerifications && liveWebGuard.recentWebVerifications.length > 0 && (
          <div className="space-y-1 max-h-36 overflow-y-auto pr-1">
            {liveWebGuard.recentWebVerifications.slice(0, 6).map((item, idx) => (
              <div
                key={`${item.domain}-${idx}`}
                className="flex items-center justify-between text-[11px] font-mono bg-slate-900/60 border border-slate-800/70 px-2.5 py-1 rounded"
              >
                <span className="text-slate-200 truncate max-w-[60%]">{item.domain}</span>
                <span className={item.isSafe ? 'text-emerald-400 font-semibold' : 'text-red-400 font-bold'}>
                  {item.isSafe ? `SAFE (${item.category})` : `BLOCKED (${item.riskScore}/100)`}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Hero Feature 1b: AegisShield Zero-Extension System-Wide Web Protection */}
      <div className="p-5 bg-gradient-to-r from-blue-950/50 via-slate-900 to-indigo-950/40 border border-blue-900/50 rounded-xl space-y-4 shadow-lg">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-emerald-600/20 border border-emerald-500/30 flex items-center justify-center text-emerald-400 shrink-0">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <span>AegisShield Zero-Extension Web Protection</span>
                <span className="text-[10px] bg-emerald-950/90 text-emerald-300 border border-emerald-700/60 font-mono px-2 py-0.5 rounded font-bold">
                  Zero Extensions Needed
                </span>
              </h3>
              <p className="text-xs text-slate-300 mt-0.5">
                Automatically blocks dangerous phishing sites, ransomware C2s, and crypto-drainers across <strong className="text-slate-100">Chrome, Edge, Firefox, Brave, Opera, Tor, Discord, gaming launchers</strong>, and native apps via Windows OS DNS Sinkhole!
              </p>
            </div>
          </div>

          <button
            onClick={handleSyncThreats}
            disabled={syncingThreats}
            className="flex items-center gap-1.5 px-3.5 py-1.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-lg text-xs font-semibold shadow-sm transition-colors shrink-0 self-start sm:self-auto"
          >
            <Sparkles className={`w-3.5 h-3.5 ${syncingThreats ? 'animate-spin' : ''}`} />
            <span>{syncingThreats ? 'Syncing OS Hosts...' : 'Sync Threat Domains to Windows'}</span>
          </button>
        </div>

        {/* Add Block Rule Bar */}
        <div className="flex flex-col sm:flex-row gap-2">
          <input
            type="text"
            value={newBlockInput}
            onChange={(e) => setNewBlockInput(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleBlockDomain(newBlockInput)}
            placeholder="Enter custom domain to block on all Windows browsers (e.g. evil-tracker.top, phishing-bank.xyz)"
            className="flex-1 bg-slate-900 border border-slate-800 rounded-lg px-3.5 py-2 text-xs text-slate-100 placeholder:text-slate-500 font-mono focus:outline-none focus:border-blue-500"
          />
          <button
            onClick={() => handleBlockDomain(newBlockInput)}
            disabled={blockingDomain || !newBlockInput.trim()}
            className="flex items-center justify-center gap-1.5 px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-semibold disabled:opacity-50 transition-colors shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Block Domain System-Wide</span>
          </button>
        </div>

        {/* Blocked Domains List */}
        <div className="border border-slate-800 rounded-lg overflow-hidden bg-slate-950/40">
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead className="bg-slate-900/60 text-slate-400 border-b border-slate-800 text-[11px] uppercase tracking-wider">
                <tr>
                  <th className="px-3.5 py-2.5">Blocked Domain</th>
                  <th className="px-3.5 py-2.5">Threat Category</th>
                  <th className="px-3.5 py-2.5">Protection Mode</th>
                  <th className="px-3.5 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-300">
                {blockedDomains.map((item, idx) => (
                  <tr key={idx} className="hover:bg-slate-900/40 transition-colors">
                    <td className="px-3.5 py-2.5 font-bold text-red-300">
                      {item.domain}
                    </td>
                    <td className="px-3.5 py-2.5 text-slate-400">
                      {item.threatCategory}
                    </td>
                    <td className="px-3.5 py-2.5 text-emerald-400 font-mono text-[11px]">
                      127.0.0.1 (Aegis Interstitial Warning)
                    </td>
                    <td className="px-3.5 py-2.5 text-right">
                      <div className="flex items-center justify-end gap-1.5">
                        <a
                          href={`http://127.0.0.1:3000/aegis-blocked?domain=${encodeURIComponent(item.domain)}&category=${encodeURIComponent(item.threatCategory || 'Phishing / Malware Dropper')}`}
                          target="_blank"
                          rel="noreferrer"
                          className="flex items-center gap-1 text-[11px] font-sans text-blue-400 hover:text-blue-300 px-2 py-0.5 bg-blue-950/40 border border-blue-800/40 rounded transition-colors"
                          title="Preview Dangerous Website Warning Page in Browser"
                        >
                          <ExternalLink className="w-3 h-3" />
                          <span>Preview Block Page</span>
                        </a>
                        <button
                          onClick={() => handleUnblockDomain(item.domain)}
                          className="text-xs text-slate-400 hover:text-red-400 p-1 hover:bg-slate-800 rounded transition-colors"
                          title="Unblock domain"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Feature 2: Optional Browser-Level Companion Overlay */}
      <div className="p-4 bg-slate-950/60 border border-slate-800/80 rounded-xl space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Compass className="w-4 h-4 text-blue-400" />
            <h4 className="text-xs font-bold text-slate-200">
              Optional Browser Companion Overlay (Chrome, Edge, Brave)
            </h4>
          </div>
          <span className="text-[10px] font-mono text-slate-400">
            Path: browser-extension/
          </span>
        </div>
        <p className="text-[11px] text-slate-400">
          Provides visual red warning banners inside your browser tab when navigating. (Remember: Windows OS Sinkhole already blocks threats without needing this extension!).
        </p>
      </div>

      {/* Safety Rules & Zero-Day Phishing Advice */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2">
        <div className="p-4 bg-slate-950/50 border border-slate-800 rounded-xl space-y-1.5">
          <span className="text-xs font-bold text-slate-200 flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-blue-400" />
            <span>Typosquatting Shield</span>
          </span>
          <p className="text-xs text-slate-400">
            Detects subtle character replacements (e.g., zeros for &apos;o&apos;s or Cyrillic characters) designed to clone official portals.
          </p>
        </div>

        <div className="p-4 bg-slate-950/50 border border-slate-800 rounded-xl space-y-1.5">
          <span className="text-xs font-bold text-slate-200 flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-blue-400" />
            <span>Drive-by Download Blocker</span>
          </span>
          <p className="text-xs text-slate-400">
            Identifies domains hosting hidden `.scr`, `.exe`, or `.iso` containers masquerading as updates or invoice attachments.
          </p>
        </div>

        <div className="p-4 bg-slate-950/50 border border-slate-800 rounded-xl space-y-1.5">
          <span className="text-xs font-bold text-slate-200 flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-blue-400" />
            <span>OAuth & Session Protection</span>
          </span>
          <p className="text-xs text-slate-400">
            Warns against deceptive reverse-proxy phishing kits that attempt to intercept 2-factor authentication codes and cookies.
          </p>
        </div>
      </div>
    </div>
  );
};
