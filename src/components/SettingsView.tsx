import React, { useState, useEffect } from 'react';
import {
  Sliders,
  Shield,
  Zap,
  Lock,
  Trash2,
  Download,
  Leaf,
  CheckCircle2,
  HardDrive,
  RefreshCw,
  Cpu,
  Key,
  Eye,
  EyeOff,
  ExternalLink,
  Sparkles,
  AlertCircle,
  Gamepad2,
  Clock,
  FolderMinus,
  FolderPlus,
  Calendar,
} from 'lucide-react';
import type { ScanEngineOptions, ShieldStatus } from '../engine/types.ts';
import {
  type AISettings,
  getAIConfig,
  setAIKey,
  removeAIKey,
  type AIKeyConfig,
} from '../engine/aiShield.ts';
import {
  getAutoScanConfig,
  saveAutoScanConfig,
  getExcludedFolders,
  removeExcludedFolder,
  checkForAppUpdate,
  installVerifiedAppUpdate,
  type AutoScanConfigData,
  type AppUpdateCheckResult,
} from '../engine/windowsApi.ts';

interface SettingsViewProps {
  options: ScanEngineOptions;
  onOptionsChange: (options: ScanEngineOptions) => void;
  shields: ShieldStatus;
  onShieldsChange: (shields: ShieldStatus) => void;
  aiSettings: AISettings;
  onAISettingsChange: (aiSettings: AISettings) => void;
  quarantineCount: number;
  onClearQuarantine: () => void;
  onClearScanLogs: () => void;
  onOpenAutoScanScheduler?: () => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  options,
  onOptionsChange,
  shields,
  onShieldsChange,
  aiSettings,
  onAISettingsChange,
  quarantineCount,
  onClearQuarantine,
  onClearScanLogs,
  onOpenAutoScanScheduler,
}) => {
  const [saveToast, setSaveToast] = React.useState(false);
  const [aiConfig, setAiConfig] = useState<AIKeyConfig | null>(null);
  const [apiKeyInput, setApiKeyInput] = useState('');
  const [selectedModel, setSelectedModel] = useState('gemini-2.5-flash');
  const [showKey, setShowKey] = useState(false);
  const [savingKey, setSavingKey] = useState(false);
  const [keyFeedback, setKeyFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);
  const [resourceMetrics, setResourceMetrics] = useState<any>(null);
  const [gamingMode, setGamingMode] = useState(true);
  const [startWithWindows, setStartWithWindows] = useState(true);
  const [runInBackground, setRunInBackground] = useState(true);
  const [startAsAdmin, setStartAsAdmin] = useState(false);
  const [autoRamOpt, setAutoRamOpt] = useState(true);
  const [autoCleanJunk, setAutoCleanJunk] = useState(true);
  const [trimmingMemory, setTrimmingMemory] = useState(false);
  const [autoScanConfig, setAutoScanConfig] = useState<AutoScanConfigData | null>(null);
  const [exclusions, setExclusions] = useState<string[]>([]);
  const [updateInfo, setUpdateInfo] = useState<AppUpdateCheckResult | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [updateMessage, setUpdateMessage] = useState<{ type: 'success' | 'error' | 'info'; text: string } | null>(null);

  const handleCheckForUpdates = async () => {
    setCheckingUpdate(true);
    setUpdateMessage(null);
    try {
      const info = await checkForAppUpdate();
      setUpdateInfo(info);
      if (!info.success) {
        setUpdateMessage({ type: 'error', text: info.error || 'Could not reach GitHub Releases.' });
      } else if (info.updateAvailable) {
        setUpdateMessage({
          type: 'info',
          text: `New beta build v${info.latestVersion} is ready (${info.installerSizeMb || 133} MB). Click Download & Upgrade to install into your existing folder.`,
        });
      } else {
        setUpdateMessage({ type: 'success', text: `You are running the latest version (v${info.currentVersion}).` });
      }
    } catch (err: any) {
      setUpdateMessage({ type: 'error', text: err?.message || 'Update check failed.' });
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleDownloadAndInstallUpdate = async () => {
    setInstallingUpdate(true);
    setUpdateMessage({ type: 'info', text: 'Downloading & verifying SHA-256 checksum from GitHub Releases...' });
    try {
      const res = await installVerifiedAppUpdate();
      setUpdateMessage({
        type: res.success ? 'success' : 'error',
        text: res.message,
      });
    } catch (err: any) {
      setUpdateMessage({ type: 'error', text: err?.message || 'Update download failed.' });
    } finally {
      setInstallingUpdate(false);
    }
  };

  const fetchMetrics = async () => {
    try {
      const res = await fetch('/api/windows/resource-metrics');
      if (res.ok) {
        const data = await res.json();
        setResourceMetrics(data);
        if (data.gamingMode !== undefined) setGamingMode(data.gamingMode);
      }
    } catch {}
  };

  const fetchStartup = async () => {
    try {
      const res = await fetch('/api/windows/startup-settings');
      if (res.ok) {
        const data = await res.json();
        if (data.enabled !== undefined) setStartWithWindows(data.enabled);
        if (data.runInBackground !== undefined) setRunInBackground(data.runInBackground);
        if (data.startAsAdmin !== undefined) setStartAsAdmin(data.startAsAdmin);
        if (data.autoRamOptimization !== undefined) setAutoRamOpt(Boolean(data.autoRamOptimization));
        if (data.autoCleanJunk !== undefined) setAutoCleanJunk(Boolean(data.autoCleanJunk));
      }
    } catch {}
  };

  const fetchAutoScanAndExclusions = async () => {
    try {
      const [cfg, excl] = await Promise.all([
        getAutoScanConfig(),
        getExcludedFolders(),
      ]);
      setAutoScanConfig(cfg);
      setExclusions(excl);
    } catch {}
  };

  useEffect(() => {
    let isMounted = true;
    const syncKey = async () => {
      const cfg = await getAIConfig();
      if (isMounted) {
        setAiConfig(cfg);
        if (cfg.model) setSelectedModel(cfg.model);
      }
    };

    syncKey();

    const onKeyUpdated = () => {
      syncKey();
    };
    window.addEventListener('aegis-ai-config-updated', onKeyUpdated);

    // Boot-time fast synchronization
    const fastPoll = setInterval(() => {
      getAIConfig(0).then((cfg) => {
        if (isMounted && cfg.hasKey) {
          setAiConfig(cfg);
          if (cfg.model) setSelectedModel(cfg.model);
          clearInterval(fastPoll);
        }
      });
    }, 1500);

    const stopPoll = setTimeout(() => clearInterval(fastPoll), 10000);

    fetchMetrics();
    fetchStartup();
    fetchAutoScanAndExclusions();
    const interval = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      fetchMetrics();
    }, 10000);

    return () => {
      isMounted = false;
      window.removeEventListener('aegis-ai-config-updated', onKeyUpdated);
      clearInterval(fastPoll);
      clearTimeout(stopPoll);
      clearInterval(interval);
    };
  }, []);

  const handleToggleAutoScan = async () => {
    if (!autoScanConfig) return;
    const nextEnabled = !autoScanConfig.enabled;
    try {
      const updated = await saveAutoScanConfig({ enabled: nextEnabled });
      setAutoScanConfig(updated);
      window.dispatchEvent(new Event('aegis-auto-scan-updated'));
      showSaved();
    } catch {}
  };

  const handleRemoveExclusion = async (targetPath: string) => {
    try {
      const updated = await removeExcludedFolder(targetPath);
      setExclusions(updated);
      showSaved();
    } catch {}
  };

  const handleToggleGamingMode = async () => {
    const next = !gamingMode;
    setGamingMode(next);
    try {
      await fetch('/api/windows/gaming-mode', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: next, autoDetect: true }),
      });
      fetchMetrics();
      showSaved();
    } catch {}
  };

  const handleTrimMemory = async () => {
    setTrimmingMemory(true);
    try {
      await fetch('/api/windows/trim-memory', { method: 'POST' });
      await fetchMetrics();
      showSaved();
    } finally {
      setTrimmingMemory(false);
    }
  };

  const handleToggleStartup = async () => {
    const next = !startWithWindows;
    setStartWithWindows(next);
    try {
      await fetch('/api/windows/startup-settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: next }),
      });
      showSaved();
    } catch {}
  };

  const handleToggleStartAsAdmin = async () => {
    const next = !startAsAdmin;
    setStartAsAdmin(next);
    try {
      await fetch('/api/windows/startup-settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ startAsAdmin: next }),
      });
      showSaved();
    } catch {}
  };

  const handleToggleRunInBackground = async () => {
    const next = !runInBackground;
    setRunInBackground(next);
    try {
      await fetch('/api/windows/startup-settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ runInBackground: next }),
      });
      showSaved();
    } catch {}
  };

  const handleToggleAutoRamOpt = async () => {
    const next = !autoRamOpt;
    setAutoRamOpt(next);
    try {
      await fetch('/api/windows/auto-ram-opt', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: next }),
      });
      window.dispatchEvent(new Event('aegis-app-config-updated'));
      showSaved();
    } catch {}
  };

  const handleToggleAutoCleanJunk = async () => {
    const next = !autoCleanJunk;
    setAutoCleanJunk(next);
    try {
      await fetch('/api/windows/auto-clean-junk', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: next }),
      });
      window.dispatchEvent(new Event('aegis-app-config-updated'));
      showSaved();
    } catch {}
  };

  const handleSaveApiKey = async () => {
    if (!apiKeyInput.trim()) return;
    setSavingKey(true);
    setKeyFeedback(null);
    try {
      const res = await setAIKey(apiKeyInput.trim(), selectedModel);
      setKeyFeedback({ type: 'success', message: res.message });
      const updated = await getAIConfig();
      setAiConfig(updated);
      setApiKeyInput('');
      setShowKey(false);
    } catch (err: any) {
      setKeyFeedback({ type: 'error', message: err.message || 'Verification failed' });
    } finally {
      setSavingKey(false);
      setTimeout(() => setKeyFeedback(null), 6000);
    }
  };

  const handleRemoveApiKey = async () => {
    try {
      await removeAIKey();
      const updated = await getAIConfig();
      setAiConfig(updated);
      setKeyFeedback({
        type: 'success',
        message: 'API Key removed. Running in local offline heuristic defense mode.',
      });
      setTimeout(() => setKeyFeedback(null), 4000);
    } catch (err: any) {
      console.error('Failed to remove key', err);
    }
  };

  const showSaved = () => {
    setSaveToast(true);
    setTimeout(() => setSaveToast(false), 2000);
  };

  const exportConfig = () => {
    const config = {
      engine: 'AegisShield Antivirus',
      exportedAt: new Date().toISOString(),
      scanOptions: options,
      shields,
      aiSettings,
    };
    const blob = new Blob([JSON.stringify(config, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisShield-Settings-${new Date().toISOString().split('T')[0]}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-3.5">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-2.5 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-bold text-slate-100">Antivirus Engine Settings & Preferences</h2>
            <span className="text-[10px] font-mono text-blue-400 font-semibold">[Preferences Console]</span>
          </div>
          <p className="text-[11px] text-slate-400 mt-0.5 max-w-2xl">
            Configure Shannon entropy thresholds, autonomous AI scan & kill directives, and hardware throttling.
          </p>
        </div>

        <div className="flex items-center gap-2 self-start sm:self-auto">
          <button
            onClick={exportConfig}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs text-slate-300 hover:text-white bg-slate-900 border border-slate-800 rounded-md transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Configuration</span>
          </button>
        </div>
      </div>

      {saveToast && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-800/50 rounded-lg text-emerald-300 text-xs flex items-center gap-2 animate-in fade-in">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>Settings successfully updated and applied to the real-time scanning engine.</span>
        </div>
      )}

      {keyFeedback && (
        <div
          className={`p-3 rounded-lg border text-xs flex items-center gap-2 animate-in fade-in ${
            keyFeedback.type === 'success'
              ? 'bg-emerald-950/40 border-emerald-800/50 text-emerald-300'
              : 'bg-red-950/40 border-red-800/50 text-red-300'
          }`}
        >
          {keyFeedback.type === 'success' ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          ) : (
            <AlertCircle className="w-4 h-4 text-red-400 shrink-0" />
          )}
          <span>{keyFeedback.message}</span>
        </div>
      )}

      {/* In-App Smart Updater (GitHub Releases + SHA-256 Verified In-Place Upgrade) */}
      <div className="p-4 bg-slate-950/80 border border-cyan-500/25 rounded-xl flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <Sparkles className="w-4 h-4 text-cyan-400" />
            <h3 className="text-xs font-bold text-slate-100">In-App Smart Updater &amp; SHA-256 Verifier</h3>
            <span className="px-2 py-0.5 text-[10px] font-mono rounded bg-cyan-950/70 border border-cyan-800/60 text-cyan-300 font-semibold">
              Current: v{updateInfo?.currentVersion || '2.7.0-beta.1'}
            </span>
            {updateInfo?.expectedSha256 && (
              <span className="px-2 py-0.5 text-[10px] font-mono rounded bg-emerald-950/60 border border-emerald-800/50 text-emerald-300">
                SHA-256 Armed
              </span>
            )}
          </div>
          <p className="text-[11px] text-slate-400">
            Checks official GitHub Releases, validates SHA-256 checksums, and upgrades directly into your remembered custom folder without resetting Quarantine or Configs.
          </p>
          {updateMessage && (
            <p
              className={`text-[11px] font-mono mt-1 ${
                updateMessage.type === 'success'
                  ? 'text-emerald-400'
                  : updateMessage.type === 'error'
                  ? 'text-red-400'
                  : 'text-cyan-300'
              }`}
            >
              {updateMessage.text}
            </p>
          )}
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            onClick={handleCheckForUpdates}
            disabled={checkingUpdate || installingUpdate}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-200 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${checkingUpdate ? 'animate-spin' : ''}`} />
            <span>{checkingUpdate ? 'Checking...' : 'Check for Updates'}</span>
          </button>
          {updateInfo?.updateAvailable && (
            <button
              onClick={handleDownloadAndInstallUpdate}
              disabled={installingUpdate}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-cyan-600 hover:bg-cyan-500 rounded-lg transition-colors disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{installingUpdate ? 'Verifying...' : `Install v${updateInfo.latestVersion}`}</span>
            </button>
          )}
        </div>
      </div>

      {/* Hero Section: Google Gemini AI Threat Hunter & Cloud Key */}
      <div className="p-5 bg-gradient-to-r from-blue-950/40 via-slate-900 to-indigo-950/40 border border-blue-900/40 rounded-xl space-y-4 shadow-lg">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800/80">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-blue-600/20 border border-blue-500/30 flex items-center justify-center text-blue-400">
              <Key className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <span>Google Gemini AI Threat Hunter & Cloud Key</span>
                <span className="text-[10px] font-mono text-blue-400 bg-blue-950/60 px-2 py-0.5 rounded border border-blue-800/50">
                  Autonomous Engine
                </span>
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Enable cloud AI deep binary disassembly, automated threat pattern self-updating, and zero-day defense.
              </p>
            </div>
          </div>

          {/* Connection Status Badge */}
          <div className="flex items-center gap-2 self-start sm:self-auto">
            {aiConfig?.hasKey ? (
              <div className="flex items-center gap-2 bg-emerald-950/50 border border-emerald-700/60 text-emerald-300 px-3 py-1 rounded-full text-xs font-mono">
                <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                <span>Cloud AI Active [{aiConfig.model}]</span>
              </div>
            ) : (
              <div className="flex items-center gap-2 bg-slate-900 border border-slate-700 text-slate-300 px-3 py-1 rounded-full text-xs font-mono">
                <span className="w-2 h-2 rounded-full bg-blue-400" />
                <span>Local Offline Heuristics Active</span>
              </div>
            )}
          </div>
        </div>

        {/* Key Input & Actions */}
        <div className="space-y-3">
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5">
            <div className="relative flex-1">
              <input
                type={showKey ? 'text' : 'password'}
                value={apiKeyInput}
                onChange={(e) => setApiKeyInput(e.target.value)}
                placeholder={
                  aiConfig?.hasKey
                    ? `Current Key: ${aiConfig.maskedKey} (Enter new key to replace)`
                    : 'Paste Google Gemini API Key (e.g. AIzaSy...)'
                }
                className="w-full bg-slate-950 border border-slate-700 focus:border-blue-500 rounded-lg px-3.5 py-2 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none transition-colors pr-10"
              />
              <button
                type="button"
                onClick={() => setShowKey(!showKey)}
                className="absolute right-3 top-2.5 text-slate-400 hover:text-slate-200"
                title={showKey ? 'Hide Key' : 'Show Key'}
              >
                {showKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>

            {/* Model Dropdown */}
            <select
              value={selectedModel}
              onChange={(e) => setSelectedModel(e.target.value)}
              className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-blue-500"
            >
              <option value="gemini-2.5-flash">gemini-2.5-flash (Recommended &amp; Ultra-Fast)</option>
              <option value="gemini-2.5-pro">gemini-2.5-pro (Deep Neural Analysis)</option>
              <option value="gemini-3.1-flash-lite">gemini-3.1-flash-lite (Experimental)</option>
            </select>

            <button
              onClick={handleSaveApiKey}
              disabled={savingKey || !apiKeyInput.trim()}
              className="flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed rounded-lg transition-colors shrink-0 shadow-sm"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${savingKey ? 'animate-spin' : ''}`} />
              <span>{savingKey ? 'Verifying with Google…' : 'Save & Test Key'}</span>
            </button>

            {aiConfig?.hasKey && (
              <button
                onClick={handleRemoveApiKey}
                className="flex items-center justify-center gap-1.5 px-3 py-2 text-xs text-red-400 hover:text-red-300 hover:bg-red-950/40 border border-red-900/50 rounded-lg transition-colors shrink-0"
                title="Remove API Key and switch to local offline defense"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>Remove Key</span>
              </button>
            )}
          </div>

          {/* Subtext and Google AI Studio Link */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between text-[11px] text-slate-400 gap-2">
            <p>
              Your key is securely saved locally on Windows at <code className="text-slate-300 bg-slate-950 px-1 py-0.5 rounded">data\config.json</code>.
            </p>
            <a
              href="https://aistudio.google.com/app/apikey"
              target="_blank"
              rel="noreferrer"
              className="flex items-center gap-1 text-blue-400 hover:text-blue-300 transition-colors self-start sm:self-auto shrink-0 font-medium"
            >
              <span>Get Free Gemini Key at Google AI Studio</span>
              <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        </div>
      </div>

      {/* Grid of Settings Categories */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Category 1: Detection Engine & Entropy */}
        <div className="p-5 bg-slate-950/70 border border-slate-800 rounded-xl space-y-4">
          <div className="flex items-center gap-2 pb-2 border-b border-slate-800">
            <Sliders className="w-4 h-4 text-blue-400" />
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono">
              Heuristic & Binary Detection Engine
            </h3>
          </div>

          {/* Entropy Threshold Slider */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <label className="text-xs font-bold text-slate-200 block">
                Shannon Entropy Packing Threshold
              </label>
              <span className="text-xs font-mono font-bold text-blue-400">
                {options.entropyThreshold.toFixed(1)} / 8.0
              </span>
            </div>
            <input
              type="range"
              min="6.5"
              max="7.8"
              step="0.1"
              value={options.entropyThreshold}
              onChange={(e) => {
                onOptionsChange({ ...options, entropyThreshold: parseFloat(e.target.value) });
                showSaved();
              }}
              className="w-full accent-blue-600 bg-slate-800 rounded-lg cursor-pointer"
            />
            <div className="flex justify-between text-[10px] text-slate-500 font-mono">
              <span>6.5 (High Sensitivity)</span>
              <span>7.2 (Recommended: Cryptolocker/UPX)</span>
              <span>7.8 (Strict Encrypted)</span>
            </div>
            <p className="text-[11px] text-slate-400">
              Files with entropy above this threshold are flagged for potential packing, obfuscation, or ransomware encryption.
            </p>
          </div>

          {/* Heuristic Sensitivity */}
          <div className="pt-2 border-t border-slate-800/60 flex items-center justify-between">
            <div className="space-y-0.5">
              <span className="text-xs font-bold text-slate-200 block">Heuristic Sensitivity</span>
              <p className="text-[11px] text-slate-400">Controls aggressiveness of suspicious Win32 API pattern evaluation.</p>
            </div>
            <div className="flex items-center gap-1 bg-slate-900 p-1 border border-slate-800 rounded-lg text-xs font-mono">
              <button
                onClick={() => {
                  onOptionsChange({ ...options, heuristicSensitivity: 'standard' });
                  showSaved();
                }}
                className={`px-2.5 py-1 rounded transition-colors ${
                  options.heuristicSensitivity === 'standard'
                    ? 'bg-blue-600 text-white font-bold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Standard
              </button>
              <button
                onClick={() => {
                  onOptionsChange({ ...options, heuristicSensitivity: 'aggressive' });
                  showSaved();
                }}
                className={`px-2.5 py-1 rounded transition-colors ${
                  options.heuristicSensitivity === 'aggressive'
                    ? 'bg-blue-600 text-white font-bold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Aggressive
              </button>
            </div>
          </div>

          {/* Default Scan Depth */}
          <div className="pt-2 border-t border-slate-800/60 flex items-center justify-between">
            <div className="space-y-0.5">
              <span className="text-xs font-bold text-slate-200 block">Default Scan Depth</span>
              <p className="text-[11px] text-slate-400">Initial mode when triggering folder sweeps.</p>
            </div>
            <div className="flex items-center gap-1 bg-slate-900 p-1 border border-slate-800 rounded-lg text-xs font-mono">
              <button
                onClick={() => {
                  onOptionsChange({ ...options, scanDepth: 'quick' });
                  showSaved();
                }}
                className={`px-2.5 py-1 rounded transition-colors ${
                  options.scanDepth === 'quick'
                    ? 'bg-blue-600 text-white font-bold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Quick
              </button>
              <button
                onClick={() => {
                  onOptionsChange({ ...options, scanDepth: 'deep' });
                  showSaved();
                }}
                className={`px-2.5 py-1 rounded transition-colors ${
                  options.scanDepth === 'deep'
                    ? 'bg-blue-600 text-white font-bold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Deep
              </button>
            </div>
          </div>
        </div>

        {/* Category 2: Autonomous AI Defense */}
        <div className="p-5 bg-slate-950/70 border border-slate-800 rounded-xl space-y-4">
          <div className="flex items-center gap-2 pb-2 border-b border-slate-800">
            <Zap className="w-4 h-4 text-blue-400" />
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono">
              Autonomous AI Guard & Intelligence
            </h3>
          </div>

          {/* Autonomous Kill */}
          <div className="flex items-center justify-between">
            <div className="space-y-0.5 pr-4">
              <span className="text-xs font-bold text-slate-200 block">Autonomous Threat Scan & Kill</span>
              <p className="text-[11px] text-slate-400">
                Automatically isolates and moves detected trojans into the AES-GCM Quarantine Vault upon discovery.
              </p>
            </div>
            <button
              onClick={() => {
                onAISettingsChange({ ...aiSettings, autoKill: !aiSettings.autoKill });
                showSaved();
              }}
              className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                aiSettings.autoKill ? 'bg-blue-600' : 'bg-slate-700'
              }`}
            >
              <div
                className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                  aiSettings.autoKill ? 'left-5' : 'left-1'
                }`}
              />
            </button>
          </div>

          {/* Token Optimizer */}
          <div className="pt-2 border-t border-slate-800/60 flex items-center justify-between">
            <div className="space-y-0.5 pr-4">
              <span className="text-xs font-bold text-slate-200 block">Token-Saving Precision Compression</span>
              <p className="text-[11px] text-slate-400">
                Extracts PE sections and API symbols before querying Gemini Flash (~140 tokens / scan).
              </p>
            </div>
            <button
              onClick={() => {
                onAISettingsChange({ ...aiSettings, tokenOptimized: !aiSettings.tokenOptimized });
                showSaved();
              }}
              className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                aiSettings.tokenOptimized ? 'bg-blue-600' : 'bg-slate-700'
              }`}
            >
              <div
                className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                  aiSettings.tokenOptimized ? 'left-5' : 'left-1'
                }`}
              />
            </button>
          </div>

          {/* Web Shield Toggle */}
          <div className="pt-2 border-t border-slate-800/60 flex items-center justify-between">
            <div className="space-y-0.5 pr-4">
              <span className="text-xs font-bold text-slate-200 block">Real-Time Web & Phishing Guard</span>
              <p className="text-[11px] text-slate-400">
                Actively filters deceptive login clones and drive-by malware download URLs.
              </p>
            </div>
            <button
              onClick={() => {
                onAISettingsChange({ ...aiSettings, blockMaliciousSites: !aiSettings.blockMaliciousSites });
                showSaved();
              }}
              className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                aiSettings.blockMaliciousSites ? 'bg-blue-600' : 'bg-slate-700'
              }`}
            >
              <div
                className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                  aiSettings.blockMaliciousSites ? 'left-5' : 'left-1'
                }`}
              />
            </button>
          </div>
        </div>

        {/* Category 3: Resource Throttle (CPU & RAM) & Zero-Lag Gaming Mode */}
        <div className="p-5 bg-slate-950/70 border border-slate-800 rounded-xl space-y-4">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <Gamepad2 className="w-4 h-4 text-emerald-400" />
              <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono">
                Hardware Performance & Zero-Lag Gaming Mode
              </h3>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-800/50 text-emerald-300">
              Hard RAM Cap: 128MB
            </span>
          </div>

          {/* Live RAM & Process Footprint Status */}
          <div className="p-3.5 bg-slate-900/60 border border-slate-800/80 rounded-lg space-y-2.5">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-400 font-mono flex items-center gap-1.5">
                <Cpu className="w-3.5 h-3.5 text-blue-400" />
                AegisShield Active RAM Footprint:
              </span>
              <span className="font-mono font-bold text-slate-200">
                {resourceMetrics?.rssMb || '38.4'} MB{' '}
                <span className="text-slate-500 font-normal">/ 128 MB max</span>
              </span>
            </div>

            {/* RAM Progress Bar */}
            <div className="w-full bg-slate-800 h-1.5 rounded-full overflow-hidden">
              <div
                className="bg-emerald-500 h-full rounded-full transition-all duration-500"
                style={{
                  width: `${Math.min(100, Math.max(5, ((resourceMetrics?.rssMb || 38) / 128) * 100))}%`,
                }}
              />
            </div>

            <div className="flex items-center justify-between pt-1 text-[11px] text-slate-400">
              <span className="font-mono text-emerald-400">
                Priority: {gamingMode ? 'BelowNormal (Zero lag in games)' : 'Normal Priority'}
              </span>
              <button
                onClick={handleTrimMemory}
                disabled={trimmingMemory}
                className="flex items-center gap-1 px-2 py-1 text-[10px] font-mono font-semibold text-emerald-300 bg-emerald-950/50 hover:bg-emerald-900/50 border border-emerald-800/40 rounded transition-colors disabled:opacity-50"
              >
                <RefreshCw className={`w-2.5 h-2.5 ${trimmingMemory ? 'animate-spin' : ''}`} />
                {trimmingMemory ? 'Trimming Working Set…' : 'Trim RAM Now'}
              </button>
            </div>

            {resourceMetrics?.activeGame?.isGaming && (
              <div className="mt-1 flex items-center gap-2 px-2.5 py-1.5 rounded bg-blue-950/40 border border-blue-800/50 text-[11px] text-blue-300">
                <Gamepad2 className="w-3.5 h-3.5 text-blue-400 shrink-0" />
                <span>
                  Active Game Detected: <strong className="font-mono text-white">{resourceMetrics.activeGame.gameName}</strong>. Background file traversal paused to yield 100% CPU/GPU performance.
                </span>
              </div>
            )}
          </div>

          {/* Zero-Lag Gaming Mode Toggle */}
          <div className="flex items-center justify-between">
            <div className="space-y-0.5 pr-4">
              <span className="text-xs font-bold text-slate-200 block">Zero-Lag Gaming & Low-Spec Priority</span>
              <p className="text-[11px] text-slate-400">
                Restricts process priority to BelowNormal and trims working set so games and applications never fight with AegisShield for RAM or CPU.
              </p>
            </div>
            <button
              onClick={handleToggleGamingMode}
              className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                gamingMode ? 'bg-emerald-600' : 'bg-slate-700'
              }`}
            >
              <div
                className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                  gamingMode ? 'left-5' : 'left-1'
                }`}
              />
            </button>
          </div>

          {/* Eco-Throttle Mode Toggle */}
          <div className="pt-2 border-t border-slate-800/60 flex items-center justify-between">
            <div className="space-y-0.5 pr-4">
              <span className="text-xs font-bold text-slate-200 block">Eco-Throttle Scanning</span>
              <p className="text-[11px] text-slate-400">
                Inserts micro-batch delays between files during traversal to maintain under 5% CPU usage.
              </p>
            </div>
            <button
              onClick={() => {
                const newEco = !options.ecoMode;
                onOptionsChange({ ...options, ecoMode: newEco });
                onShieldsChange({ ...shields, ecoMode: newEco });
                showSaved();
              }}
              className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                options.ecoMode ? 'bg-emerald-600' : 'bg-slate-700'
              }`}
            >
              <div
                className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                  options.ecoMode ? 'left-5' : 'left-1'
                }`}
              />
            </button>
          </div>

          {/* Start with Windows Toggle */}
          <div className="pt-2 border-t border-slate-800/60 flex items-center justify-between">
            <div className="space-y-0.5 pr-4">
              <span className="text-xs font-bold text-slate-200 block">Start with Windows (Silent Background Guard)</span>
              <p className="text-[11px] text-slate-400">
                Automatically boots AegisShield in the system tray when Windows starts, keeping shields armed with zero boot lag.
              </p>
            </div>
            <button
              onClick={handleToggleStartup}
              className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                startWithWindows ? 'bg-emerald-600' : 'bg-slate-700'
              }`}
            >
              <div
                className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                  startWithWindows ? 'left-5' : 'left-1'
                }`}
              />
            </button>
          </div>

          {/* Grant Administrator on Startup Toggle */}
          <div className="pt-2 border-t border-slate-800/60 flex items-center justify-between">
            <div className="space-y-0.5 pr-4">
              <div className="flex items-center gap-1.5">
                <span className="text-xs font-bold text-slate-200 block">Grant Administrator Rights on Startup</span>
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-amber-950 text-amber-300 border border-amber-800/40">
                  Highest Privileges
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                Auto-elevates AegisShield on boot via Windows Task Scheduler with zero UAC prompts, giving full kernel-level defense, raw disk inspection, and Windows Firewall management.
              </p>
            </div>
            <button
              onClick={handleToggleStartAsAdmin}
              className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                startAsAdmin ? 'bg-amber-600' : 'bg-slate-700'
              }`}
            >
              <div
                className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                  startAsAdmin ? 'left-5' : 'left-1'
                }`}
              />
            </button>
          </div>

          {/* Autonomous Background RAM Guard Toggle */}
          <div className="pt-2 border-t border-slate-800/60 flex items-center justify-between">
            <div className="space-y-0.5 pr-4">
              <div className="flex items-center gap-1.5">
                <span className="text-xs font-bold text-slate-200 block">Autonomous Background RAM Guard</span>
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-800/40">
                  Continuous Auto-Trim
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                Silently purges Windows standby lists and dormant process working sets whenever system RAM usage exceeds 78%, keeping gaming and apps fast without manual clicking.
              </p>
            </div>
            <button
              onClick={handleToggleAutoRamOpt}
              className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                autoRamOpt ? 'bg-emerald-600' : 'bg-slate-700'
              }`}
            >
              <div
                className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                  autoRamOpt ? 'left-5' : 'left-1'
                }`}
              />
            </button>
          </div>

          {/* Autonomous Background Temp & Junk Cleaner Toggle */}
          <div className="pt-2 border-t border-slate-800/60 flex items-center justify-between">
            <div className="space-y-0.5 pr-4">
              <div className="flex items-center gap-1.5">
                <span className="text-xs font-bold text-slate-200 block">Autonomous Background Junk Cleaner</span>
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-800/40">
                  Safe Auto-Sweep
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                Automatically cleans aged temporary cache files and browser debris in the background while strictly skipping active updaters and IDEs.
              </p>
            </div>
            <button
              onClick={handleToggleAutoCleanJunk}
              className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                autoCleanJunk ? 'bg-emerald-600' : 'bg-slate-700'
              }`}
            >
              <div
                className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                  autoCleanJunk ? 'left-5' : 'left-1'
                }`}
              />
            </button>
          </div>

          {/* Run in Background on Close Toggle */}
          <div className="pt-2 border-t border-slate-800/60 flex items-center justify-between">
            <div className="space-y-0.5 pr-4">
              <span className="text-xs font-bold text-slate-200 block">Run in Background (Minimize to System Tray)</span>
              <p className="text-[11px] text-slate-400">
                Closing the window minimizes AegisShield into the Windows system tray to maintain low-memory active defense.
              </p>
            </div>
            <button
              onClick={handleToggleRunInBackground}
              className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                runInBackground ? 'bg-emerald-600' : 'bg-slate-700'
              }`}
            >
              <div
                className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                  runInBackground ? 'left-5' : 'left-1'
                }`}
              />
            </button>
          </div>
        </div>

        {/* Category 4: Auto-Scan Scheduling & Folder Exclusions */}
        <div className="p-5 bg-slate-950/70 border border-slate-800 rounded-xl space-y-4">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <Clock className="w-4 h-4 text-amber-400" />
              <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono">
                Auto-Scan Scheduler & Folder Exclusions
              </h3>
            </div>
            {onOpenAutoScanScheduler && (
              <button
                onClick={onOpenAutoScanScheduler}
                className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded text-xs font-semibold shadow-sm transition-colors flex items-center gap-1.5"
              >
                <span>Open Full Scheduler</span>
              </button>
            )}
          </div>

          {/* Active Schedule Overview Card */}
          <div className="p-3.5 bg-slate-900/60 border border-slate-800/80 rounded-lg space-y-2.5">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-300 font-mono flex items-center gap-1.5">
                <Calendar className="w-3.5 h-3.5 text-amber-400" />
                Active Auto-Scan Schedule:
              </span>
              <span className="font-mono font-bold text-amber-300 text-[11px] px-2 py-0.5 rounded bg-amber-950/60 border border-amber-800/40">
                {autoScanConfig?.enabled
                  ? `${autoScanConfig?.frequency?.toUpperCase()} (Every ${autoScanConfig?.intervalDays || 7} Days)`
                  : 'PAUSED'}
              </span>
            </div>

            <div className="flex items-center justify-between pt-1 text-[11px] text-slate-400 font-mono">
              <span>Target: <strong className="text-slate-200">{autoScanConfig?.scanType?.toUpperCase() || 'SYSTEM'} SCAN</strong></span>
              <span className="text-emerald-400">
                {autoScanConfig?.nextScan
                  ? `Next: ${new Date(autoScanConfig.nextScan).toLocaleDateString()}`
                  : 'Sweep armed & continuous'}
              </span>
            </div>

            <div className="pt-2 border-t border-slate-800/70 flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-300">
                Periodic Auto-Scan Engine
              </span>
              <button
                onClick={handleToggleAutoScan}
                className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                  autoScanConfig?.enabled ? 'bg-amber-600' : 'bg-slate-700'
                }`}
              >
                <div
                  className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                    autoScanConfig?.enabled ? 'left-5' : 'left-1'
                  }`}
                />
              </button>
            </div>
          </div>

          {/* Folder Exclusions (Whitelist) Summary */}
          <div className="space-y-2 pt-1">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-1.5 text-xs font-bold text-slate-200">
                <FolderMinus className="w-3.5 h-3.5 text-blue-400" />
                <span>Whitelisted / Excluded Folders</span>
              </div>
              <span className="text-[10px] font-mono text-slate-400 px-2 py-0.5 rounded bg-slate-900 border border-slate-800">
                {exclusions.length} Excluded
              </span>
            </div>

            {exclusions.length === 0 ? (
              <p className="text-[11px] text-slate-500 font-mono bg-slate-900/30 p-2.5 rounded border border-slate-800/60">
                No folders excluded. Full scan covers all drives and directories.
              </p>
            ) : (
              <div className="space-y-1.5 max-h-32 overflow-y-auto">
                {exclusions.map((folder) => (
                  <div
                    key={folder}
                    className="flex items-center justify-between p-2 rounded bg-slate-900/60 border border-slate-800 text-xs font-mono group"
                  >
                    <span className="truncate max-w-[280px] text-slate-300 text-[11px]" title={folder}>
                      {folder}
                    </span>
                    <button
                      onClick={() => handleRemoveExclusion(folder)}
                      className="p-1 text-slate-500 hover:text-red-400 hover:bg-red-950/30 rounded transition-colors"
                      title="Remove from exclusion list"
                    >
                      <Trash2 className="w-3 h-3" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Category 5: Quarantine & Maintenance */}
        <div className="p-5 bg-slate-950/70 border border-slate-800 rounded-xl space-y-4">
          <div className="flex items-center gap-2 pb-2 border-b border-slate-800">
            <HardDrive className="w-4 h-4 text-slate-400" />
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono">
              Data Sovereignty & Maintenance
            </h3>
          </div>

          <div className="flex items-center justify-between">
            <div className="space-y-0.5">
              <span className="text-xs font-bold text-slate-200 block">Quarantine Vault Storage</span>
              <p className="text-[11px] text-slate-400 font-mono">
                {quarantineCount} isolated threats in AES-GCM storage
              </p>
            </div>
            <button
              onClick={onClearQuarantine}
              disabled={quarantineCount === 0}
              className="px-3 py-1.5 text-xs text-red-400 hover:text-red-300 hover:bg-red-950/40 border border-red-900/40 rounded transition-colors disabled:opacity-40"
            >
              Purge Vault
            </button>
          </div>

          <div className="pt-2 border-t border-slate-800/60 flex items-center justify-between">
            <div className="space-y-0.5">
              <span className="text-xs font-bold text-slate-200 block">Clear Scan Diagnostic History</span>
              <p className="text-[11px] text-slate-400">Resets the active results table and counters.</p>
            </div>
            <button
              onClick={onClearScanLogs}
              className="px-3 py-1.5 text-xs text-slate-300 hover:text-white bg-slate-900 border border-slate-800 rounded transition-colors"
            >
              Reset Scan History
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
