import React, { useState, useEffect } from 'react';
import {
  Sparkles,
  RefreshCw,
  CheckCircle2,
  Shield,
  Zap,
  Sliders,
  Cpu,
  Lock,
  Layers,
  Flame,
  Key,
  Eye,
  EyeOff,
  ExternalLink,
  AlertCircle,
} from 'lucide-react';
import {
  fetchThreatFeed,
  getAIStatus,
  loadAISettings,
  saveAISettings,
  getAIConfig,
  setAIKey,
  triggerSelfUpdate,
  type ThreatFeedData,
  type AISettings,
  type AIKeyConfig,
} from '../engine/aiShield.ts';

interface AiHunterViewProps {
  onUpdateDefinitions: (count: number) => void;
}

export const AiHunterView: React.FC<AiHunterViewProps> = ({ onUpdateDefinitions }) => {
  const [settings, setSettings] = useState<AISettings>(loadAISettings());
  const [aiStatus, setAiStatus] = useState<{ online: boolean; model: string; engineVersion: string }>({
    online: false,
    model: 'gemini-2.5-flash',
    engineVersion: '2026.4-ShieldAI',
  });
  const [aiConfig, setAiConfig] = useState<AIKeyConfig | null>(null);
  const [feedData, setFeedData] = useState<ThreatFeedData | null>(null);
  const [updating, setUpdating] = useState(false);
  const [updateSuccess, setUpdateSuccess] = useState<string | null>(null);
  const [updateError, setUpdateError] = useState<string | null>(null);

  // Quick Key Setup State
  const [quickKeyInput, setQuickKeyInput] = useState('');
  const [showQuickKey, setShowQuickKey] = useState(false);
  const [savingQuickKey, setSavingQuickKey] = useState(false);
  const [keyToast, setKeyToast] = useState<string | null>(null);

  const refreshAIInfo = async () => {
    try {
      const status = await getAIStatus();
      setAiStatus(status);
      const config = await getAIConfig();
      setAiConfig(config);
    } catch {}
  };

  useEffect(() => {
    let isMounted = true;
    refreshAIInfo();

    const onKeyUpdated = () => {
      if (isMounted) refreshAIInfo();
    };
    window.addEventListener('aegis-ai-config-updated', onKeyUpdated);

    // Boot-time fast sync
    const fastPoll = setInterval(() => {
      getAIConfig(0).then((cfg) => {
        if (isMounted && cfg.hasKey) {
          refreshAIInfo();
          clearInterval(fastPoll);
        }
      });
    }, 1500);

    const stopPoll = setTimeout(() => clearInterval(fastPoll), 10000);

    fetchThreatFeed()
      .then((data) => {
        if (isMounted) setFeedData(data);
      })
      .catch((err) => console.warn('Could not load feed', err));

    return () => {
      isMounted = false;
      window.removeEventListener('aegis-ai-config-updated', onKeyUpdated);
      clearInterval(fastPoll);
      clearTimeout(stopPoll);
    };
  }, []);

  const handleToggle = (key: keyof AISettings) => {
    const updated = { ...settings, [key]: !settings[key] };
    setSettings(updated);
    saveAISettings(updated);
  };

  const handleQuickSaveKey = async () => {
    if (!quickKeyInput.trim()) return;
    setSavingQuickKey(true);
    setKeyToast(null);
    try {
      const res = await setAIKey(quickKeyInput.trim());
      setKeyToast(res.message);
      setQuickKeyInput('');
      await refreshAIInfo();
    } catch (err: any) {
      setKeyToast(err.message || 'Key validation failed');
    } finally {
      setSavingQuickKey(false);
      setTimeout(() => setKeyToast(null), 5000);
    }
  };

  const handleTriggerUpdate = async () => {
    setUpdating(true);
    setUpdateSuccess(null);
    setUpdateError(null);

    try {
      const data = await triggerSelfUpdate();
      if (data.activeStrains && data.activeStrains.length > 0) {
        setFeedData({
          lastUpdated: data.lastUpdated,
          signaturesVersion: data.signaturesVersion,
          definitionsCount: data.definitionsCount,
          activeStrains: data.activeStrains,
        });
      }
      onUpdateDefinitions(data.definitionsCount);
      setUpdateSuccess(data.message || `Definitions successfully synchronized (${data.definitionsCount.toLocaleString()} total signatures).`);
      setTimeout(() => setUpdateSuccess(null), 6000);
    } catch (err: any) {
      console.error('Update failed', err);
      setUpdateError(err.message || 'Threat definition self-update failed.');
      setTimeout(() => setUpdateError(null), 5000);
    } finally {
      setUpdating(false);
    }
  };

  return (
    <div className="space-y-2.5">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-bold text-slate-100">AI Threat Hunter & Self-Updating Engine</h2>
            <span className="text-[10px] font-mono text-blue-400 font-semibold">[{aiStatus.model}]</span>
          </div>
          <p className="text-[11px] text-slate-400 mt-0.5 max-w-2xl">
            Tuned with minimal token consumption to autonomously analyze zero-day binaries, reverse-engineer evasive malware, and self-improve defense signatures.
          </p>
        </div>

        <button
          onClick={handleTriggerUpdate}
          disabled={updating}
          className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg transition-colors shadow-sm self-start sm:self-auto shrink-0"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${updating ? 'animate-spin' : ''}`} />
          <span>{updating ? 'Self-Updating Engine…' : 'AI Self-Improve & Update Definitions'}</span>
        </button>
      </div>

      {/* Notifications */}
      {updateSuccess && (
        <div className="p-2 px-3 bg-emerald-950/40 border border-emerald-800/50 rounded-lg text-emerald-300 text-xs flex items-center gap-2 animate-in fade-in">
          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
          <span>{updateSuccess}</span>
        </div>
      )}

      {updateError && (
        <div className="p-2 px-3 bg-red-950/40 border border-red-800/50 rounded-lg text-red-300 text-xs flex items-center gap-2 animate-in fade-in">
          <AlertCircle className="w-3.5 h-3.5 text-red-400 shrink-0" />
          <span>{updateError}</span>
        </div>
      )}

      {keyToast && (
        <div className="p-2 px-3 bg-blue-950/40 border border-blue-800/50 rounded-lg text-blue-300 text-xs flex items-center gap-2 animate-in fade-in">
          <CheckCircle2 className="w-3.5 h-3.5 text-blue-400 shrink-0" />
          <span>{keyToast}</span>
        </div>
      )}

      {/* API Key Quick Bar if key is not yet set */}
      {!aiConfig?.hasKey ? (
        <div className="p-3 bg-gradient-to-r from-amber-950/30 via-slate-900 to-blue-950/30 border border-amber-800/40 rounded-xl space-y-2">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1.5">
            <div className="flex items-center gap-2">
              <Key className="w-4 h-4 text-amber-400 shrink-0" />
              <span className="text-xs font-bold text-slate-100">
                Connect Google Gemini API Key for Autonomous Cloud AI Hunting
              </span>
            </div>
            <a
              href="https://aistudio.google.com/app/apikey"
              target="_blank"
              rel="noreferrer"
              className="text-[11px] text-blue-400 hover:text-blue-300 flex items-center gap-1"
            >
              <span>Get Free Key (Google AI Studio)</span>
              <ExternalLink className="w-3 h-3" />
            </a>
          </div>

          <div className="flex items-center gap-2">
            <div className="relative flex-1">
              <input
                type={showQuickKey ? 'text' : 'password'}
                value={quickKeyInput}
                onChange={(e) => setQuickKeyInput(e.target.value)}
                placeholder="Paste Gemini API Key here (e.g. AIzaSy...)"
                className="w-full bg-slate-950 border border-slate-700 focus:border-blue-500 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none pr-8"
              />
              <button
                type="button"
                onClick={() => setShowQuickKey(!showQuickKey)}
                className="absolute right-2.5 top-2 text-slate-400 hover:text-slate-200"
              >
                {showQuickKey ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
              </button>
            </div>
            <button
              onClick={handleQuickSaveKey}
              disabled={savingQuickKey || !quickKeyInput.trim()}
              className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold rounded-lg disabled:opacity-50 transition-colors shrink-0"
            >
              {savingQuickKey ? 'Connecting…' : 'Activate AI'}
            </button>
          </div>
          <p className="text-[10px] text-slate-400">
            AegisShield operates 100% offline using its local Shannon entropy & PE heuristic engine without a key, but adding your key unlocks zero-day reverse engineering and automated signature self-updates!
          </p>
        </div>
      ) : (
        <div className="px-3 py-1.5 bg-slate-950/70 border border-slate-800 rounded-lg flex flex-col sm:flex-row sm:items-center justify-between gap-1 text-xs">
          <div className="flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
            <span className="font-semibold text-slate-200">
              Gemini Cloud Intelligence Active & Synchronized
            </span>
            <span className="text-[10px] text-slate-400 font-mono hidden sm:inline">
              ({aiConfig.maskedKey} · {aiConfig.model})
            </span>
          </div>
          <span className="text-[10px] text-slate-400">
            Configure key in <span className="text-blue-400 font-mono">Settings &gt; AI Key</span>
          </span>
        </div>
      )}

      {/* Model & Token Optimization Metrics */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
        <div className="p-2.5 px-3 bg-slate-950/60 border border-slate-800 rounded-lg flex items-center justify-between">
          <div>
            <span className="text-[10px] text-slate-400 uppercase tracking-wider block font-mono">
              Active AI Engine
            </span>
            <div className="flex items-center gap-1.5 mt-0.5">
              <span className="text-xs font-bold text-slate-100">{aiStatus.model}</span>
              <span className="text-[9px] bg-blue-950 text-blue-300 border border-blue-800/60 font-mono px-1 rounded">
                Ready
              </span>
            </div>
            <span className="text-[10px] text-slate-500 block">Server-side Google GenAI</span>
          </div>
          <Cpu className="w-4 h-4 text-blue-400/80 shrink-0" />
        </div>

        <div className="p-2.5 px-3 bg-slate-950/60 border border-slate-800 rounded-lg flex items-center justify-between">
          <div>
            <span className="text-[10px] text-slate-400 uppercase tracking-wider block font-mono">
              Token Optimization Mode
            </span>
            <div className="flex items-center gap-1.5 mt-0.5">
              <Zap className="w-3.5 h-3.5 text-amber-400" />
              <span className="text-xs font-bold text-slate-100">~140 Tokens / Scan</span>
            </div>
            <span className="text-[10px] text-slate-500 block">PE & AST structural digest</span>
          </div>
          <span className="text-[10px] text-emerald-400 font-mono font-bold bg-emerald-950/50 border border-emerald-900/40 px-1.5 py-0.5 rounded">
            -85% Tokens
          </span>
        </div>

        <div className="p-2.5 px-3 bg-slate-950/60 border border-slate-800 rounded-lg flex items-center justify-between">
          <div>
            <span className="text-[10px] text-slate-400 uppercase tracking-wider block font-mono">
              Signature Version
            </span>
            <div className="flex items-center gap-1.5 mt-0.5">
              <Shield className="w-3.5 h-3.5 text-emerald-400" />
              <span className="text-xs font-bold text-slate-100 font-mono">
                {feedData?.signaturesVersion || '2026.10-Base'}
              </span>
            </div>
            <span className="text-[10px] text-slate-500 block">
              {feedData?.definitionsCount.toLocaleString() || '14,280'} Active Rules
            </span>
          </div>
          <span className="text-[10px] text-slate-400 font-mono font-semibold">Live Feed</span>
        </div>
      </div>

      {/* Autonomous Guard Configuration (4-Column Compact Grid) */}
      <div className="p-2.5 bg-slate-950/70 border border-slate-800 rounded-lg space-y-2">
        <div className="flex items-center justify-between pb-1.5 border-b border-slate-800/80">
          <div className="flex items-center gap-2">
            <Sliders className="w-3.5 h-3.5 text-blue-400" />
            <h3 className="text-[11px] font-bold text-slate-200 uppercase tracking-wider font-mono">
              Autonomous Protection & Scan Settings
            </h3>
          </div>
          <span className="text-[10px] text-slate-500">Zero-day heuristic guard controls</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
          {/* Toggle 1: Auto-Kill */}
          <div className="p-2 bg-slate-900/60 border border-slate-800/80 rounded-lg flex items-center justify-between gap-2">
            <div className="min-w-0 pr-1">
              <span className="text-xs font-bold text-slate-200 block truncate">
                Autonomous Kill
              </span>
              <p className="text-[10px] text-slate-400 truncate">
                Auto-isolates trojans & cryptors
              </p>
            </div>
            <button
              onClick={() => handleToggle('autoKill')}
              className={`w-9 h-5 rounded-full transition-colors relative shrink-0 ${
                settings.autoKill ? 'bg-blue-600' : 'bg-slate-700'
              }`}
            >
              <div
                className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                  settings.autoKill ? 'left-4.5' : 'left-0.5'
                }`}
              />
            </button>
          </div>

          {/* Toggle 2: Token Optimizer */}
          <div className="p-2 bg-slate-900/60 border border-slate-800/80 rounded-lg flex items-center justify-between gap-2">
            <div className="min-w-0 pr-1">
              <span className="text-xs font-bold text-slate-200 block truncate">
                Token Optimizer
              </span>
              <p className="text-[10px] text-slate-400 truncate">
                Compresses disassemblies
              </p>
            </div>
            <button
              onClick={() => handleToggle('tokenOptimized')}
              className={`w-9 h-5 rounded-full transition-colors relative shrink-0 ${
                settings.tokenOptimized ? 'bg-blue-600' : 'bg-slate-700'
              }`}
            >
              <div
                className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                  settings.tokenOptimized ? 'left-4.5' : 'left-0.5'
                }`}
              />
            </button>
          </div>

          {/* Toggle 3: Daily Auto-Update */}
          <div className="p-2 bg-slate-900/60 border border-slate-800/80 rounded-lg flex items-center justify-between gap-2">
            <div className="min-w-0 pr-1">
              <span className="text-xs font-bold text-slate-200 block truncate">
                Continuous Sync
              </span>
              <p className="text-[10px] text-slate-400 truncate">
                Background MITRE ATT&CK sync
              </p>
            </div>
            <button
              onClick={() => handleToggle('autoUpdateDefinitions')}
              className={`w-9 h-5 rounded-full transition-colors relative shrink-0 ${
                settings.autoUpdateDefinitions ? 'bg-blue-600' : 'bg-slate-700'
              }`}
            >
              <div
                className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                  settings.autoUpdateDefinitions ? 'left-4.5' : 'left-0.5'
                }`}
              />
            </button>
          </div>

          {/* Toggle 4: Web Guard */}
          <div className="p-2 bg-slate-900/60 border border-slate-800/80 rounded-lg flex items-center justify-between gap-2">
            <div className="min-w-0 pr-1">
              <span className="text-xs font-bold text-slate-200 block truncate">
                Phishing Shield
              </span>
              <p className="text-[10px] text-slate-400 truncate">
                Blocks deceptive web domains
              </p>
            </div>
            <button
              onClick={() => handleToggle('blockMaliciousSites')}
              className={`w-9 h-5 rounded-full transition-colors relative shrink-0 ${
                settings.blockMaliciousSites ? 'bg-blue-600' : 'bg-slate-700'
              }`}
            >
              <div
                className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                  settings.blockMaliciousSites ? 'left-4.5' : 'left-0.5'
                }`}
              />
            </button>
          </div>
        </div>
      </div>

      {/* Active Zero-Day Threat Tracker (4-Column Compact Grid) */}
      <div className="space-y-2">
        <div className="flex items-center justify-between pb-1 border-b border-slate-800">
          <div className="flex items-center gap-2">
            <Flame className="w-3.5 h-3.5 text-red-400" />
            <h3 className="text-[11px] font-bold text-slate-200 uppercase tracking-wider font-mono">
              Active 2026 Zero-Day Threat Database
            </h3>
          </div>
          <span className="text-[10px] font-mono text-red-400 font-semibold bg-red-950/60 border border-red-900/40 px-2 py-0.5 rounded">
            Live Feed
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
          {feedData?.activeStrains.map((strain, idx) => (
            <div
              key={idx}
              className="p-2.5 bg-slate-950/60 border border-slate-800/80 rounded-lg space-y-1"
            >
              <div className="flex items-center justify-between font-mono text-xs">
                <span className="font-bold text-slate-100 truncate text-[11px]">{strain.name}</span>
                <span className="text-[9px] uppercase font-bold text-red-400 bg-red-950/60 border border-red-900/50 px-1 py-0.5 rounded shrink-0 ml-1">
                  {strain.severity}
                </span>
              </div>
              <div className="text-[10px] text-slate-400 truncate">
                <span className="text-slate-300 font-medium">Vector: </span>
                {strain.target}
              </div>
              <div className="text-[10px] text-blue-300/90 font-mono truncate">
                <span className="text-slate-400 font-sans">Fix: </span>
                {strain.mitigation}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
