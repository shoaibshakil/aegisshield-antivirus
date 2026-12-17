import React, { useState, useEffect } from 'react';
import {
  FolderSearch,
  Settings,
  Menu,
  Cpu,
  ShieldCheck,
  Search,
} from 'lucide-react';
import { getAIConfig } from '../engine/aiShield.ts';

export type NavTab =
  | 'scanner'
  | 'shields'
  | 'network'
  | 'vulnerability'
  | 'optimizer'
  | 'ai-hunter'
  | 'web-protection'
  | 'quarantine'
  | 'settings'
  | 'eicar'
  | 'windows-audit'
  | 'report';

interface HeaderProps {
  activeTab: NavTab;
  onTabChange: (tab: NavTab) => void;
  quarantineCount: number;
  threatsCount: number;
  newIntrudersCount?: number;
  onTriggerFolderScan: () => void;
  onOpenMobileMenu?: () => void;
  memoryUsageMb?: number;
  isScanning: boolean;
  aiAutoKill: boolean;
  ecoMode: boolean;
}

const TAB_TITLES: Record<NavTab, { title: string; subtitle: string }> = {
  scanner: { title: 'Command Scanner', subtitle: 'Hybrid Offline Neural + Cloud Diagnostics' },
  shields: { title: 'Core Defense Shields', subtitle: 'Real-Time File, Behavior, USB & Defender Bridge' },
  network: { title: 'Network Guard', subtitle: 'LAN Intruder Watchdog & Device Inspector' },
  vulnerability: { title: 'System Advisor', subtitle: 'Windows Security Policy & Firewall Hardening' },
  optimizer: { title: 'Speedup & RAM', subtitle: 'Standby Memory Purge & Safe Junk Cleaner' },
  'ai-hunter': { title: 'AI Threat Hunter', subtitle: 'Autonomous Signatures & Structural Analysis' },
  'web-protection': { title: 'Web & DNS Shield', subtitle: 'Zero-Extension Malicious Site Sinkhole' },
  quarantine: { title: 'Quarantine Vault', subtitle: 'AES-256-GCM Machine-Bound Isolation' },
  settings: { title: 'Engine Settings', subtitle: 'Startup, Gaming Mode, Exclusions & Keys' },
  eicar: { title: 'EICAR Test Lab', subtitle: 'Harmless Threat Vector Verification' },
  'windows-audit': { title: 'Windows Audit', subtitle: 'Registry Persistence & Startup Telemetry' },
  report: { title: 'Remediation Report', subtitle: 'Complete Threat & Action Summary' },
};

export const Header: React.FC<HeaderProps> = ({
  activeTab,
  onTabChange,
  threatsCount,
  onTriggerFolderScan,
  onOpenMobileMenu,
  memoryUsageMb,
  isScanning,
  ecoMode,
}) => {
  const [hasAIKey, setHasAIKey] = useState(false);

  useEffect(() => {
    let isMounted = true;
    const syncStatus = async () => {
      const cfg = await getAIConfig();
      if (isMounted) {
        setHasAIKey(cfg.hasKey);
      }
    };

    syncStatus();

    const onKeyUpdated = () => {
      syncStatus();
    };
    window.addEventListener('aegis-ai-config-updated', onKeyUpdated);

    const fastPoll = setInterval(() => {
      getAIConfig(0).then((cfg) => {
        if (isMounted && cfg.hasKey) {
          setHasAIKey(true);
          clearInterval(fastPoll);
        }
      });
    }, 1500);

    const stopPollTimer = setTimeout(() => clearInterval(fastPoll), 10000);

    return () => {
      isMounted = false;
      window.removeEventListener('aegis-ai-config-updated', onKeyUpdated);
      clearInterval(fastPoll);
      clearTimeout(stopPollTimer);
    };
  }, [activeTab]);

  const currentMeta = TAB_TITLES[activeTab] || TAB_TITLES.scanner;

  return (
    <header className="h-14 flex items-center justify-between gap-3 px-4 border-b border-slate-800/80 bg-[#080c15]/95 sticky top-0 z-20 shrink-0">
      {/* Left: Mobile Drawer Trigger + Active View Heading */}
      <div className="flex items-center gap-3 min-w-0">
        {onOpenMobileMenu && (
          <button
            onClick={onOpenMobileMenu}
            className="lg:hidden p-1.5 rounded-lg border border-slate-800 bg-slate-900/80 text-slate-300 hover:text-white"
            aria-label="Open navigation menu"
          >
            <Menu className="w-4 h-4" />
          </button>
        )}

        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <h1 className="text-sm font-bold text-slate-100 tracking-tight truncate">
              {currentMeta.title}
            </h1>
            {threatsCount > 0 && (
              <span className="text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-red-500/20 border border-red-500/40 text-red-300">
                {threatsCount} Active
              </span>
            )}
          </div>
          <p className="hidden sm:block text-[11px] text-slate-400 truncate">
            {currentMeta.subtitle}
          </p>
        </div>
      </div>

      {/* Right: Quick Command Actions & Telemetry Pills */}
      <div className="flex items-center gap-2 shrink-0">
        {/* Quick Jump Button */}
        <button
          onClick={() => onTabChange(activeTab === 'scanner' ? 'eicar' : 'scanner')}
          className="hidden md:flex items-center gap-2 px-2.5 py-1 rounded-lg bg-slate-900/80 border border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700 text-xs transition-colors"
          title="Jump between Scanner & EICAR Test Lab"
        >
          <Search className="w-3 h-3 text-slate-500" />
          <span className="text-[11px]">{activeTab === 'scanner' ? 'Test Lab' : 'Back to Scanner'}</span>
        </button>

        {/* RAM Telemetry Pill */}
        {memoryUsageMb !== undefined && (
          <button
            onClick={() => onTabChange('optimizer')}
            className="hidden sm:flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-900/80 border border-slate-800 text-[11px] font-mono text-slate-300 hover:border-slate-700 transition-colors"
            title="Live RAM Usage & Speedup"
          >
            <Cpu className="w-3 h-3 text-cyan-400" />
            <span>{memoryUsageMb} MB</span>
            {ecoMode && <span className="text-teal-400 font-bold">· ECO</span>}
          </button>
        )}

        {/* AI Engine Mode Pill */}
        <button
          onClick={() => onTabChange('ai-hunter')}
          className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs font-mono transition-colors ${
            hasAIKey
              ? 'bg-emerald-950/50 border-emerald-700/50 text-emerald-300 hover:bg-emerald-950/80'
              : 'bg-slate-900/80 border-slate-800 text-slate-300 hover:border-slate-700'
          }`}
          title={hasAIKey ? 'Gemini Cloud + Offline Neural AI Active' : 'Offline Neural-Heuristic AI Active'}
        >
          <span className={`w-1.5 h-1.5 rounded-full ${hasAIKey ? 'bg-emerald-400' : 'bg-cyan-400'}`} />
          <span className="hidden sm:inline font-sans font-semibold text-[11px]">
            {hasAIKey ? 'Hybrid Cloud AI' : 'Offline AI'}
          </span>
        </button>

        {/* Shields Shortcut */}
        <button
          onClick={() => onTabChange('settings')}
          className={`p-1.5 rounded-lg border transition-colors ${
            activeTab === 'settings'
              ? 'bg-blue-600/20 border-blue-500/40 text-blue-300'
              : 'bg-slate-900/80 border-slate-800 text-slate-400 hover:text-slate-100'
          }`}
          title="Engine Settings"
        >
          <Settings className="w-4 h-4" />
        </button>

        {/* Primary 3D Action CTA */}
        <button
          onClick={onTriggerFolderScan}
          disabled={isScanning}
          className="btn-3d-primary flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white rounded-lg disabled:opacity-50 whitespace-nowrap shrink-0"
        >
          {isScanning ? (
            <ShieldCheck className="w-3.5 h-3.5 animate-spin" />
          ) : (
            <FolderSearch className="w-3.5 h-3.5" />
          )}
          <span>{isScanning ? 'Scanning…' : 'Scan Options'}</span>
        </button>
      </div>
    </header>
  );
};

