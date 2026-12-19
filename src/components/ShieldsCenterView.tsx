import React, { useState, useEffect, useMemo } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  FileCode,
  Activity,
  Lock,
  Globe,
  Usb,
  Cpu,
  Zap,
  Leaf,
  CheckCircle2,
  RefreshCw,
  XCircle,
  AlertTriangle,
  Monitor,
  ChevronRight,
  ChevronDown,
  Layers,
  Layers2,
  Smartphone,
  ClipboardCheck,
} from 'lucide-react';
import type { ShieldStatus } from '../engine/types.ts';
import {
  getLiveWindowsStats,
  getLiveWindowsProcesses,
  killLiveProcess,
  fetchMicrosoftDefenderStatus,
  syncMicrosoftDefender,
  fetchRealTimeGuardStatus,
  scanConnectedUsbAndPhones,
  type WindowsSystemStats,
  type WindowsProcess,
  type MicrosoftDefenderStatus,
  type RealTimeGuardStatus,
} from '../engine/windowsApi.ts';

const PROTECTED_UI_PROCESSES = new Set([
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

function isProtectedUiProcess(name: string, procPath: string = ''): boolean {
  const lowName = (name || '').toLowerCase();
  const lowPath = (procPath || '').toLowerCase().replace(/\//g, '\\');
  if (PROTECTED_UI_PROCESSES.has(lowName)) return true;
  if (
    lowPath.includes('aegisshield') ||
    lowPath.includes('antigravity') ||
    lowPath.includes('\\.antigravity\\') ||
    lowPath.includes('\\.gemini\\') ||
    lowPath.includes('\\windows defender\\') ||
    /\\temp\\is-[a-z0-9]+\.tmp(?:\\|$)/i.test(lowPath)
  ) {
    return true;
  }
  return false;
}

interface ShieldsCenterViewProps {
  shields: ShieldStatus;
  onToggleShield: (key: keyof ShieldStatus) => void;
  memoryUsageMb: number;
}

export const ShieldsCenterView: React.FC<ShieldsCenterViewProps> = ({
  shields,
  onToggleShield,
  memoryUsageMb,
}) => {
  const [systemStats, setSystemStats] = useState<WindowsSystemStats | null>(null);
  const [processes, setProcesses] = useState<WindowsProcess[]>([]);
  const [loadingProcs, setLoadingProcs] = useState(false);
  const [killingPid, setKillingPid] = useState<number | null>(null);
  const [killToast, setKillToast] = useState<string | null>(null);

  // Microsoft Defender Dual-Shield Coexistence State
  const [defenderStatus, setDefenderStatus] = useState<MicrosoftDefenderStatus | null>(null);
  const [syncingDefender, setSyncingDefender] = useState(false);
  const [defenderToast, setDefenderToast] = useState<string | null>(null);
  const [realTimeGuard, setRealTimeGuard] = useState<RealTimeGuardStatus | null>(null);
  const [scanningUsb, setScanningUsb] = useState(false);

  const handleScanUsbPhonesNow = async () => {
    setScanningUsb(true);
    try {
      const res = await scanConnectedUsbAndPhones();
      if (res.guard) setRealTimeGuard(res.guard);
    } catch {}
    finally {
      setScanningUsb(false);
    }
  };

  // Grouping & Collapsible state for identical application processes (Task Manager Stack mode)
  const [stackSameApps, setStackSameApps] = useState(true);
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(new Set());

  // Group processes by clean application name
  const groupedProcesses = useMemo(() => {
    if (!stackSameApps) return null;
    const map = new Map<string, WindowsProcess[]>();
    for (const p of processes) {
      const cleanName = (p.name || 'Unknown Task').trim();
      const existing = map.get(cleanName) || [];
      existing.push(p);
      map.set(cleanName, existing);
    }

    const groups: {
      name: string;
      instances: WindowsProcess[];
      totalMemoryMb: number;
      isSuspicious: boolean;
      company?: string;
      primaryPath: string;
    }[] = [];

    for (const [name, list] of map.entries()) {
      const totalMem = list.reduce((acc, curr) => acc + (curr.memoryMb || 0), 0);
      const isSusp = list.some((p) => p.isSuspicious);
      const company = list.find((p) => p.company && p.company !== 'Unknown')?.company || list[0].company;
      const primaryPath = list.find((p) => p.path && !p.path.includes('Protected'))?.path || list[0].path;

      groups.push({
        name,
        instances: list.sort((a, b) => (b.memoryMb || 0) - (a.memoryMb || 0)),
        totalMemoryMb: totalMem,
        isSuspicious: isSusp,
        company,
        primaryPath,
      });
    }

    // Sort groups by total memory consumption descending
    return groups.sort((a, b) => b.totalMemoryMb - a.totalMemoryMb);
  }, [processes, stackSameApps]);

  const toggleGroup = (groupName: string) => {
    setExpandedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(groupName)) {
        next.delete(groupName);
      } else {
        next.add(groupName);
      }
      return next;
    });
  };

  const handleKillGroup = async (groupName: string, instances: WindowsProcess[]) => {
    setKillToast(`Terminating all ${instances.length} instances of ${groupName}…`);
    const pidsToKill = instances.map((i) => i.pid);
    for (const pid of pidsToKill) {
      try {
        await killLiveProcess(pid);
      } catch {}
    }
    setProcesses((prev) => prev.filter((p) => !pidsToKill.includes(p.pid)));
    setKillToast(`Terminated ${instances.length} instance(s) of ${groupName}.`);
    setTimeout(() => setKillToast(null), 4000);
  };

  const loadData = async () => {
    try {
      const stats = await getLiveWindowsStats();
      if (stats) setSystemStats(stats);
    } catch {}

    try {
      const def = await fetchMicrosoftDefenderStatus();
      if (def) setDefenderStatus(def);
    } catch {}

    try {
      const rtg = await fetchRealTimeGuardStatus();
      if (rtg) setRealTimeGuard(rtg);
    } catch {}

    setLoadingProcs(true);
    try {
      const procList = await getLiveWindowsProcesses();
      setProcesses(procList);
    } catch (err) {
      console.warn('Failed to load processes:', err);
    } finally {
      setLoadingProcs(false);
    }
  };

  const handleSyncDefender = async () => {
    setSyncingDefender(true);
    try {
      const res = await syncMicrosoftDefender();
      setDefenderToast(res.message);
      const def = await fetchMicrosoftDefenderStatus();
      if (def) setDefenderStatus(def);
    } catch (err: any) {
      setDefenderToast(`Defender sync note: ${err.message}`);
    } finally {
      setSyncingDefender(false);
      setTimeout(() => setDefenderToast(null), 5000);
    }
  };

  useEffect(() => {
    loadData();
    const timer = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      getLiveWindowsStats().then((s) => s && setSystemStats(s));
    }, 10000);
    return () => clearInterval(timer);
  }, []);

  const handleKillProcess = async (proc: WindowsProcess) => {
    setKillingPid(proc.pid);
    try {
      const res = await killLiveProcess(proc.pid);
      setKillToast(`Neutralized: ${proc.name} (PID: ${proc.pid}) - ${res.message}`);
      setProcesses((prev) => prev.filter((p) => p.pid !== proc.pid));
    } catch (err: any) {
      setKillToast(`Could not kill process: ${err.message}`);
    } finally {
      setKillingPid(null);
      setTimeout(() => setKillToast(null), 4000);
    }
  };

  const suspiciousProcs = processes.filter((p) => p.isSuspicious);

  return (
    <div className="space-y-3.5">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-2.5 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-bold text-slate-100">Live Windows Defense Shields & Process Guard</h2>
            <span className="text-[10px] font-mono text-emerald-400 font-semibold">[AegisShield Cyber Architecture]</span>
          </div>
          <p className="text-[11px] text-slate-400 mt-0.5 max-w-2xl">
            Monitors real Windows subsystems in the background: active process memory, DLL injection hooks, and live running tasks.
          </p>
        </div>

        {/* Live Resource Footprint Meter from Windows */}
        <div className="flex items-center gap-4 bg-slate-900 border border-slate-800 px-4 py-2 rounded-xl text-xs font-mono self-start sm:self-auto">
          <div className="flex items-center gap-2">
            <Cpu className="w-4 h-4 text-emerald-400" />
            <span className="text-slate-400">Host:</span>
            <span className="text-emerald-400 font-bold">{systemStats?.os.hostname || 'Windows PC'}</span>
          </div>
          <span className="text-slate-700">|</span>
          <div className="flex items-center gap-2">
            <Zap className="w-4 h-4 text-blue-400" />
            <span className="text-slate-400">RAM:</span>
            <span className="text-slate-200 font-bold tabular-nums">
              {systemStats ? `${systemStats.memory.usedMb} / ${systemStats.memory.totalMb} MB (${systemStats.memory.usedPercent}%)` : `${memoryUsageMb} MB`}
            </span>
          </div>
        </div>
      </div>

      {killToast && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-800/50 rounded-lg text-emerald-300 text-xs flex items-center gap-2 animate-in fade-in">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{killToast}</span>
        </div>
      )}

      {/* Shields Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {/* 1. File Shield */}
        <div className="p-5 bg-slate-950/70 border border-slate-800 rounded-xl space-y-3 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between">
              <div className="w-9 h-9 rounded-lg bg-blue-600/15 border border-blue-500/30 flex items-center justify-center text-blue-400">
                <FileCode className="w-4 h-4" />
              </div>
              <button
                onClick={() => onToggleShield('fileShield')}
                className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                  shields.fileShield ? 'bg-blue-600' : 'bg-slate-700'
                }`}
              >
                <div
                  className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                    shields.fileShield ? 'left-5' : 'left-1'
                  }`}
                />
              </button>
            </div>
            <h3 className="text-sm font-bold text-slate-100 mt-3">Active File Shield</h3>
            <p className="text-xs text-slate-400 mt-1">
              Scans executables and scripts the moment they are copied, downloaded, or accessed in user folders.
            </p>
          </div>
          <div className="pt-2 border-t border-slate-800/60 text-[11px] font-mono text-slate-400 flex items-center justify-between">
            <span>Status:</span>
            <span className={shields.fileShield ? 'text-emerald-400 font-bold' : 'text-slate-500'}>
              {shields.fileShield ? 'Guarding' : 'Disabled'}
            </span>
          </div>
        </div>

        {/* 2. Behavior Shield */}
        <div className="p-5 bg-slate-950/70 border border-slate-800 rounded-xl space-y-3 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between">
              <div className="w-9 h-9 rounded-lg bg-red-600/15 border border-red-500/30 flex items-center justify-center text-red-400">
                <Activity className="w-4 h-4" />
              </div>
              <button
                onClick={() => onToggleShield('behaviorShield')}
                className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                  shields.behaviorShield ? 'bg-red-600' : 'bg-slate-700'
                }`}
              >
                <div
                  className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                    shields.behaviorShield ? 'left-5' : 'left-1'
                  }`}
                />
              </button>
            </div>
            <h3 className="text-sm font-bold text-slate-100 mt-3">Behavior & Injection Shield</h3>
            <p className="text-xs text-slate-400 mt-1">
              Monitors for zero-day process hollowing (<code className="text-slate-300">VirtualAllocEx</code>, <code className="text-slate-300">CreateRemoteThread</code>) and keylogger hooks.
            </p>
          </div>
          <div className="pt-2 border-t border-slate-800/60 text-[11px] font-mono text-slate-400 flex items-center justify-between">
            <span>Status:</span>
            <span className={shields.behaviorShield ? 'text-emerald-400 font-bold' : 'text-slate-500'}>
              {shields.behaviorShield ? 'Active Monitoring' : 'Disabled'}
            </span>
          </div>
        </div>

        {/* 3. Ransomware Shield */}
        <div className="p-5 bg-slate-950/70 border border-slate-800 rounded-xl space-y-3 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between">
              <div className="w-9 h-9 rounded-lg bg-amber-600/15 border border-amber-500/30 flex items-center justify-center text-amber-400">
                <Lock className="w-4 h-4" />
              </div>
              <button
                onClick={() => onToggleShield('ransomwareShield')}
                className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                  shields.ransomwareShield ? 'bg-amber-600' : 'bg-slate-700'
                }`}
              >
                <div
                  className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                    shields.ransomwareShield ? 'left-5' : 'left-1'
                  }`}
                />
              </button>
            </div>
            <h3 className="text-sm font-bold text-slate-100 mt-3">Ransomware Trap Shield</h3>
            <p className="text-xs text-slate-400 mt-1">
              Shannon entropy watchdog traps unauthorized mass file encryption and blocks shadow copy deletion commands.
            </p>
          </div>
          <div className="pt-2 border-t border-slate-800/60 text-[11px] font-mono text-slate-400 flex items-center justify-between">
            <span>Status:</span>
            <span className={shields.ransomwareShield ? 'text-emerald-400 font-bold' : 'text-slate-500'}>
              {shields.ransomwareShield ? 'Trap Armed' : 'Disabled'}
            </span>
          </div>
        </div>

        {/* 4. Web & Phishing Shield */}
        <div className="p-5 bg-slate-950/70 border border-slate-800 rounded-xl space-y-3 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between">
              <div className="w-9 h-9 rounded-lg bg-purple-600/15 border border-purple-500/30 flex items-center justify-center text-purple-400">
                <Globe className="w-4 h-4" />
              </div>
              <button
                onClick={() => onToggleShield('webShield')}
                className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                  shields.webShield ? 'bg-purple-600' : 'bg-slate-700'
                }`}
              >
                <div
                  className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                    shields.webShield ? 'left-5' : 'left-1'
                  }`}
                />
              </button>
            </div>
            <h3 className="text-sm font-bold text-slate-100 mt-3">Web & Phishing Shield</h3>
            <p className="text-xs text-slate-400 mt-1">
              Stops navigation to phishing portals, typosquatted Microsoft/Google domains, and drive-by download hosts.
            </p>
          </div>
          <div className="pt-2 border-t border-slate-800/60 text-[11px] font-mono text-slate-400 flex items-center justify-between">
            <span>Status:</span>
            <span className={shields.webShield ? 'text-emerald-400 font-bold' : 'text-slate-500'}>
              {shields.webShield ? 'Filtering Traffic' : 'Disabled'}
            </span>
          </div>
        </div>

        {/* 5. USB Auto-Scan Shield */}
        <div className="p-5 bg-slate-950/70 border border-slate-800 rounded-xl space-y-3 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between">
              <div className="w-9 h-9 rounded-lg bg-emerald-600/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
                <Usb className="w-4 h-4" />
              </div>
              <button
                onClick={() => onToggleShield('usbShield')}
                className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                  shields.usbShield ? 'bg-emerald-600' : 'bg-slate-700'
                }`}
              >
                <div
                  className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                    shields.usbShield ? 'left-5' : 'left-1'
                  }`}
                />
              </button>
            </div>
            <h3 className="text-sm font-bold text-slate-100 mt-3">USB & Removable Drive Shield</h3>
            <p className="text-xs text-slate-400 mt-1">
              Prompts automatic scans when flash drives or external HDDs are connected, neutralizing autorun scripts.
            </p>
          </div>
          <div className="pt-2 border-t border-slate-800/60 text-[11px] font-mono text-slate-400 flex items-center justify-between">
            <span>Status:</span>
            <span className={shields.usbShield ? 'text-emerald-400 font-bold' : 'text-slate-500'}>
              {shields.usbShield ? 'Watchdog Active' : 'Disabled'}
            </span>
          </div>
        </div>

        {/* 6. ClickFix & Clipboard Hijack Shield */}
        <div className="p-5 bg-slate-950/70 border border-slate-800 rounded-xl space-y-3 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between">
              <div className="w-9 h-9 rounded-lg bg-indigo-600/15 border border-indigo-500/30 flex items-center justify-center text-indigo-400">
                <ClipboardCheck className="w-4 h-4" />
              </div>
              <button
                onClick={() => onToggleShield('clipboardShield')}
                className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                  shields.clipboardShield !== false ? 'bg-indigo-600' : 'bg-slate-700'
                }`}
              >
                <div
                  className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                    shields.clipboardShield !== false ? 'left-5' : 'left-1'
                  }`}
                />
              </button>
            </div>
            <h3 className="text-sm font-bold text-slate-100 mt-3">ClickFix &amp; Clipboard Hijack Shield</h3>
            <p className="text-xs text-slate-400 mt-1">
              Stops hidden Win+R PowerShell/MSHTA lures and silent crypto address swap malware directly on the Windows clipboard offline.
            </p>
          </div>
          <div className="pt-2 border-t border-slate-800/60 text-[11px] font-mono text-slate-400 flex items-center justify-between">
            <span>Status:</span>
            <span className={shields.clipboardShield !== false ? 'text-indigo-400 font-bold' : 'text-slate-500'}>
              {shields.clipboardShield !== false ? 'Clipboard Guarded' : 'Disabled'}
            </span>
          </div>
        </div>

        {/* 7. Eco-Throttle Mode */}
        <div className="p-5 bg-slate-950/70 border border-slate-800 rounded-xl space-y-3 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between">
              <div className="w-9 h-9 rounded-lg bg-teal-600/15 border border-teal-500/30 flex items-center justify-center text-teal-400">
                <Leaf className="w-4 h-4" />
              </div>
              <button
                onClick={() => onToggleShield('ecoMode')}
                className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ${
                  shields.ecoMode ? 'bg-teal-600' : 'bg-slate-700'
                }`}
              >
                <div
                  className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                    shields.ecoMode ? 'left-5' : 'left-1'
                  }`}
                />
              </button>
            </div>
            <h3 className="text-sm font-bold text-slate-100 mt-3">Eco-Throttle & Battery Saver</h3>
            <p className="text-xs text-slate-400 mt-1">
              Limits scanner processing to micro-batches, preventing CPU spikes so gaming and work remain 100% smooth.
            </p>
          </div>
          <div className="pt-2 border-t border-slate-800/60 text-[11px] font-mono text-slate-400 flex items-center justify-between">
            <span>Status:</span>
            <span className={shields.ecoMode ? 'text-teal-400 font-bold' : 'text-slate-500'}>
              {shields.ecoMode ? 'Eco-Throttling ON' : 'Full Power'}
            </span>
          </div>
        </div>
      </div>

      {/* Microsoft Defender & AegisShield Dual-Shield Coexistence Bridge */}
      <div className="p-4 bg-gradient-to-r from-blue-950/30 via-slate-900 to-indigo-950/30 border border-blue-500/20 rounded-xl space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="w-9 h-9 rounded-lg bg-blue-600/20 border border-blue-400/30 flex items-center justify-center text-blue-400 shrink-0 mt-0.5">
              <ShieldCheck className="w-5 h-5 text-blue-400" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-xs font-bold text-slate-100">Microsoft Defender & AegisShield Dual-Guard Bridge</h3>
                <span className={`px-2 py-0.5 text-[10px] font-mono rounded border font-semibold ${
                  defenderStatus?.mutualTrustSynced
                    ? 'bg-emerald-950/80 border-emerald-700 text-emerald-300'
                    : 'bg-amber-950/80 border-amber-700 text-amber-300'
                }`}>
                  {defenderStatus?.mutualTrustSynced ? 'CFA & Exclusions: TRUSTED' : 'Click Sync to Authorize CFA & Exclusions'}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 mt-0.5 max-w-2xl">
                Runs cooperatively alongside Microsoft Defender (similar to Malwarebytes Coexistence Mode). Authorizes <code className="text-slate-300">AegisShield.exe</code> in Defender Process Exclusions and Controlled Folder Access (<code className="text-slate-300">CFA Allowed Apps</code>) so Defender never blocks AegisShield actions.
              </p>
            </div>
          </div>

          <button
            onClick={handleSyncDefender}
            disabled={syncingDefender}
            className="flex items-center gap-2 px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-medium transition-colors shrink-0 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${syncingDefender ? 'animate-spin' : ''}`} />
            <span>{syncingDefender ? 'Synchronizing...' : 'Sync Defender Trust'}</span>
          </button>
        </div>

        {defenderToast && (
          <div className="p-2.5 bg-blue-950/60 border border-blue-800/60 rounded-lg text-blue-300 text-xs flex items-center gap-2 animate-in fade-in">
            <CheckCircle2 className="w-4 h-4 text-blue-400 shrink-0" />
            <span>{defenderToast}</span>
          </div>
        )}

        {/* Live Defender Status Metrics */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2 border-t border-slate-800/60 font-mono text-xs">
          <div className="bg-slate-950/60 p-2 rounded-lg border border-slate-800/50">
            <span className="text-[10px] text-slate-400 block">Defender Running Mode</span>
            <span className="text-emerald-400 font-bold flex items-center gap-1 mt-0.5">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>
              {defenderStatus?.runningMode || 'Normal'} ({defenderStatus?.realTimeProtectionEnabled ? 'Armed' : 'Standby'})
            </span>
          </div>
          <div className="bg-slate-950/60 p-2 rounded-lg border border-slate-800/50">
            <span className="text-[10px] text-slate-400 block">Controlled Folder Access</span>
            <span className={`font-semibold mt-0.5 block truncate ${
              !defenderStatus?.controlledFolderAccessEnabled || defenderStatus?.cfaAllowedApp ? 'text-emerald-400' : 'text-amber-400'
            }`}>
              {!defenderStatus?.controlledFolderAccessEnabled
                ? 'Disabled on OS'
                : defenderStatus?.cfaAllowedApp
                ? 'AegisShield Allowed'
                : 'Needs Sync (Click Above)'}
            </span>
          </div>
          <div className="bg-slate-950/60 p-2 rounded-lg border border-slate-800/50">
            <span className="text-[10px] text-slate-400 block">Process Exclusion</span>
            <span className={`font-semibold mt-0.5 block truncate ${defenderStatus?.processExcluded ? 'text-emerald-400' : 'text-amber-400'}`}>
              {defenderStatus?.processExcluded ? 'AegisShield.exe Trusted' : 'Pending Admin Sync'}
            </span>
          </div>
          <div className="bg-slate-950/60 p-2 rounded-lg border border-slate-800/50">
            <span className="text-[10px] text-slate-400 block">Signatures Build</span>
            <span className="text-slate-200 font-semibold mt-0.5 block truncate">
              {defenderStatus?.signatureVersion || '1.463.9.0'}
            </span>
          </div>
        </div>
      </div>

      {/* Real-Time Offline Background Shield Telemetry */}
      {realTimeGuard && (
        <div className="p-4 bg-slate-950/80 border border-emerald-500/25 rounded-xl space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-xs font-bold text-slate-100 flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <span>Real-Time Offline Background Protection Telemetry</span>
                <span className="px-2 py-0.5 text-[10px] font-mono rounded bg-emerald-950/80 border border-emerald-800 text-emerald-300 font-semibold">
                  {realTimeGuard.running ? 'OFFLINE DAEMON ARMED' : 'STANDBY'}
                </span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Continuously monitors user Downloads, Desktop, Documents, Temp, Ransomware Canary decoys, and USB drives completely offline.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 font-mono text-xs">
            <div className="bg-slate-900/70 p-2 rounded-lg border border-slate-800/60">
              <span className="text-[10px] text-slate-400 block">Watched Paths</span>
              <span className="text-slate-100 font-bold">{realTimeGuard.watchedDirectories.length} Active Folders</span>
            </div>
            <div className="bg-slate-900/70 p-2 rounded-lg border border-slate-800/60">
              <span className="text-[10px] text-slate-400 block">Ransomware Canaries</span>
              <span className="text-amber-400 font-bold">{realTimeGuard.canaryFiles.length} Decoy Traps Armed</span>
            </div>
            <div className="bg-slate-900/70 p-2 rounded-lg border border-slate-800/60">
              <span className="text-[10px] text-slate-400 block">Files Inspected Live</span>
              <span className="text-blue-400 font-bold">{realTimeGuard.filesInspectedCount} Scanned</span>
            </div>
            <div className="bg-slate-900/70 p-2 rounded-lg border border-slate-800/60">
              <span className="text-[10px] text-slate-400 block">Auto-Quarantined / USB</span>
              <span className="text-emerald-400 font-bold">
                {realTimeGuard.threatsQuarantinedCount} Isolated · {realTimeGuard.usbDrivesScannedCount} USB
              </span>
            </div>
            <div className="bg-slate-900/70 p-2 rounded-lg border border-slate-800/60 col-span-2 sm:col-span-1">
              <span className="text-[10px] text-slate-400 block">Web, Clip &amp; Ransom Kill</span>
              <span className="text-cyan-300 font-bold">
                {realTimeGuard.webUrlsVerifiedCount || 0} Web · {realTimeGuard.clipboardThreatsBlockedCount || 0} Clip · {realTimeGuard.ransomwareKillsCount || 0} Kills · {realTimeGuard.storageMediaType || 'SSD'}
              </span>
            </div>
          </div>

          {realTimeGuard.recentDetections && realTimeGuard.recentDetections.length > 0 && (
            <div className="space-y-1.5 pt-2 border-t border-slate-800/60">
              <span className="text-[10px] font-mono text-red-400 uppercase font-bold">Recent Real-Time Offline Interceptions</span>
              {realTimeGuard.recentDetections.slice(0, 4).map((ev) => (
                <div key={ev.id} className="flex items-center justify-between text-[11px] font-mono bg-red-950/20 border border-red-900/40 px-2.5 py-1.5 rounded">
                  <span className="text-red-300 truncate max-w-[65%]">{ev.threatName} — {ev.filePath}</span>
                  <span className="text-emerald-400 font-bold uppercase shrink-0">{ev.action}</span>
                </div>
              ))}
            </div>
          )}

          {/* Offline USB & Connected Mobile Phone Bidirectional Shield */}
          <div className="pt-3 border-t border-slate-800/80 space-y-2.5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h4 className="text-xs font-bold text-slate-100 flex items-center gap-2">
                  <Smartphone className="w-4 h-4 text-cyan-400" />
                  <span>USB &amp; Mobile Phone Bidirectional Offline Shield</span>
                  <span className="px-2 py-0.5 text-[10px] font-mono rounded bg-cyan-950/80 border border-cyan-800/60 text-cyan-300 font-semibold">
                    {realTimeGuard.autoRunDisabled ? 'AutoRun Blocked' : 'Guard Armed'}
                  </span>
                </h4>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  Blocks harmful USB/BadUSB payloads from entering Windows AND intercepts PC viruses/worms before they can spread into a connected phone or flash drive (100% offline).
                </p>
              </div>
              <button
                onClick={handleScanUsbPhonesNow}
                disabled={scanningUsb}
                className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 rounded-md transition-colors shrink-0 self-start sm:self-auto"
              >
                <Usb className={`w-3.5 h-3.5 ${scanningUsb ? 'animate-spin' : ''}`} />
                <span>{scanningUsb ? 'Inspecting Devices…' : 'Verify Connected USB & Phones'}</span>
              </button>
            </div>

            <div className="grid grid-cols-3 gap-2 font-mono text-[11px]">
              <div className="p-2 rounded bg-slate-900/70 border border-slate-800/70">
                <span className="text-[10px] text-slate-400 block">Connected Phones Protected</span>
                <span className="text-cyan-300 font-bold">{realTimeGuard.phonesProtectedCount || 0} Phone(s)</span>
              </div>
              <div className="p-2 rounded bg-slate-900/70 border border-slate-800/70">
                <span className="text-[10px] text-slate-400 block">Outbound Drive Watchers</span>
                <span className="text-emerald-400 font-bold">{realTimeGuard.usbOutboundGuardCount || 0} Drive Guard(s)</span>
              </div>
              <div className="p-2 rounded bg-slate-900/70 border border-slate-800/70">
                <span className="text-[10px] text-slate-400 block">Transfer Policy</span>
                <span className="text-emerald-300 font-bold">Two-Way Offline Filter</span>
              </div>
            </div>

            {realTimeGuard.connectedUsbPhones && realTimeGuard.connectedUsbPhones.length > 0 ? (
              <div className="space-y-1.5">
                {realTimeGuard.connectedUsbPhones.map((dev) => (
                  <div
                    key={dev.id}
                    className={`flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-2.5 rounded-lg border text-xs ${
                      dev.kind === 'bad_usb_risk'
                        ? 'bg-red-950/30 border-red-800/60'
                        : 'bg-slate-900/60 border-slate-800/80'
                    }`}
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      {dev.kind === 'phone' ? (
                        <Smartphone className="w-4 h-4 text-emerald-400 shrink-0" />
                      ) : (
                        <Usb className="w-4 h-4 text-cyan-400 shrink-0" />
                      )}
                      <div className="min-w-0">
                        <div className="font-bold text-slate-100 truncate">
                          {dev.name} {dev.driveLetter ? `(${dev.driveLetter})` : ''}
                        </div>
                        <div className="text-[10px] text-slate-400 truncate">{dev.notes}</div>
                      </div>
                    </div>
                    <span
                      className={`px-2 py-0.5 text-[10px] font-mono font-bold uppercase rounded shrink-0 self-start sm:self-center ${
                        dev.kind === 'bad_usb_risk'
                          ? 'bg-red-900/60 text-red-200'
                          : 'bg-emerald-950/80 text-emerald-300 border border-emerald-800/50'
                      }`}
                    >
                      {dev.kind === 'bad_usb_risk' ? 'BADUSB ALERT' : 'TWO-WAY PROTECTED'}
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-[11px] font-mono text-slate-400 bg-slate-900/40 border border-slate-800/60 px-3 py-2 rounded-lg">
                No removable USB flash drive or phone connected right now. Plug in any Android/iPhone or USB drive to arm real-time bidirectional transfer shielding automatically (works offline).
              </div>
            )}
          </div>
        </div>
      )}

      {/* Live Running Windows Processes & Threat Killer Section */}
      <div className="p-5 bg-slate-950/80 border border-slate-800 rounded-xl space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-800">
          <div>
            <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <Monitor className="w-4 h-4 text-blue-400" />
              <span>Live Windows Running Process Watchdog</span>
              <span className="text-[11px] font-mono font-semibold px-2 py-0.5 rounded bg-blue-950 text-blue-300 border border-blue-800/50">
                {processes.length} Processes Active
              </span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Live inspection of active Windows tasks. Flagged processes executing from temporary folders can be terminated immediately with TaskKill.
            </p>
          </div>

          <div className="flex items-center gap-2 self-start sm:self-auto">
            <button
              onClick={() => setStackSameApps(!stackSameApps)}
              className={`flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-md transition-colors ${
                stackSameApps
                  ? 'bg-blue-600/20 text-blue-300 border border-blue-500/40 hover:bg-blue-600/30 font-medium'
                  : 'bg-slate-900 text-slate-400 border border-slate-700 hover:text-slate-200'
              }`}
              title="Group processes with identical application names into expandable rows"
            >
              <Layers className="w-3.5 h-3.5" />
              <span>Stack Same Apps: {stackSameApps ? 'ON' : 'OFF'}</span>
            </button>

            <button
              onClick={loadData}
              disabled={loadingProcs}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs text-slate-300 hover:text-white bg-slate-900 border border-slate-700 rounded-md transition-colors"
            >
              <RefreshCw className={`w-3 h-3 ${loadingProcs ? 'animate-spin' : ''}`} />
              <span>Refresh Process Tree</span>
            </button>
          </div>
        </div>

        {suspiciousProcs.filter((sp) => !isProtectedUiProcess(sp.name, sp.path)).length > 0 && (
          <div className="p-3 bg-red-950/30 border border-red-800/60 rounded-lg text-xs space-y-2">
            <div className="flex items-center gap-2 text-red-400 font-bold">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>Warning: {suspiciousProcs.filter((sp) => !isProtectedUiProcess(sp.name, sp.path)).length} suspicious process(es) executing from user temporary folders!</span>
            </div>
            <div className="space-y-1">
              {suspiciousProcs.filter((sp) => !isProtectedUiProcess(sp.name, sp.path)).map((sp) => (
                <div key={sp.pid} className="flex items-center justify-between font-mono bg-red-950/40 p-2 rounded">
                  <div>
                    <span className="font-bold text-red-200">{sp.name} (PID: {sp.pid})</span>
                    <div className="text-[10px] text-red-300/80 truncate max-w-xl">{sp.path}</div>
                  </div>
                  <button
                    onClick={() => handleKillProcess(sp)}
                    disabled={killingPid === sp.pid}
                    className="px-2.5 py-1 text-[11px] font-bold text-white bg-red-600 hover:bg-red-500 rounded transition-colors shrink-0"
                  >
                    {killingPid === sp.pid ? 'Killing…' : 'Kill Malicious Process'}
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Process Table Preview with Task Manager-Style Grouping */}
        <div className="overflow-x-auto max-h-80 overflow-y-auto rounded-lg border border-slate-800/80">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase tracking-wider sticky top-0 z-10 border-b border-slate-800 shadow-sm">
              <tr>
                <th className="py-2.5 px-3 bg-slate-950">Process Name</th>
                <th className="py-2.5 px-3 bg-slate-950">PID</th>
                <th className="py-2.5 px-3 bg-slate-950">RAM</th>
                <th className="py-2.5 px-3 bg-slate-950">Publisher</th>
                <th className="py-2.5 px-3 bg-slate-950">Executable Path</th>
                <th className="py-2.5 px-3 text-right bg-slate-950">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 bg-slate-950/40">
              {stackSameApps && groupedProcesses ? (
                groupedProcesses.map((group) => {
                  const isExpanded = expandedGroups.has(group.name);
                  const isMulti = group.instances.length > 1;

                  if (isMulti) {
                    return (
                      <React.Fragment key={group.name}>
                        {/* Parent Collapsible Group Row */}
                        <tr
                          onClick={() => toggleGroup(group.name)}
                          className={`hover:bg-slate-900/60 transition-colors cursor-pointer select-none ${
                            group.isSuspicious ? 'bg-red-950/20' : 'bg-slate-900/30'
                          }`}
                        >
                          <td className="py-2 px-3 font-semibold text-slate-100 flex items-center gap-2">
                            <span className="p-0.5 text-blue-400 transition-transform duration-200">
                              <ChevronRight
                                className={`w-3.5 h-3.5 transition-transform duration-200 ${
                                  isExpanded ? 'rotate-90 text-blue-300' : 'text-blue-500'
                                }`}
                              />
                            </span>
                            {group.isSuspicious && (
                              <AlertTriangle className="w-3.5 h-3.5 text-red-400 shrink-0" />
                            )}
                            <span className="text-slate-100 font-bold">{group.name}</span>
                            <span className="px-1.5 py-0.2 rounded-full bg-blue-950 border border-blue-700/60 text-blue-300 font-bold font-mono text-[10px]">
                              {group.instances.length}
                            </span>
                          </td>
                          <td className="py-2 px-3 text-slate-400 text-[11px]">
                            {group.instances.length} Instances
                          </td>
                          <td className="py-2 px-3 text-blue-400 font-bold tabular-nums">
                            {group.totalMemoryMb.toFixed(1)} MB
                          </td>
                          <td className="py-2 px-3 text-slate-300 truncate max-w-[120px]">
                            {group.company || 'Unknown / Unsigned'}
                          </td>
                          <td
                            className="py-2 px-3 text-slate-400 truncate max-w-[240px] text-[10px]"
                            title={group.primaryPath}
                          >
                            {group.primaryPath}
                          </td>
                          <td className="py-2 px-3 text-right">
                            {isProtectedUiProcess(group.name, group.primaryPath) ? (
                              <span className="px-2 py-0.5 text-[10px] font-semibold text-emerald-400 bg-emerald-950/60 border border-emerald-700/50 rounded whitespace-nowrap">
                                Protected
                              </span>
                            ) : (
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleKillGroup(group.name, group.instances);
                                }}
                                className="px-2 py-0.5 text-[10px] font-semibold text-red-400 hover:text-white hover:bg-red-600 border border-red-700/60 rounded transition-colors whitespace-nowrap"
                                title={`Terminate all ${group.instances.length} running instances`}
                              >
                                Terminate All ({group.instances.length})
                              </button>
                            )}
                          </td>
                        </tr>

                        {/* Child Sub-Process Rows when Expanded */}
                        {isExpanded &&
                          group.instances.map((proc) => (
                            <tr
                              key={proc.pid}
                              className="bg-slate-950/80 hover:bg-slate-900/40 transition-colors text-slate-300 border-l-2 border-blue-500/40"
                            >
                              <td className="py-1.5 px-3 pl-8 text-slate-300 flex items-center gap-2 text-[11px]">
                                <span className="text-slate-600 font-mono">↳</span>
                                <span className="text-slate-400">Instance (PID: {proc.pid})</span>
                              </td>
                              <td className="py-1.5 px-3 text-slate-400 font-mono text-[11px]">
                                {proc.pid}
                              </td>
                              <td className="py-1.5 px-3 text-blue-300/90 font-mono text-[11px] tabular-nums">
                                {proc.memoryMb.toFixed(1)} MB
                              </td>
                              <td className="py-1.5 px-3 text-slate-400 truncate max-w-[120px] text-[11px]">
                                {proc.company || group.company}
                              </td>
                              <td
                                className="py-1.5 px-3 text-slate-400 truncate max-w-[240px] text-[10px]"
                                title={proc.path}
                              >
                                {proc.path}
                              </td>
                              <td className="py-1.5 px-3 text-right">
                                {isProtectedUiProcess(proc.name, proc.path) ? (
                                  <span className="px-2 py-0.5 text-[10px] font-semibold text-emerald-400 bg-emerald-950/60 border border-emerald-800/50 rounded">
                                    Protected
                                  </span>
                                ) : (
                                  <button
                                    onClick={() => handleKillProcess(proc)}
                                    disabled={killingPid === proc.pid}
                                    className="px-2 py-0.5 text-[10px] text-red-400 hover:text-white hover:bg-red-600 border border-red-800/50 rounded transition-colors"
                                    title="Terminate individual sub-process"
                                  >
                                    {killingPid === proc.pid ? 'Killing…' : 'Terminate'}
                                  </button>
                                )}
                              </td>
                            </tr>
                          ))}
                      </React.Fragment>
                    );
                  }

                  // Single-instance process row
                  const proc = group.instances[0];
                  return (
                    <tr
                      key={proc.pid}
                      className={`hover:bg-slate-900/50 transition-colors ${
                        proc.isSuspicious ? 'bg-red-950/15' : ''
                      }`}
                    >
                      <td className="py-2 px-3 font-semibold text-slate-200 flex items-center gap-1.5 pl-6">
                        {proc.isSuspicious && (
                          <AlertTriangle className="w-3.5 h-3.5 text-red-400 shrink-0" />
                        )}
                        <span>{proc.name}</span>
                      </td>
                      <td className="py-2 px-3 text-slate-400">{proc.pid}</td>
                      <td className="py-2 px-3 text-blue-400 tabular-nums">
                        {proc.memoryMb.toFixed(1)} MB
                      </td>
                      <td className="py-2 px-3 text-slate-400 truncate max-w-[120px]">
                        {proc.company}
                      </td>
                      <td
                        className="py-2 px-3 text-slate-400 truncate max-w-[240px] text-[10px]"
                        title={proc.path}
                      >
                        {proc.path}
                      </td>
                      <td className="py-2 px-3 text-right">
                        {isProtectedUiProcess(proc.name, proc.path) ? (
                          <span className="px-2 py-0.5 text-[10px] font-semibold text-emerald-400 bg-emerald-950/60 border border-emerald-700/50 rounded">
                            Protected
                          </span>
                        ) : (
                          <button
                            onClick={() => handleKillProcess(proc)}
                            disabled={killingPid === proc.pid}
                            className="px-2 py-0.5 text-[10px] text-red-400 hover:text-white hover:bg-red-600 border border-red-700/60 rounded transition-colors"
                            title="Terminate process via TaskKill"
                          >
                            {killingPid === proc.pid ? 'Killing…' : 'Terminate'}
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              ) : (
                processes.slice(0, 40).map((proc) => (
                  <tr
                    key={proc.pid}
                    className={`hover:bg-slate-900/50 transition-colors ${
                      proc.isSuspicious ? 'bg-red-950/15' : ''
                    }`}
                  >
                    <td className="py-2 px-3 font-semibold text-slate-200 flex items-center gap-1.5">
                      {proc.isSuspicious && (
                        <AlertTriangle className="w-3.5 h-3.5 text-red-400 shrink-0" />
                      )}
                      <span>{proc.name}</span>
                    </td>
                    <td className="py-2 px-3 text-slate-400">{proc.pid}</td>
                    <td className="py-2 px-3 text-blue-400 tabular-nums">
                      {proc.memoryMb.toFixed(1)} MB
                    </td>
                    <td className="py-2 px-3 text-slate-400 truncate max-w-[120px]">
                      {proc.company}
                    </td>
                    <td
                      className="py-2 px-3 text-slate-400 truncate max-w-[240px] text-[10px]"
                      title={proc.path}
                    >
                      {proc.path}
                    </td>
                    <td className="py-2 px-3 text-right">
                      {isProtectedUiProcess(proc.name, proc.path) ? (
                        <span className="px-2 py-0.5 text-[10px] font-semibold text-emerald-400 bg-emerald-950/60 border border-emerald-700/50 rounded">
                          Protected
                        </span>
                      ) : (
                        <button
                          onClick={() => handleKillProcess(proc)}
                          disabled={killingPid === proc.pid}
                          className="px-2 py-0.5 text-[10px] text-red-400 hover:text-white hover:bg-red-600 border border-red-700/60 rounded transition-colors"
                          title="Terminate process via TaskKill"
                        >
                          {killingPid === proc.pid ? 'Killing…' : 'Terminate'}
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
