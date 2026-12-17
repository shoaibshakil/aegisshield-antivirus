import React, { useRef } from 'react';
import {
  FolderSearch,
  FileCheck2,
  UploadCloud,
  Play,
  Pause,
  StopCircle,
  Zap,
  Shield,
  Cpu,
  Leaf,
  HardDrive,
  Clock,
  FolderMinus,
  Trash2,
} from 'lucide-react';
import type { ScanEngineOptions, ScanMetrics, ScanResult } from '../engine/types.ts';
import type { HealthScoreBreakdown } from '../engine/healthScore.ts';
import { ScanResultsTable } from './ScanResultsTable.tsx';
import { SecurityHealthGauge } from './SecurityHealthGauge.tsx';

interface ScanDashboardProps {
  metrics: ScanMetrics;
  options: ScanEngineOptions;
  onOptionsChange: (options: ScanEngineOptions) => void;
  results: ScanResult[];
  health: HealthScoreBreakdown;
  onTriggerSystemScan: () => void;
  onTriggerFolderScan: () => void;
  onTriggerFileScan: (e: React.ChangeEvent<HTMLInputElement>) => void;
  onDropFiles: (files: FileList) => void;
  onPauseScan: () => void;
  onResumeScan: () => void;
  onCancelScan: () => void;
  onInspect: (result: ScanResult) => void;
  onQuarantine: (result: ScanResult) => void;
  onShred: (result: ScanResult) => void;
  onLoadDemoBatch: () => void;
  onOpenScanTypeModal: () => void;
  onOpenAutoScanScheduler: () => void;
  onRemediateAll: () => void;
  onWhitelistAll?: () => void;
  onCleanJunk?: () => void;
  autoCleanJunk?: boolean;
  lastAutoCleanStats?: { timestamp: number; cleanedCount: number; freedMb: number } | null;
  autoScanConfig?: { enabled: boolean; intervalDays?: number; frequency?: string; scanType?: string; nextScan?: string } | null;
  onNavigateToShields: () => void;
  onNavigateToAdvisor: () => void;
}

export const ScanDashboard: React.FC<ScanDashboardProps> = ({
  metrics,
  options,
  results,
  health,
  onTriggerSystemScan,
  onTriggerFolderScan,
  onTriggerFileScan,
  onDropFiles,
  onPauseScan,
  onResumeScan,
  onCancelScan,
  onInspect,
  onQuarantine,
  onShred,
  onLoadDemoBatch,
  onOpenScanTypeModal,
  onOpenAutoScanScheduler,
  onRemediateAll,
  onWhitelistAll,
  onCleanJunk,
  autoCleanJunk = false,
  lastAutoCleanStats,
  autoScanConfig,
  onNavigateToShields,
  onNavigateToAdvisor,
}) => {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const isScanning = metrics.status === 'scanning';
  const isPaused = metrics.status === 'paused';

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      onDropFiles(e.dataTransfer.files);
    }
  };

  return (
    <div className="space-y-3">
      {/* 1. Real-Time Security Health Score Gauge at the Top of Scanner Tab */}
      <SecurityHealthGauge
        health={health}
        onRemediateAll={onRemediateAll}
        onNavigateToShields={onNavigateToShields}
        onNavigateToAdvisor={onNavigateToAdvisor}
      />

      {/* Target Selection & Scan Choice Cards (5-Column 3D Spatial Bento Grid) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
        {/* Card 1: Full System & All Drives Scan */}
        <div
          onClick={!isScanning ? onTriggerSystemScan : undefined}
          className={`p-3 rounded-xl flex items-center gap-3 ${
            !isScanning
              ? 'card-3d-interactive cursor-pointer group'
              : 'card-3d opacity-60 cursor-not-allowed'
          }`}
        >
          <div className="w-9 h-9 rounded-xl icon-cube-3d bg-gradient-to-br from-blue-600/35 to-cyan-500/20 border border-blue-400/40 flex items-center justify-center text-blue-300 shrink-0">
            <HardDrive className="w-4 h-4" />
          </div>
          <div className="flex-1 min-w-0">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-slate-100 truncate">Scan System</span>
              <span className="text-[10px] font-mono text-cyan-400 font-bold shrink-0 ml-1">
                Start →
              </span>
            </div>
            <p className="text-[11px] text-slate-400 truncate mt-0.5">
              Drives &amp; persistence sweep
            </p>
          </div>
        </div>

        {/* Card 2: Windows Directory / Folder Scan */}
        <div
          onClick={!isScanning ? onOpenScanTypeModal : undefined}
          className={`p-3 rounded-xl flex items-center gap-3 ${
            !isScanning
              ? 'card-3d-interactive cursor-pointer group'
              : 'card-3d opacity-60 cursor-not-allowed'
          }`}
        >
          <div className="w-9 h-9 rounded-xl icon-cube-3d bg-gradient-to-br from-indigo-600/30 to-slate-800 border border-indigo-400/35 flex items-center justify-center text-indigo-300 shrink-0">
            <FolderSearch className="w-4 h-4" />
          </div>
          <div className="flex-1 min-w-0">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-slate-100 truncate">Scan Folder</span>
              <span className="text-[10px] font-mono text-slate-400 font-semibold shrink-0 ml-1">
                Pick →
              </span>
            </div>
            <p className="text-[11px] text-slate-400 truncate mt-0.5">
              Specific folder or path
            </p>
          </div>
        </div>

        {/* Card 3: Select Specific Files / Executables */}
        <div
          onClick={() => !isScanning && fileInputRef.current?.click()}
          className={`p-3 rounded-xl flex items-center gap-3 ${
            !isScanning
              ? 'card-3d-interactive cursor-pointer group'
              : 'card-3d opacity-60 cursor-not-allowed'
          }`}
        >
          <input
            ref={fileInputRef}
            type="file"
            multiple
            onChange={onTriggerFileScan}
            className="hidden"
          />
          <div className="w-9 h-9 rounded-xl icon-cube-3d bg-gradient-to-br from-sky-600/30 to-slate-800 border border-sky-400/35 flex items-center justify-center text-sky-300 shrink-0">
            <FileCheck2 className="w-4 h-4" />
          </div>
          <div className="flex-1 min-w-0">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-slate-100 truncate">Scan Files</span>
              <span className="text-[10px] font-mono text-slate-400 font-semibold shrink-0 ml-1">
                Browse →
              </span>
            </div>
            <p className="text-[11px] text-slate-400 truncate mt-0.5">
              Target `.exe`, `.lnk`, `.ps1`
            </p>
          </div>
        </div>

        {/* Card 4: Auto-Scan & Folder Exclusions */}
        <div
          onClick={onOpenAutoScanScheduler}
          className="p-3 rounded-xl card-3d-interactive flex items-center gap-3 cursor-pointer group"
        >
          <div className="w-9 h-9 rounded-xl icon-cube-3d bg-gradient-to-br from-amber-600/30 to-slate-800 border border-amber-400/35 flex items-center justify-center text-amber-300 shrink-0">
            <Clock className="w-4 h-4" />
          </div>
          <div className="flex-1 min-w-0">
            <div className="flex items-center justify-between gap-1">
              <span className="text-xs font-bold text-slate-100 shrink-0">Auto-Scan</span>
              <span
                className={`text-[10px] font-mono font-semibold shrink-0 ${
                  autoScanConfig?.enabled ? 'text-emerald-400' : 'text-amber-400'
                }`}
              >
                {autoScanConfig?.enabled
                  ? `Every ${autoScanConfig.intervalDays || 7}d`
                  : 'Setup →'}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 truncate mt-0.5">
              {autoScanConfig?.enabled
                ? autoScanConfig.nextScan
                  ? `Next: ${new Date(autoScanConfig.nextScan).toLocaleDateString()}`
                  : `Armed · ${(autoScanConfig.scanType || 'system').toUpperCase()}`
                : 'Schedule & exclusions'}
            </p>
          </div>
        </div>

        {/* Card 5: Smart Junk & Non-Important Files Cleaner */}
        <div
          onClick={onCleanJunk}
          className="p-3 rounded-xl card-3d-interactive flex items-center gap-3 cursor-pointer group"
        >
          <div className="w-9 h-9 rounded-xl icon-cube-3d bg-gradient-to-br from-emerald-600/30 to-slate-800 border border-emerald-400/35 flex items-center justify-center text-emerald-300 shrink-0">
            <Trash2 className="w-4 h-4" />
          </div>
          <div className="flex-1 min-w-0">
            <div className="flex items-center justify-between gap-1">
              <span className="text-xs font-bold text-slate-100 shrink-0">
                {autoCleanJunk ? 'Auto-Clean' : 'Clean Junk'}
              </span>
              <span className="text-[10px] font-mono text-emerald-400 font-semibold shrink-0">
                {autoCleanJunk ? 'Armed' : 'Clean →'}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 truncate mt-0.5">
              {autoCleanJunk
                ? lastAutoCleanStats
                  ? `Freed ${lastAutoCleanStats.freedMb} MB automatically`
                  : 'Running safely in background'
                : 'Purge safe temp files'}
            </p>
          </div>
        </div>
      </div>

      {/* Drag & Drop Quick Strip */}
      <div
        onDragOver={handleDragOver}
        onDrop={handleDrop}
        className="p-2.5 px-4 rounded-xl card-3d border-dashed border-slate-700/70 flex items-center justify-between gap-3 text-xs"
      >
        <div className="flex items-center gap-2 text-slate-300">
          <UploadCloud className="w-4 h-4 text-cyan-400" />
          <span>Drag and drop any binary, archive, shortcut, or folder here for instant offline + AI inspection.</span>
        </div>
        <button
          onClick={onLoadDemoBatch}
          disabled={isScanning}
          className="text-[11px] text-cyan-400 hover:text-cyan-300 underline font-mono shrink-0 disabled:opacity-50"
        >
          Load Test Batch
        </button>
      </div>


      {/* Active Scan Progress & Telemetry Strip */}
      {(isScanning || isPaused || metrics.status === 'completed') && (
        <div className="p-4 bg-slate-950/80 border border-slate-800 rounded-xl space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <div
                className={`w-2.5 h-2.5 rounded-full ${
                  isScanning ? 'bg-blue-500 animate-pulse' : isPaused ? 'bg-amber-500' : 'bg-emerald-500'
                }`}
              />
              <span className="text-xs font-bold text-slate-100 uppercase tracking-wider font-mono">
                {isScanning ? 'Engine Active: Scanning…' : isPaused ? 'Scan Paused' : 'Scan Finished'}
              </span>
              <span className="text-xs font-mono font-bold uppercase px-2 py-0.5 rounded bg-blue-950/60 border border-blue-800/40 text-blue-300">
                {metrics.scanType === 'quick' ? '⚡ Quick Scan' : '🛡️ Deep Scan'}
              </span>
              {options.ecoMode && (
                <span className="text-[10px] font-mono text-teal-400 bg-teal-950/60 border border-teal-800/40 px-1.5 py-0.5 rounded flex items-center gap-1">
                  <Leaf className="w-3 h-3" /> Eco-Throttled
                </span>
              )}
              <span className="text-xs text-slate-400 font-mono">
                ({metrics.durationSeconds.toFixed(1)}s · {metrics.scanSpeedFilesPerSec} files/s)
              </span>
            </div>

            {/* Scan Controls */}
            <div className="flex items-center gap-2">
              {isScanning && (
                <button
                  onClick={onPauseScan}
                  className="flex items-center gap-1 px-2.5 py-1 text-xs text-amber-400 hover:text-amber-300 bg-slate-900 border border-slate-800 rounded transition-colors"
                >
                  <Pause className="w-3 h-3" />
                  <span>Pause</span>
                </button>
              )}
              {isPaused && (
                <button
                  onClick={onResumeScan}
                  className="flex items-center gap-1 px-2.5 py-1 text-xs text-emerald-400 hover:text-emerald-300 bg-slate-900 border border-slate-800 rounded transition-colors"
                >
                  <Play className="w-3 h-3" />
                  <span>Resume</span>
                </button>
              )}
              {(isScanning || isPaused) && (
                <button
                  onClick={onCancelScan}
                  className="flex items-center gap-1 px-2.5 py-1 text-xs text-red-400 hover:text-red-300 bg-slate-900 border border-slate-800 rounded transition-colors"
                >
                  <StopCircle className="w-3 h-3" />
                  <span>Cancel</span>
                </button>
              )}
            </div>
          </div>

          {/* Current file path */}
          {metrics.currentFilePath && (
            <div className="text-[11px] font-mono text-slate-400 truncate bg-slate-900/60 p-2 rounded border border-slate-800/80">
              <span className="text-slate-400 mr-2">Target:</span>
              <span className="text-slate-200">{metrics.currentFilePath}</span>
            </div>
          )}

          {/* 4-KPI Strip: Files, Threats, Suspicious, Clean */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
            <div className="p-2.5 bg-slate-900/50 rounded border border-slate-800">
              <span className="text-[10px] text-slate-400 uppercase tracking-wider block">Inspected</span>
              <span className="text-sm font-bold font-mono text-slate-100 tabular-nums">
                {metrics.filesScanned}
              </span>
            </div>
            <div className="p-2.5 bg-slate-900/50 rounded border border-slate-800">
              <span className="text-[10px] text-red-400 uppercase tracking-wider block">Threats</span>
              <span className="text-sm font-bold font-mono text-red-400 tabular-nums">
                {metrics.threatsFound}
              </span>
            </div>
            <div className="p-2.5 bg-slate-900/50 rounded border border-slate-800">
              <span className="text-[10px] text-amber-400 uppercase tracking-wider block">Suspicious</span>
              <span className="text-sm font-bold font-mono text-amber-400 tabular-nums">
                {metrics.suspiciousFound}
              </span>
            </div>
            <div className="p-2.5 bg-slate-900/50 rounded border border-slate-800">
              <span className="text-[10px] text-emerald-400 uppercase tracking-wider block">Clean</span>
              <span className="text-sm font-bold font-mono text-emerald-400 tabular-nums">
                {metrics.cleanFound}
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Results Table Section */}
      <div className="space-y-2.5">
        <div className="flex items-center justify-between pb-1.5 border-b border-slate-800">
          <div className="flex items-center gap-2">
            <h2 className="text-xs font-bold text-slate-100 uppercase tracking-wider font-mono">
              Scanned Objects & Threat Diagnostics
            </h2>
            <span className="text-[11px] font-mono text-slate-400">
              ({results.length} total entries)
            </span>
          </div>

          <div className="flex items-center gap-2 text-[11px] text-slate-400 font-mono">
            <span>Depth: {options.scanDepth.toUpperCase()}</span>
            <span>·</span>
            <span>Entropy: {options.entropyThreshold.toFixed(1)}</span>
            <span>·</span>
            <span className={options.ecoMode ? 'text-teal-400' : 'text-slate-400'}>
              Eco: {options.ecoMode ? 'ON' : 'OFF'}
            </span>
          </div>
        </div>

        {results.length === 0 ? (
          <div className="py-7 px-4 text-center border border-dashed border-slate-800/80 rounded-xl bg-slate-950/20">
            <FolderSearch className="w-6 h-6 text-slate-500 mx-auto mb-1.5" />
            <h3 className="text-xs font-semibold text-slate-200">No Active Scans Recorded</h3>
            <p className="text-[11px] text-slate-400 max-w-sm mx-auto mt-0.5">
              Select a Windows directory, pick specific executable files, or visit the EICAR Test Lab to begin inspecting files.
            </p>
          </div>
        ) : (
          <ScanResultsTable
            results={results}
            onInspect={onInspect}
            onQuarantine={onQuarantine}
            onShred={onShred}
            onRemediateAll={onRemediateAll}
            onWhitelistAll={onWhitelistAll}
            onCleanJunk={onCleanJunk}
          />
        )}
      </div>
    </div>
  );
};
