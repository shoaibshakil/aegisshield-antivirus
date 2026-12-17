import React, { useState } from 'react';
import { X, Zap, Shield, Cpu, Clock, Layers, Leaf, Folder, HardDrive } from 'lucide-react';
import type { ScanType } from '../engine/types.ts';

interface ScanTypeModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSelectScan: (type: ScanType, ecoMode: boolean, customPath?: string) => void;
  onOpenAutoScanScheduler?: () => void;
  defaultEcoMode: boolean;
}

export const ScanTypeModal: React.FC<ScanTypeModalProps> = ({
  isOpen,
  onClose,
  onSelectScan,
  onOpenAutoScanScheduler,
  defaultEcoMode,
}) => {
  const [ecoMode, setEcoMode] = useState(defaultEcoMode);
  const [customPath, setCustomPath] = useState('');

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-in fade-in duration-150">
      <div className="bg-slate-900 border border-slate-800 rounded-xl max-w-3xl w-full flex flex-col shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-3.5 border-b border-slate-800 bg-slate-950/70">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-blue-600/20 border border-blue-500/30 flex items-center justify-center text-blue-400">
              <Shield className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-100">Select Windows Scan Depth & Scope</h3>
              <p className="text-xs text-slate-400">Scan entire system drives, run quick sweeps, or inspect specific folders</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-slate-100 rounded-md hover:bg-slate-800 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Scheduler & Exclusions Strip */}
        {onOpenAutoScanScheduler && (
          <div className="px-6 py-2 bg-blue-950/30 border-b border-blue-900/30 flex items-center justify-between text-xs">
            <span className="text-slate-300">
              Want scheduled scans or to whitelist folders from scanning?
            </span>
            <button
              onClick={() => {
                onClose();
                onOpenAutoScanScheduler();
              }}
              className="font-mono text-blue-400 hover:text-blue-300 font-bold underline flex items-center gap-1"
            >
              <span>Auto-Scan & Folder Exclusions →</span>
            </button>
          </div>
        )}

        {/* Custom Physical Windows Path Input */}
        <div className="px-6 pt-4">
          <label className="text-[11px] font-mono font-bold uppercase text-slate-300 block mb-1.5 flex items-center gap-1.5">
            <HardDrive className="w-3.5 h-3.5 text-blue-400" />
            <span>Target Physical Windows Path (Optional for Folder Scan)</span>
          </label>
          <div className="flex items-center gap-2">
            <input
              type="text"
              placeholder="e.g. d:\aegisshield-antivirus, C:\Users\Downloads, or leave empty for full system"
              value={customPath}
              onChange={(e) => setCustomPath(e.target.value)}
              className="flex-1 bg-slate-950 border border-slate-800 focus:border-blue-500 px-3 py-2 rounded-lg text-xs font-mono text-slate-200 placeholder-slate-500 outline-none"
            />
            {customPath && (
              <button
                onClick={() => setCustomPath('')}
                className="p-2 text-slate-400 hover:text-slate-200 text-xs font-mono"
              >
                Clear
              </button>
            )}
          </div>
        </div>

        {/* Scan Choice Cards (3 Options) */}
        <div className="p-6 grid grid-cols-1 md:grid-cols-3 gap-3.5">
          {/* Option 1: Full System & All Fixed Drives Scan */}
          <div
            onClick={() => onSelectScan('system', ecoMode)}
            className="p-4 bg-slate-950/70 border border-slate-800 hover:border-blue-500/70 rounded-xl cursor-pointer group transition-all flex flex-col justify-between space-y-3 hover:bg-slate-900/50"
          >
            <div>
              <div className="flex items-center justify-between">
                <div className="w-8 h-8 rounded-lg bg-blue-600/15 border border-blue-500/30 flex items-center justify-center text-blue-400 group-hover:scale-105 transition-transform">
                  <HardDrive className="w-4 h-4" />
                </div>
                <span className="text-[9px] font-mono font-bold uppercase text-blue-400 bg-blue-950/60 border border-blue-800/40 px-1.5 py-0.5 rounded">
                  All Fixed Drives
                </span>
              </div>

              <h4 className="text-xs font-bold text-slate-100 mt-2.5 group-hover:text-blue-300 transition-colors">
                Full System & Drives
              </h4>
              <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                Sweeps all local drives (C:\, D:\...), startup registry persistence, AppData, and memory injection vectors for Trojans, Viruses & Ransomware.
              </p>
            </div>

            <div className="pt-2 border-t border-slate-800/60 space-y-1 text-[10px] font-mono text-slate-400">
              <div>Scope: C:\, D:\, Memory Vectors</div>
              <div className="text-emerald-400">Honors Folder Exclusions</div>
            </div>

            <button
              onClick={(e) => {
                e.stopPropagation();
                onSelectScan('system', ecoMode);
              }}
              className="w-full py-1.5 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors text-center shadow-sm"
            >
              Start System Scan
            </button>
          </div>

          {/* Option 2: Quick Scan Card */}
          <div
            onClick={() => onSelectScan('quick', ecoMode, customPath || undefined)}
            className="p-4 bg-slate-950/70 border border-slate-800 hover:border-blue-500/70 rounded-xl cursor-pointer group transition-all flex flex-col justify-between space-y-3 hover:bg-slate-900/50"
          >
            <div>
              <div className="flex items-center justify-between">
                <div className="w-8 h-8 rounded-lg bg-amber-600/15 border border-amber-500/30 flex items-center justify-center text-amber-400 group-hover:scale-105 transition-transform">
                  <Zap className="w-4 h-4" />
                </div>
                <span className="text-[9px] font-mono font-bold uppercase text-amber-400 bg-amber-950/60 border border-amber-800/40 px-1.5 py-0.5 rounded">
                  Fast & Lightweight
                </span>
              </div>

              <h4 className="text-xs font-bold text-slate-100 mt-2.5 group-hover:text-amber-300 transition-colors">
                Quick Criticals Scan
              </h4>
              <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                Rapidly checks volatile memory processes, %TEMP%, %APPDATA%, and active Windows startup keys in ~15–30 seconds.
              </p>
            </div>

            <div className="pt-2 border-t border-slate-800/60 space-y-1 text-[10px] font-mono text-slate-400">
              <div>Duration: ~15–30 seconds</div>
              <div className="text-emerald-400">CPU Usage: &lt; 3%</div>
            </div>

            <button
              onClick={(e) => {
                e.stopPropagation();
                onSelectScan('quick', ecoMode, customPath || undefined);
              }}
              className="w-full py-1.5 text-xs font-semibold text-white bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors border border-slate-700 text-center"
            >
              Start Quick Scan
            </button>
          </div>

          {/* Option 3: Target Folder Scan Card */}
          <div
            onClick={() => onSelectScan('deep', ecoMode, customPath || undefined)}
            className="p-4 bg-slate-950/70 border border-slate-800 hover:border-blue-500/70 rounded-xl cursor-pointer group transition-all flex flex-col justify-between space-y-3 hover:bg-slate-900/50"
          >
            <div>
              <div className="flex items-center justify-between">
                <div className="w-8 h-8 rounded-lg bg-emerald-600/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400 group-hover:scale-105 transition-transform">
                  <Folder className="w-4 h-4" />
                </div>
                <span className="text-[9px] font-mono font-bold uppercase text-emerald-400 bg-emerald-950/60 border border-emerald-800/40 px-1.5 py-0.5 rounded">
                  Target Folder
                </span>
              </div>

              <h4 className="text-xs font-bold text-slate-100 mt-2.5 group-hover:text-emerald-300 transition-colors">
                Folder Deep Scan
              </h4>
              <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                Deep byte-level inspection of a chosen folder with Shannon entropy evaluation and polyglot shellcode detection.
              </p>
            </div>

            <div className="pt-2 border-t border-slate-800/60 space-y-1 text-[10px] font-mono text-slate-400">
              <div>Scope: Chosen Directory</div>
              <div>Depth: Full Byte Disassembly</div>
            </div>

            <button
              onClick={(e) => {
                e.stopPropagation();
                onSelectScan('deep', ecoMode, customPath || undefined);
              }}
              className="w-full py-1.5 text-xs font-semibold text-white bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors border border-slate-700 text-center"
            >
              Select Folder Scan
            </button>
          </div>
        </div>

        {/* Footer: Eco Mode Toggle for Smooth Low-Resource Performance */}
        <div className="px-6 py-3 border-t border-slate-800 bg-slate-950/80 flex items-center justify-between text-xs">
          <div className="flex items-center gap-2 text-slate-300">
            <Leaf className="w-4 h-4 text-emerald-400 shrink-0" />
            <div>
              <span className="font-semibold block text-slate-200">Eco-Throttle Mode (Low CPU & RAM)</span>
              <span className="text-[11px] text-slate-400">Throttles scanner thread micro-sleeps to keep Windows running completely smoothly.</span>
            </div>
          </div>

          <button
            onClick={() => setEcoMode(!ecoMode)}
            className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ml-4 ${
              ecoMode ? 'bg-emerald-600' : 'bg-slate-700'
            }`}
          >
            <div
              className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                ecoMode ? 'left-5' : 'left-1'
              }`}
            />
          </button>
        </div>
      </div>
    </div>
  );
};

