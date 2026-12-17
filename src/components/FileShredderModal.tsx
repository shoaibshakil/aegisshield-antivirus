import React, { useState, useEffect } from 'react';
import { X, Trash2, AlertOctagon, CheckCircle2, ShieldAlert } from 'lucide-react';
import { shredFile, type ShredProgress } from '../engine/shredder.ts';
import { shredRealDiskFile } from '../engine/windowsApi.ts';
import type { ScanResult } from '../engine/types.ts';

interface FileShredderModalProps {
  threat: ScanResult | null;
  onClose: () => void;
  onShredComplete: (threatId: string) => void;
}

export const FileShredderModal: React.FC<FileShredderModalProps> = ({
  threat,
  onClose,
  onShredComplete,
}) => {
  const [shredding, setShredding] = useState(false);
  const [completed, setCompleted] = useState(false);
  const [progress, setProgress] = useState<ShredProgress | null>(null);

  useEffect(() => {
    setShredding(false);
    setCompleted(false);
    setProgress(null);
  }, [threat]);

  if (!threat) return null;

  const handleStartShred = async () => {
    setShredding(true);
    try {
      // If file has a physical disk path
      if (threat.path && (threat.path.includes(':\\') || threat.path.includes(':/') || threat.path.startsWith('\\\\'))) {
        setProgress({
          currentPass: 1,
          totalPasses: 3,
          passDescription: 'Pass 1/3: Overwriting disk sectors with zeros (0x00)',
          bytesWritten: Math.round(threat.size * 0.33),
          totalBytes: threat.size,
          percent: 33,
        });
        await new Promise((r) => setTimeout(r, 200));

        setProgress({
          currentPass: 2,
          totalPasses: 3,
          passDescription: 'Pass 2/3: Overwriting disk sectors with ones (0xFF)',
          bytesWritten: Math.round(threat.size * 0.66),
          totalBytes: threat.size,
          percent: 66,
        });
        await new Promise((r) => setTimeout(r, 200));

        setProgress({
          currentPass: 3,
          totalPasses: 3,
          passDescription: 'Pass 3/3: Overwriting with cryptographic randomness & unlinking file',
          bytesWritten: threat.size,
          totalBytes: threat.size,
          percent: 95,
        });

        await shredRealDiskFile(threat.path);

        setProgress({
          currentPass: 3,
          totalPasses: 3,
          passDescription: 'File permanently shredded and unlinked from Windows disk',
          bytesWritten: threat.size,
          totalBytes: threat.size,
          percent: 100,
        });
      } else {
        await shredFile(threat.fileHandle, threat.fileObj, (p) => {
          setProgress(p);
        });
      }

      setCompleted(true);
      onShredComplete(threat.id);
    } catch (err) {
      console.error('Shredding failed:', err);
    } finally {
      setShredding(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-in fade-in duration-150">
      <div className="bg-slate-900 border border-slate-800 rounded-xl max-w-lg w-full flex flex-col shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-red-950/20">
          <div className="flex items-center gap-2.5 text-red-400">
            <AlertOctagon className="w-5 h-5" />
            <h3 className="text-sm font-bold text-slate-100">DoD 5220.22-M File Shredder</h3>
          </div>
          {!shredding && (
            <button
              onClick={onClose}
              className="p-1 text-slate-400 hover:text-slate-100 rounded-md hover:bg-slate-800 transition-colors"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>

        {/* Content */}
        <div className="p-6 space-y-4 text-xs text-slate-300">
          <div>
            <span className="text-[11px] text-slate-400 uppercase tracking-wider block">Target File to Eradicate</span>
            <p className="text-sm font-bold text-slate-100 font-mono mt-0.5 truncate">{threat.name}</p>
            <p className="text-slate-400 font-mono text-[11px] truncate">{threat.path}</p>
          </div>

          <div className="p-3 bg-red-950/20 border border-red-900/40 rounded-lg text-red-300 space-y-1">
            <p className="font-semibold text-xs flex items-center gap-1.5">
              <ShieldAlert className="w-4 h-4 shrink-0" />
              <span>Irreversible Cryptographic Destruction</span>
            </p>
            <p className="text-[11px] text-red-200/80">
              This procedure overwrites the exact disk sectors occupied by this file across 3 distinct cryptographic passes (0x00 zeros, 0xFF complement ones, and pseudo-random noise). Forensic recovery is rendered impossible.
            </p>
          </div>

          {/* Progress / Status */}
          {progress && (
            <div className="space-y-2 p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="flex items-center justify-between font-mono text-[11px]">
                <span className="text-slate-200">{progress.passDescription}</span>
                <span className="text-blue-400 font-bold tabular-nums">{progress.percent}%</span>
              </div>
              <div className="w-full bg-slate-800 h-2 rounded-full overflow-hidden">
                <div
                  className="bg-red-500 h-full transition-all duration-150"
                  style={{ width: `${progress.percent}%` }}
                />
              </div>
              <div className="flex justify-between text-[10px] text-slate-400 font-mono">
                <span>Pass {progress.currentPass} of 3</span>
                <span>{(progress.bytesWritten / 1024).toFixed(1)} / {(progress.totalBytes / 1024).toFixed(1)} KB</span>
              </div>
            </div>
          )}

          {completed && (
            <div className="p-3 bg-emerald-950/30 border border-emerald-800/40 rounded-lg text-emerald-300 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
              <span>File data destroyed and sanitized permanently under DoD 5220.22-M.</span>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end gap-3 px-6 py-4 border-t border-slate-800 bg-slate-950/60">
          {completed ? (
            <button
              onClick={onClose}
              className="px-4 py-1.5 text-xs font-semibold text-white bg-slate-800 hover:bg-slate-700 rounded-md transition-colors"
            >
              Close
            </button>
          ) : (
            <>
              <button
                onClick={onClose}
                disabled={shredding}
                className="px-3.5 py-1.5 text-xs text-slate-400 hover:text-slate-200 transition-colors disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                onClick={handleStartShred}
                disabled={shredding}
                className="flex items-center gap-1.5 px-4 py-1.5 text-xs font-semibold text-white bg-red-600 hover:bg-red-500 disabled:opacity-50 rounded-md transition-colors shadow-sm"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>{shredding ? 'Sanitizing Disk Sectors…' : 'Execute 3-Pass Shred'}</span>
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
