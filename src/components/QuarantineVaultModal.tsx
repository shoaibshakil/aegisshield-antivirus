import React from 'react';
import { Lock, ShieldCheck, Download, Trash2, AlertTriangle, FileCode } from 'lucide-react';
import type { QuarantineItem } from '../engine/types.ts';

interface QuarantineVaultViewProps {
  items: QuarantineItem[];
  onRestore: (item: QuarantineItem) => void;
  onPurge: (id: string) => void;
  onClearAll: () => void;
  onPurgeLowRisk?: () => void;
}

export const QuarantineVaultView: React.FC<QuarantineVaultViewProps> = ({
  items,
  onRestore,
  onPurge,
  onClearAll,
  onPurgeLowRisk,
}) => {
  const lowRiskCount = items.filter((i) => (i.riskScore ?? 100) < 60).length;
  return (
    <div className="space-y-6">
      {/* View Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-lg font-bold text-slate-100">Quarantine Vault</h2>
            <span className="text-xs font-mono text-amber-400 font-semibold">
              [{items.length} Isolated {items.length === 1 ? 'Payload' : 'Payloads'}]
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Suspicious and malicious items are neutralized and encrypted via AES-GCM (256-bit). They cannot execute or infect Windows while stored in this vault.
          </p>
        </div>

        {items.length > 0 && (
          <div className="flex items-center gap-2 self-start sm:self-auto">
            {lowRiskCount > 0 && onPurgeLowRisk && (
              <button
                onClick={onPurgeLowRisk}
                className="flex items-center gap-1.5 px-3 py-1.5 text-xs text-amber-300 hover:text-amber-200 hover:bg-amber-950/30 border border-amber-800/50 rounded-md transition-colors"
                title="Clear low-risk (<60) heuristic noise such as git blobs while keeping real threats"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>Clear Low-Risk Noise ({lowRiskCount})</span>
              </button>
            )}
            <button
              onClick={onClearAll}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs text-red-400 hover:text-red-300 hover:bg-red-950/30 border border-red-900/40 rounded-md transition-colors"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Purge Entire Vault</span>
            </button>
          </div>
        )}
      </div>

      {/* Items Table or Empty State */}
      {items.length === 0 ? (
        <div className="py-16 text-center border border-dashed border-slate-800/80 rounded-xl bg-slate-950/30">
          <div className="w-12 h-12 rounded-xl bg-slate-900 border border-slate-800 flex items-center justify-center text-slate-400 mx-auto mb-3">
            <Lock className="w-6 h-6 text-emerald-400" />
          </div>
          <h3 className="text-sm font-semibold text-slate-200">Quarantine Vault is Clean</h3>
          <p className="text-xs text-slate-400 max-w-sm mx-auto mt-1">
            No dangerous files or trojans are currently quarantined. Quarantined threats from scan results will appear here in cryptographic isolation.
          </p>
        </div>
      ) : (
        <div className="border border-slate-800 rounded-xl overflow-hidden bg-slate-950/40">
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 text-[11px] uppercase tracking-wider">
                <tr>
                  <th className="px-4 py-3">Quarantined Object</th>
                  <th className="px-4 py-3">Threat Signature</th>
                  <th className="px-4 py-3">Original Location</th>
                  <th className="px-4 py-3">Date Detained</th>
                  <th className="px-4 py-3">Size</th>
                  <th className="px-4 py-3 text-right">Vault Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-300">
                {items.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-900/40 transition-colors">
                    <td className="px-4 py-3 font-sans">
                      <div className="flex items-center gap-2">
                        <FileCode className="w-4 h-4 text-slate-400 shrink-0" />
                        <div>
                          <span className="font-semibold text-slate-100 block font-mono text-xs">
                            {item.name}
                          </span>
                          <span className="text-[10px] text-slate-400 font-mono">
                            SHA-256: {item.sha256.substring(0, 16)}…
                          </span>
                        </div>
                      </div>
                    </td>

                    <td className="px-4 py-3">
                      <span className="text-red-400 font-semibold">{item.threatName}</span>
                      <span className="text-[10px] text-slate-400 block">
                        Risk Score: {item.riskScore}/100
                      </span>
                    </td>

                    <td className="px-4 py-3 text-slate-400 text-[11px] max-w-xs truncate" title={item.originalPath}>
                      {item.originalPath}
                    </td>

                    <td className="px-4 py-3 text-slate-400 text-[11px] whitespace-nowrap">
                      {new Date(item.quarantineDate).toLocaleDateString()} {new Date(item.quarantineDate).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                    </td>

                    <td className="px-4 py-3 tabular-nums text-slate-400">
                      {(item.size / 1024).toFixed(1)} KB
                    </td>

                    <td className="px-4 py-3 text-right whitespace-nowrap">
                      <div className="flex items-center justify-end gap-2 font-sans">
                        <button
                          onClick={() => onRestore(item)}
                          className="flex items-center gap-1 px-2.5 py-1 text-xs text-blue-400 hover:text-blue-300 hover:bg-blue-950/40 border border-blue-900/40 rounded transition-colors"
                          title="Decrypt and safely download back"
                        >
                          <Download className="w-3 h-3" />
                          <span>Restore</span>
                        </button>
                        <button
                          onClick={() => onPurge(item.id)}
                          className="p-1 text-slate-400 hover:text-red-400 hover:bg-slate-800 rounded transition-colors"
                          title="Purge permanently"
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
      )}
    </div>
  );
};
