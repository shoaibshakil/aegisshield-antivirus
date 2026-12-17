import React from 'react';
import { FileSpreadsheet, Download, Printer, ShieldCheck, AlertTriangle, ShieldAlert } from 'lucide-react';
import type { ScanResult, QuarantineItem } from '../engine/types.ts';

interface RemediationReportProps {
  scanResults: ScanResult[];
  quarantinedItems: QuarantineItem[];
  shreddedCount: number;
}

export const RemediationReportView: React.FC<RemediationReportProps> = ({
  scanResults,
  quarantinedItems,
  shreddedCount,
}) => {
  const threats = scanResults.filter((r) => r.status === 'malicious' || r.status === 'suspicious');
  const cleanCount = scanResults.filter((r) => r.status === 'clean').length;

  const exportJSON = () => {
    const reportData = {
      title: 'AegisShield Security Remediation & Threat Audit Report',
      generatedAt: new Date().toISOString(),
      summary: {
        totalFilesScanned: scanResults.length,
        cleanFiles: cleanCount,
        threatsIdentified: threats.length,
        itemsInQuarantine: quarantinedItems.length,
        filesShredded: shreddedCount,
      },
      quarantinedObjects: quarantinedItems.map((q) => ({
        id: q.id,
        name: q.name,
        path: q.originalPath,
        threatName: q.threatName,
        sha256: q.sha256,
        size: q.size,
        date: new Date(q.quarantineDate).toISOString(),
      })),
      allScannedObjects: scanResults.map((s) => ({
        name: s.name,
        path: s.path,
        status: s.status,
        threat: s.threatName || 'Clean',
        riskScore: s.riskScore,
        entropy: s.entropy,
        sha256: s.sha256,
        mitreAttack: s.details.mitreAttack,
      })),
    };

    const blob = new Blob([JSON.stringify(reportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisShield-Remediation-Report-${new Date().toISOString().split('T')[0]}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handlePrint = () => {
    window.print();
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-lg font-bold text-slate-100">Security Audit & Remediation Report</h2>
            <span className="text-xs font-mono text-emerald-400 font-semibold">[Compliance Log]</span>
          </div>
          <p className="text-xs text-slate-400 mt-1 max-w-2xl">
            Formal incident documentation recording scanned items, cryptographic hashes, Shannon entropy profiles, matched signatures, and isolation status.
          </p>
        </div>

        <div className="flex items-center gap-2 self-start sm:self-auto">
          <button
            onClick={handlePrint}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs text-slate-300 hover:text-white hover:bg-slate-800 border border-slate-800 rounded-md transition-colors"
          >
            <Printer className="w-3.5 h-3.5" />
            <span>Print Report</span>
          </button>
          <button
            onClick={exportJSON}
            className="flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-md transition-colors shadow-sm"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export JSON Audit</span>
          </button>
        </div>
      </div>

      {/* Summary KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div className="p-4 bg-slate-950/60 border border-slate-800 rounded-xl">
          <span className="text-[11px] text-slate-400 uppercase tracking-wider block">Total Inspected</span>
          <span className="text-xl font-bold font-mono text-slate-100 tabular-nums">
            {scanResults.length}
          </span>
          <span className="text-[10px] text-slate-400 block mt-0.5 font-sans">Across target directories</span>
        </div>

        <div className="p-4 bg-slate-950/60 border border-slate-800 rounded-xl">
          <span className="text-[11px] text-slate-400 uppercase tracking-wider block">Threats Discovered</span>
          <span className="text-xl font-bold font-mono text-red-400 tabular-nums">
            {threats.length}
          </span>
          <span className="text-[10px] text-slate-400 block mt-0.5 font-sans">Trojans, scripts & packing</span>
        </div>

        <div className="p-4 bg-slate-950/60 border border-slate-800 rounded-xl">
          <span className="text-[11px] text-slate-400 uppercase tracking-wider block">Vault Quarantined</span>
          <span className="text-xl font-bold font-mono text-amber-400 tabular-nums">
            {quarantinedItems.length}
          </span>
          <span className="text-[10px] text-slate-400 block mt-0.5 font-sans">AES-GCM neutralized</span>
        </div>

        <div className="p-4 bg-slate-950/60 border border-slate-800 rounded-xl">
          <span className="text-[11px] text-slate-400 uppercase tracking-wider block">DoD Shredded</span>
          <span className="text-xl font-bold font-mono text-emerald-400 tabular-nums">
            {shreddedCount}
          </span>
          <span className="text-[10px] text-slate-400 block mt-0.5 font-sans">3-pass data wipe</span>
        </div>
      </div>

      {/* Threats Table */}
      <div className="space-y-3">
        <h3 className="text-sm font-bold text-slate-200">Incident Detection Log</h3>

        {threats.length === 0 ? (
          <div className="py-8 text-center border border-dashed border-slate-800/80 rounded-xl bg-slate-950/30 text-xs text-slate-400">
            No active threat incidents detected in current scan dataset. All items validated clean.
          </div>
        ) : (
          <div className="border border-slate-800 rounded-xl overflow-hidden bg-slate-950/40">
            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 text-[11px] uppercase tracking-wider">
                  <tr>
                    <th className="px-4 py-2.5">Object</th>
                    <th className="px-4 py-2.5">Threat Classification</th>
                    <th className="px-4 py-2.5">Entropy</th>
                    <th className="px-4 py-2.5">MITRE ATT&CK</th>
                    <th className="px-4 py-2.5">SHA-256 Hash</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-slate-300">
                  {threats.map((t) => (
                    <tr key={t.id} className="hover:bg-slate-900/30">
                      <td className="px-4 py-2.5 font-semibold text-slate-100 font-sans">
                        <div>{t.name}</div>
                        <div className="text-[10px] text-slate-400 font-mono truncate max-w-xs">{t.path}</div>
                      </td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`font-semibold ${
                            t.status === 'malicious' ? 'text-red-400' : 'text-amber-400'
                          }`}
                        >
                          {t.threatName || 'Anomalous Threat'}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 tabular-nums text-slate-300">
                        {t.entropy.toFixed(3)}
                      </td>
                      <td className="px-4 py-2.5 text-[11px] text-slate-400 font-sans">
                        {t.details.mitreAttack.length > 0
                          ? t.details.mitreAttack.join(', ')
                          : 'T1027: Obfuscation'}
                      </td>
                      <td className="px-4 py-2.5 text-[10px] text-slate-400 font-mono">
                        {t.sha256.substring(0, 16)}…
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
