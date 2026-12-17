import React, { useState } from 'react';
import {
  X,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Lock,
  Trash2,
  Copy,
  Check,
  Cpu,
  Layers,
  Terminal,
  Sparkles,
  Zap,
} from 'lucide-react';
import type { ScanResult } from '../engine/types.ts';
import { analyzeWithGemini, type AIAnalysisResult } from '../engine/aiShield.ts';

interface ThreatInspectorModalProps {
  threat: ScanResult | null;
  onClose: () => void;
  onQuarantine: (threat: ScanResult) => void;
  onShred: (threat: ScanResult) => void;
  onWhitelist: (threat: ScanResult) => void;
}

export const ThreatInspectorModal: React.FC<ThreatInspectorModalProps> = ({
  threat,
  onClose,
  onQuarantine,
  onShred,
  onWhitelist,
}) => {
  const [copiedHash, setCopiedHash] = useState(false);
  const [aiAnalyzing, setAiAnalyzing] = useState(false);
  const [aiResult, setAiResult] = useState<AIAnalysisResult | null>(null);

  if (!threat) return null;

  const handleCopyHash = () => {
    navigator.clipboard.writeText(threat.sha256);
    setCopiedHash(true);
    setTimeout(() => setCopiedHash(false), 1500);
  };

  const handleTriggerAI = async () => {
    setAiAnalyzing(true);
    try {
      const res = await analyzeWithGemini(threat);
      setAiResult(res);
    } catch (err) {
      console.error('AI analysis failed:', err);
    } finally {
      setAiAnalyzing(false);
    }
  };

  const isMalicious = threat.status === 'malicious';
  const isSuspicious = threat.status === 'suspicious';

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-in fade-in duration-150">
      <div className="bg-slate-900 border border-slate-800 rounded-xl max-w-3xl w-full max-h-[90vh] flex flex-col shadow-2xl overflow-hidden">
        {/* Modal Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-950/60">
          <div className="flex items-center gap-3">
            <div
              className={`w-9 h-9 rounded-lg flex items-center justify-center ${
                isMalicious
                  ? 'bg-red-500/15 text-red-400 border border-red-500/30'
                  : isSuspicious
                  ? 'bg-amber-500/15 text-amber-400 border border-amber-500/30'
                  : 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
              }`}
            >
              {isMalicious ? (
                <ShieldAlert className="w-5 h-5" />
              ) : isSuspicious ? (
                <AlertTriangle className="w-5 h-5" />
              ) : (
                <ShieldCheck className="w-5 h-5" />
              )}
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-sm font-bold text-slate-100">{threat.name}</h3>
                <span
                  className={`text-[11px] font-mono font-semibold uppercase ${
                    isMalicious
                      ? 'text-red-400'
                      : isSuspicious
                      ? 'text-amber-400'
                      : 'text-emerald-400'
                  }`}
                >
                  [{threat.status}]
                </span>
              </div>
              <p className="text-xs text-slate-400 font-mono truncate max-w-md">
                {threat.path}
              </p>
            </div>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-slate-100 rounded-md hover:bg-slate-800 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5 text-xs text-slate-300">
          {/* Top Threat Summary Banner */}
          {threat.threatName ? (
            <div
              className={`p-3.5 rounded-lg border ${
                isMalicious
                  ? 'bg-red-950/20 border-red-800/40 text-red-200'
                  : 'bg-amber-950/20 border-amber-800/40 text-amber-200'
              }`}
            >
              <div className="flex items-center justify-between font-mono font-semibold text-xs mb-1">
                <span>Threat Signature: {threat.threatName}</span>
                <span className="tabular-nums">Risk Score: {threat.riskScore}/100</span>
              </div>
              <p className="text-xs text-slate-300 font-sans">
                {threat.details.description ||
                  'Identified through heuristic signature matching, PE header anomalies, or suspicious Win32 API import sequences.'}
              </p>
            </div>
          ) : (
            <div className="p-3.5 rounded-lg border bg-emerald-950/20 border-emerald-800/40 text-emerald-200">
              <span className="font-semibold text-xs">No Malicious Anomalies Detected</span>
              <p className="text-xs text-slate-300 font-sans mt-0.5">
                Binary structure, Shannon entropy, and cryptographic signature appear benign and consistent with safe files.
              </p>
            </div>
          )}

          {/* AI Deep Reverse Engineering Section */}
          <div className="p-4 bg-slate-950/80 border border-blue-900/40 rounded-xl space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-blue-400" />
                <span className="font-bold text-slate-100 text-xs">
                  Gemini AI Threat Hunter (Token-Optimized)
                </span>
              </div>

              {!aiResult && (
                <button
                  onClick={handleTriggerAI}
                  disabled={aiAnalyzing}
                  className="flex items-center gap-1.5 px-3 py-1 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-md transition-colors"
                >
                  <Zap className="w-3 h-3 text-amber-300" />
                  <span>{aiAnalyzing ? 'AI Reverse Engineering…' : 'Deep AI Scan'}</span>
                </button>
              )}
            </div>

            {aiResult ? (
              <div className="space-y-3 pt-2 border-t border-slate-800">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] font-mono">
                  <div className="p-2 bg-slate-900 rounded border border-slate-800">
                    <span className="text-slate-400 block">AI Verdict:</span>
                    <span className={aiResult.isDangerous ? 'text-red-400 font-bold' : 'text-emerald-400 font-bold'}>
                      {aiResult.verdict.toUpperCase()}
                    </span>
                  </div>
                  <div className="p-2 bg-slate-900 rounded border border-slate-800">
                    <span className="text-slate-400 block">Risk Rating:</span>
                    <span className="text-slate-200 font-bold tabular-nums">{aiResult.riskScore}/100</span>
                  </div>
                  <div className="p-2 bg-slate-900 rounded border border-slate-800">
                    <span className="text-slate-400 block">Threat Family:</span>
                    <span className="text-slate-200 truncate block">{aiResult.threatType}</span>
                  </div>
                  <div className="p-2 bg-slate-900 rounded border border-slate-800">
                    <span className="text-slate-400 block">AI Kill Action:</span>
                    <span className="text-amber-400 font-bold uppercase">{aiResult.killAction}</span>
                  </div>
                </div>

                <div className="p-3 bg-slate-900/50 rounded border border-slate-800 text-xs space-y-1">
                  <span className="text-slate-400 font-mono text-[10px] uppercase block">AI Threat Diagnosis:</span>
                  <p className="text-slate-200 leading-relaxed font-sans">{aiResult.explanation}</p>
                </div>

                {aiResult.mitigation && aiResult.mitigation.length > 0 && (
                  <div className="space-y-1 text-xs">
                    <span className="text-slate-400 font-mono text-[10px] uppercase block">
                      Recommended Mitigation Steps:
                    </span>
                    <ul className="list-disc list-inside space-y-0.5 text-slate-300 text-[11px]">
                      {aiResult.mitigation.map((m, idx) => (
                        <li key={idx}>{m}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            ) : (
              <p className="text-xs text-slate-400">
                Execute token-tuned AI inspection on this binary’s extracted PE headers, import tables, and entropy vectors.
              </p>
            )}
          </div>

          {/* Metric Bar: Size, Entropy, Format */}
          <div className="grid grid-cols-3 gap-3 p-3 bg-slate-950/40 border border-slate-800/80 rounded-lg">
            <div>
              <span className="text-[11px] text-slate-400 uppercase tracking-wider block">File Size</span>
              <span className="text-sm font-semibold text-slate-200 font-mono tabular-nums">
                {(threat.size / 1024).toFixed(1)} KB
              </span>
            </div>
            <div>
              <span className="text-[11px] text-slate-400 uppercase tracking-wider block">Shannon Entropy</span>
              <div className="flex items-center gap-1.5 mt-0.5">
                <span
                  className={`text-sm font-semibold font-mono tabular-nums ${
                    threat.entropy >= 7.2
                      ? 'text-red-400'
                      : threat.entropy >= 6.5
                      ? 'text-amber-400'
                      : 'text-slate-200'
                  }`}
                >
                  {threat.entropy.toFixed(3)}
                </span>
                <span className="text-[10px] text-slate-400">/ 8.00</span>
                {threat.entropy >= 7.2 && (
                  <span className="text-[10px] text-red-400 font-medium">(Packed/Ransomware)</span>
                )}
              </div>
            </div>
            <div>
              <span className="text-[11px] text-slate-400 uppercase tracking-wider block">Classification</span>
              <span className="text-sm font-semibold text-slate-200 font-mono">
                {threat.details.isPE ? 'Windows PE Binary' : threat.type || 'Generic Payload'}
              </span>
            </div>
          </div>

          {/* SHA-256 Checksum */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-slate-400 text-[11px]">
              <span>SHA-256 CHECKSUM</span>
              <button
                onClick={handleCopyHash}
                className="flex items-center gap-1 text-blue-400 hover:text-blue-300 transition-colors"
              >
                {copiedHash ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                <span>{copiedHash ? 'Copied' : 'Copy Hash'}</span>
              </button>
            </div>
            <div className="p-2.5 bg-slate-950 border border-slate-800 rounded font-mono text-[11px] text-slate-300 break-all select-all">
              {threat.sha256}
            </div>
          </div>

          {/* PE Header Analysis */}
          {threat.details.isPE && threat.details.peInfo && (
            <div className="space-y-2 border-t border-slate-800/80 pt-4">
              <div className="flex items-center gap-2 text-slate-200 font-semibold">
                <Cpu className="w-4 h-4 text-blue-400" />
                <span>Portable Executable (PE) Analysis</span>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] font-mono bg-slate-950/40 p-3 rounded border border-slate-800/60">
                <div>
                  <span className="text-slate-400 block">Machine:</span>
                  <span className="text-slate-200">{threat.details.peInfo.machine}</span>
                </div>
                <div>
                  <span className="text-slate-400 block">Subsystem:</span>
                  <span className="text-slate-200">{threat.details.peInfo.subsystem}</span>
                </div>
                <div>
                  <span className="text-slate-400 block">Sections:</span>
                  <span className="text-slate-200">{threat.details.peInfo.numberOfSections}</span>
                </div>
                <div>
                  <span className="text-slate-400 block">Entry Point:</span>
                  <span className="text-slate-200">{threat.details.peInfo.entryPoint}</span>
                </div>
              </div>

              {threat.details.peInfo.detectedPacker && (
                <div className="p-2 bg-amber-950/30 border border-amber-800/50 rounded text-amber-300 text-xs flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>
                    Packer / Protector Detected:{' '}
                    <strong>{threat.details.peInfo.detectedPacker}</strong> (Commonly used to evade signature matching)
                  </span>
                </div>
              )}

              {/* Section Entropy Table */}
              {threat.details.peInfo.sections.length > 0 && (
                <div className="space-y-1 mt-2">
                  <span className="text-[11px] text-slate-400 uppercase tracking-wider block">
                    PE Section Map & Entropy
                  </span>
                  <div className="border border-slate-800 rounded overflow-hidden">
                    <table className="w-full text-left font-mono text-[11px]">
                      <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                        <tr>
                          <th className="px-3 py-1.5">Section</th>
                          <th className="px-3 py-1.5">Virtual Size</th>
                          <th className="px-3 py-1.5">Raw Size</th>
                          <th className="px-3 py-1.5">Entropy</th>
                          <th className="px-3 py-1.5">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {threat.details.peInfo.sections.map((sec, idx) => (
                          <tr key={idx} className="hover:bg-slate-800/30">
                            <td className="px-3 py-1.5 font-bold text-slate-200">{sec.name}</td>
                            <td className="px-3 py-1.5 tabular-nums text-slate-400">{sec.virtualSize} B</td>
                            <td className="px-3 py-1.5 tabular-nums text-slate-400">{sec.rawSize} B</td>
                            <td className="px-3 py-1.5 tabular-nums">
                              <span
                                className={
                                  sec.entropy >= 7.2
                                    ? 'text-red-400 font-bold'
                                    : sec.entropy >= 6.5
                                    ? 'text-amber-400'
                                    : 'text-slate-300'
                                }
                              >
                                {sec.entropy.toFixed(3)}
                              </span>
                            </td>
                            <td className="px-3 py-1.5">
                              {sec.isPacked ? (
                                <span className="text-red-400 text-[10px]">Packed / Shellcode</span>
                              ) : (
                                <span className="text-slate-400 text-[10px]">Normal</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Suspicious Win32 API Imports */}
          {threat.details.suspiciousAPIs.length > 0 && (
            <div className="space-y-2 border-t border-slate-800/80 pt-4">
              <div className="flex items-center gap-2 text-slate-200 font-semibold">
                <Terminal className="w-4 h-4 text-amber-400" />
                <span>Suspicious Win32 API Calls ({threat.details.suspiciousAPIs.length})</span>
              </div>
              <ul className="space-y-1.5">
                {threat.details.suspiciousAPIs.map((api, idx) => (
                  <li
                    key={idx}
                    className="p-2 bg-slate-950/60 border border-slate-800/80 rounded font-mono text-[11px] text-amber-300/90"
                  >
                    • {api}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Matched Heuristic Rules */}
          {threat.details.matchedRules.length > 0 && (
            <div className="space-y-2 border-t border-slate-800/80 pt-4">
              <div className="flex items-center gap-2 text-slate-200 font-semibold">
                <Layers className="w-4 h-4 text-red-400" />
                <span>Heuristic Threat Rules Matched</span>
              </div>
              <div className="space-y-2">
                {threat.details.matchedRules.map((rule, idx) => (
                  <div key={idx} className="p-3 bg-slate-950/60 border border-slate-800 rounded">
                    <div className="flex items-center justify-between font-mono text-xs font-semibold text-red-300 mb-1">
                      <span>{rule.ruleName}</span>
                      <span className="text-[10px] text-slate-400 uppercase">{rule.category}</span>
                    </div>
                    <p className="text-xs text-slate-300">{rule.description}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Modal Actions Footer */}
        <div className="flex items-center justify-between px-6 py-4 border-t border-slate-800 bg-slate-950/80">
          <button
            onClick={() => {
              onWhitelist(threat);
              onClose();
            }}
            className="text-xs text-slate-400 hover:text-slate-200 transition-colors"
          >
            Mark as False Positive / Whitelist
          </button>

          <div className="flex items-center gap-3">
            <button
              onClick={() => {
                onShred(threat);
                onClose();
              }}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-red-400 hover:text-red-300 hover:bg-red-950/40 border border-red-900/50 rounded-md transition-colors"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Shred File (DoD 3-Pass)</span>
            </button>

            <button
              onClick={() => {
                onQuarantine(threat);
                onClose();
              }}
              className="flex items-center gap-1.5 px-4 py-1.5 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-md transition-colors shadow-sm"
            >
              <Lock className="w-3.5 h-3.5" />
              <span>Quarantine Threat</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
