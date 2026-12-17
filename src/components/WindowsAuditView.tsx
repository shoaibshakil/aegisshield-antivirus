import React, { useState } from 'react';
import {
  Terminal,
  Download,
  Copy,
  Check,
  Upload,
  ShieldCheck,
  AlertTriangle,
  FileCode,
  Play,
  RefreshCw,
  Lock,
  Flame,
} from 'lucide-react';
import { POWERSHELL_AUDIT_SCRIPT, downloadPowerShellScript } from '../engine/powershellAudit.ts';
import { runLiveWindowsAudit, type WindowsAuditReport } from '../engine/windowsApi.ts';

export const WindowsAuditView: React.FC = () => {
  const [copied, setCopied] = useState(false);
  const [report, setReport] = useState<WindowsAuditReport | null>(null);
  const [runningLive, setRunningLive] = useState(false);
  const [liveSuccess, setLiveSuccess] = useState(false);

  const handleCopy = () => {
    navigator.clipboard.writeText(POWERSHELL_AUDIT_SCRIPT);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const handleRunLiveAudit = async () => {
    setRunningLive(true);
    setLiveSuccess(false);
    try {
      const data = await runLiveWindowsAudit();
      setReport(data);
      setLiveSuccess(true);
      setTimeout(() => setLiveSuccess(false), 3500);
    } catch (err) {
      console.error('Failed to run live Windows audit:', err);
    } finally {
      setRunningLive(false);
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
      try {
        const parsed = JSON.parse(event.target?.result as string);
        setReport(parsed);
      } catch (err) {
        console.error('Invalid JSON audit report', err);
      }
    };
    reader.readAsText(file);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-lg font-bold text-slate-100">Windows Persistence & Registry Auditor</h2>
            <span className="text-xs font-mono text-emerald-400 font-semibold">[1-Click Live Windows Execution]</span>
          </div>
          <p className="text-xs text-slate-400 mt-1 max-w-2xl">
            Trojans and malware on Windows persist across reboots via Registry Run keys and hidden background services. Execute a live query to inspect active startup persistence directly on this machine.
          </p>
        </div>

        <div className="flex items-center gap-2 self-start sm:self-auto">
          <button
            onClick={handleRunLiveAudit}
            disabled={runningLive}
            className="flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg transition-colors shadow-sm"
          >
            <Play className={`w-3.5 h-3.5 fill-current ${runningLive ? 'animate-spin' : ''}`} />
            <span>{runningLive ? 'Executing PowerShell Audit…' : 'Run Live Windows Audit'}</span>
          </button>

          <button
            onClick={downloadPowerShellScript}
            className="flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-slate-300 hover:text-white bg-slate-900 border border-slate-700 rounded-lg transition-colors shadow-sm"
            title="Download script for offline inspection"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download .ps1</span>
          </button>
        </div>
      </div>

      {liveSuccess && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-800/50 rounded-lg text-emerald-300 text-xs flex items-center gap-2 animate-in fade-in">
          <Check className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>Live Windows Audit completed successfully! Registry keys, Defender status, and firewall policies captured.</span>
        </div>
      )}

      {/* Main Inspection Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left 2 Cols: Report Findings or Script View */}
        <div className="lg:col-span-2 space-y-4">
          {report ? (
            <div className="p-5 bg-slate-950/80 border border-slate-800 rounded-xl space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-800">
                <div>
                  <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                    <span>Host: {report.HostName || 'Windows Host'}</span>
                    <span className="text-[10px] font-mono text-emerald-400 font-normal">[{report.OSVersion || 'Windows OS'}]</span>
                  </h3>
                  <span className="text-[11px] font-mono text-slate-400">
                    Audit Timestamp: {report.GeneratedAt ? new Date(report.GeneratedAt).toLocaleString() : 'Live'}
                  </span>
                </div>

                <button
                  onClick={handleRunLiveAudit}
                  disabled={runningLive}
                  className="flex items-center gap-1.5 px-2.5 py-1 text-xs text-blue-400 hover:text-blue-300 bg-blue-950/40 border border-blue-800/50 rounded-md transition-colors"
                >
                  <RefreshCw className={`w-3 h-3 ${runningLive ? 'animate-spin' : ''}`} />
                  <span>Rescan</span>
                </button>
              </div>

              {/* Defender & Firewall Summary */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div className="p-3 bg-slate-900/60 border border-slate-800 rounded-lg space-y-1">
                  <span className="text-[10px] font-mono uppercase text-slate-400">Windows Defender</span>
                  <div className="flex items-center gap-2 text-slate-200">
                    <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                    <span>Real-Time Guard: {report.DefenderStatus?.RealTimeProtectionEnabled ? 'Active' : 'Not Reporting / Inactive'}</span>
                  </div>
                </div>

                <div className="p-3 bg-slate-900/60 border border-slate-800 rounded-lg space-y-1">
                  <span className="text-[10px] font-mono uppercase text-slate-400">Firewall Profiles</span>
                  <div className="flex items-center gap-2 text-slate-200">
                    <Lock className="w-4 h-4 text-blue-400 shrink-0" />
                    <span>
                      {report.FirewallStatus && Object.keys(report.FirewallStatus).length > 0
                        ? `Active: ${Object.keys(report.FirewallStatus).join(', ')}`
                        : 'Default Profiles Active'}
                    </span>
                  </div>
                </div>
              </div>

              {/* Startup Entries Breakdown */}
              <div className="space-y-2 pt-2 border-t border-slate-800">
                <h4 className="text-xs font-bold font-mono text-slate-300 uppercase tracking-wider flex items-center justify-between">
                  <span>Registry Run & Persistence Keys ({report.RegistryPersistence?.length || 0})</span>
                  <span className="text-[10px] text-slate-500">HKCU & HKLM Run / RunOnce</span>
                </h4>

                {report.RegistryPersistence && report.RegistryPersistence.length > 0 ? (
                  <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
                    {report.RegistryPersistence.map((entry, idx) => (
                      <div
                        key={idx}
                        className={`p-3 rounded-lg font-mono text-xs border ${
                          entry.IsSuspicious
                            ? 'bg-red-950/30 border-red-800/60 text-red-200'
                            : 'bg-slate-900/70 border-slate-800 text-slate-300'
                        }`}
                      >
                        <div className="flex items-center justify-between font-bold">
                          <span>{entry.Name}</span>
                          {entry.IsSuspicious && (
                            <span className="text-[10px] px-2 py-0.5 rounded bg-red-900/50 text-red-300 border border-red-700/50">
                              Suspicious Directory Execution
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] text-slate-400 break-all mt-1 font-mono">
                          {entry.Command}
                        </div>
                        <div className="text-[10px] text-slate-500 mt-1 truncate">
                          Key: {entry.Key}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-slate-400 font-mono p-3 bg-slate-900/40 rounded-lg">
                    No registry startup entries found.
                  </p>
                )}
              </div>
            </div>
          ) : (
            <div className="p-8 bg-slate-950/60 border border-dashed border-slate-800 rounded-xl text-center space-y-3">
              <div className="w-12 h-12 rounded-xl bg-blue-600/15 border border-blue-500/30 flex items-center justify-center text-blue-400 mx-auto">
                <Terminal className="w-6 h-6" />
              </div>
              <h3 className="text-sm font-bold text-slate-200">No Audit Run Yet</h3>
              <p className="text-xs text-slate-400 max-w-md mx-auto">
                Click &quot;Run Live Windows Audit&quot; above to inspect active Windows startup registry keys, Windows Defender status, and network firewall state live.
              </p>
              <button
                onClick={handleRunLiveAudit}
                disabled={runningLive}
                className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors shadow-sm inline-flex items-center gap-2"
              >
                <Play className="w-3.5 h-3.5 fill-current" />
                <span>Run Live Windows Audit Now</span>
              </button>
            </div>
          )}

          {/* Script Viewer */}
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Auditor PowerShell Source (Inspected Read-Only Commands)</span>
              <button
                onClick={handleCopy}
                className="flex items-center gap-1 text-blue-400 hover:text-blue-300 transition-colors"
              >
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? 'Copied' : 'Copy Script'}</span>
              </button>
            </div>

            <div className="p-4 bg-slate-950 border border-slate-800 rounded-xl overflow-x-auto font-mono text-xs text-slate-300 max-h-56">
              <pre>{POWERSHELL_AUDIT_SCRIPT}</pre>
            </div>
          </div>
        </div>

        {/* Right Col: Manual File Upload or Summary */}
        <div className="space-y-4">
          <div className="p-4 bg-slate-950/60 border border-slate-800 rounded-xl space-y-3">
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider">
              Import Offline Audit JSON
            </h3>
            <p className="text-xs text-slate-400">
              If running on another air-gapped Windows machine, load its generated <code className="text-blue-400 font-mono">AegisShield-Audit.json</code> here.
            </p>

            <label className="flex flex-col items-center justify-center p-4 border border-dashed border-slate-800 hover:border-slate-700 bg-slate-900/30 rounded-lg cursor-pointer transition-colors text-center">
              <Upload className="w-5 h-5 text-slate-400 mb-1" />
              <span className="text-xs font-medium text-slate-300">Choose Audit JSON</span>
              <input
                type="file"
                accept=".json"
                onChange={handleFileUpload}
                className="hidden"
              />
            </label>
          </div>
        </div>
      </div>
    </div>
  );
};
