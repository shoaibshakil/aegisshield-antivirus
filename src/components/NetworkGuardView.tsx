import React, { useState, useEffect } from 'react';
import {
  Wifi,
  Shield,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  RefreshCw,
  Cpu,
  Sparkles,
  CheckCircle2,
  Lock,
  Tag,
  Radio,
  Laptop,
  Smartphone,
  Tv,
  HelpCircle,
  Clock,
  ArrowRight,
} from 'lucide-react';
import {
  scanLocalNetworkDevices,
  setNetworkDeviceTrust,
  aiAnalyzeNetworkDevice,
  blockNetworkDeviceIp,
  unblockNetworkDeviceIp,
  type NetworkDeviceRecord,
  type NetworkProtectionTelemetry,
} from '../engine/windowsApi.ts';

export const NetworkGuardView: React.FC = () => {
  const [devices, setDevices] = useState<NetworkDeviceRecord[]>([]);
  const [telemetry, setTelemetry] = useState<NetworkProtectionTelemetry | null>(null);
  const [loading, setLoading] = useState(false);
  const [activeIface, setActiveIface] = useState('Wi-Fi / Ethernet');
  const [newIntruders, setNewIntruders] = useState(0);
  const [analyzingMac, setAnalyzingMac] = useState<string | null>(null);
  const [blockingMac, setBlockingMac] = useState<string | null>(null);
  const [statusToast, setStatusToast] = useState<string | null>(null);
  const [editingLabelMac, setEditingLabelMac] = useState<string | null>(null);
  const [labelInput, setLabelInput] = useState('');

  const fetchNetwork = async () => {
    setLoading(true);
    try {
      const res = await scanLocalNetworkDevices();
      setDevices(res.devices);
      setNewIntruders(res.newIntrudersCount);
      setActiveIface(res.activeInterface);
      if (res.telemetry) setTelemetry(res.telemetry);
    } catch (err: any) {
      console.error('Network scan failed:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchNetwork();
    const interval = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      fetchNetwork();
    }, 30000);
    return () => clearInterval(interval);
  }, []);

  const handleTrustChange = async (mac: string, status: 'trusted' | 'untrusted' | 'suspicious' | 'blocked') => {
    try {
      const updated = await setNetworkDeviceTrust(mac, status);
      setDevices((prev) => prev.map((d) => (d.mac === mac ? { ...d, ...updated } : d)));
      setStatusToast(`Device [${mac}] updated to ${status.toUpperCase()}`);
      setTimeout(() => setStatusToast(null), 3500);
    } catch {}
  };

  const handleSaveLabel = async (mac: string) => {
    try {
      const updated = await setNetworkDeviceTrust(mac, 'trusted', labelInput.trim());
      setDevices((prev) => prev.map((d) => (d.mac === mac ? { ...d, ...updated } : d)));
      setEditingLabelMac(null);
      setLabelInput('');
      setStatusToast(`Label saved for [${mac}]`);
      setTimeout(() => setStatusToast(null), 3000);
    } catch {}
  };

  const handleFirewallToggleDevice = async (dev: NetworkDeviceRecord) => {
    setBlockingMac(dev.mac);
    try {
      if (dev.status === 'blocked') {
        const res = await unblockNetworkDeviceIp(dev.ip, dev.mac);
        setDevices((prev) => prev.map((d) => (d.mac === dev.mac ? { ...d, status: 'untrusted' } : d)));
        setStatusToast(res.message);
      } else {
        const res = await blockNetworkDeviceIp(dev.ip, dev.mac);
        setDevices((prev) => prev.map((d) => (d.mac === dev.mac ? { ...d, status: 'blocked', isKnown: false } : d)));
        setStatusToast(res.message);
      }
      setTimeout(() => setStatusToast(null), 5000);
    } catch (err: any) {
      setStatusToast(`Firewall block notice: ${err.message}`);
    } finally {
      setBlockingMac(null);
    }
  };

  const handleAiInspect = async (dev: NetworkDeviceRecord) => {
    setAnalyzingMac(dev.mac);
    try {
      const analysis = await aiAnalyzeNetworkDevice({
        ip: dev.ip,
        mac: dev.mac,
        vendor: dev.vendor,
        hostname: dev.hostname,
      });

      setDevices((prev) =>
        prev.map((d) => (d.mac === dev.mac ? { ...d, aiAnalysis: analysis } : d))
      );
      setStatusToast(`AI Defense Posture updated for ${dev.ip} (${analysis.riskLevel.toUpperCase()})`);
      setTimeout(() => setStatusToast(null), 5000);
    } catch (err: any) {
      console.error('AI device analysis failed:', err);
    } finally {
      setAnalyzingMac(null);
    }
  };

  const getDeviceIcon = (vendor: string) => {
    const v = vendor.toLowerCase();
    if (v.includes('apple') || v.includes('samsung') || v.includes('mobile') || v.includes('xiaomi')) {
      return <Smartphone className="w-4 h-4 text-emerald-400" />;
    }
    if (v.includes('tv') || v.includes('amazon') || v.includes('sony') || v.includes('roku')) {
      return <Tv className="w-4 h-4 text-purple-400" />;
    }
    if (v.includes('vmware') || v.includes('intel') || v.includes('dell') || v.includes('hp') || v.includes('pc')) {
      return <Laptop className="w-4 h-4 text-blue-400" />;
    }
    return <Radio className="w-4 h-4 text-slate-400" />;
  };

  const trustedCount = devices.filter((d) => d.status === 'trusted').length;
  const untrustedCount = devices.filter((d) => d.status === 'untrusted' || d.isNew).length;

  return (
    <div className="space-y-3.5">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-2.5 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-bold text-slate-100">Local Network Guard & Intruder Defense</h2>
            <span className="text-[10px] font-mono text-blue-400 font-semibold">[Wi-Fi & LAN Watchdog]</span>
          </div>
          <p className="text-[11px] text-slate-400 mt-0.5 max-w-2xl">
            Monitors your local Wi-Fi subnet in real time. Instantly detects rogue devices, alerts on new connections, and uses Gemini AI to autonomously harden host defenses.
          </p>
        </div>

        <div className="flex items-center gap-2 self-start sm:self-auto">
          <button
            onClick={fetchNetwork}
            disabled={loading}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-md transition-colors shadow-sm"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>{loading ? 'Sweeping Network…' : 'Scan Network Now'}</span>
          </button>
        </div>
      </div>

      {statusToast && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-800/50 rounded-lg text-emerald-300 text-xs flex items-center gap-2 animate-in fade-in">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{statusToast}</span>
        </div>
      )}

      {/* Intruder Alert Warning Banner */}
      {newIntruders > 0 && (
        <div className="p-3.5 bg-amber-950/40 border border-amber-600/50 rounded-xl text-amber-200 text-xs flex items-start gap-3 shadow-md animate-in slide-in-from-top-2">
          <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
          <div className="flex-1 min-w-0">
            <h4 className="font-bold text-amber-300 text-xs uppercase tracking-wide font-mono">
              New Unverified Device Connected to Your Network ({newIntruders} New Host)
            </h4>
            <p className="text-[11px] text-amber-200/90 mt-0.5">
              A new device was detected on your local subnet that was not previously registered. Verify if this is your phone or an unauthorized intruder before granting local trust.
            </p>
          </div>
        </div>
      )}

      {/* KPI Stats Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
        <div className="p-3 bg-slate-900/50 rounded-lg border border-slate-800">
          <span className="text-[10px] text-slate-400 uppercase tracking-wider block font-mono">
            Connected Devices
          </span>
          <span className="text-base font-bold font-mono text-slate-100 tabular-nums">
            {devices.length} Active
          </span>
        </div>

        <div className="p-3 bg-slate-900/50 rounded-lg border border-slate-800">
          <span className="text-[10px] text-emerald-400 uppercase tracking-wider block font-mono">
            Trusted & Known
          </span>
          <span className="text-base font-bold font-mono text-emerald-400 tabular-nums">
            {trustedCount} Devices
          </span>
        </div>

        <div className="p-3 bg-slate-900/50 rounded-lg border border-slate-800">
          <span className="text-[10px] text-amber-400 uppercase tracking-wider block font-mono">
            Unverified / New
          </span>
          <span className="text-base font-bold font-mono text-amber-400 tabular-nums">
            {untrustedCount} Hosts
          </span>
        </div>

        <div className="p-3 bg-slate-900/50 rounded-lg border border-slate-800">
          <span className="text-[10px] text-blue-400 uppercase tracking-wider block font-mono">
            Live Bandwidth &amp; Ping
          </span>
          <span className="text-xs font-bold font-mono text-slate-100 block mt-1 tabular-nums">
            ↓ {telemetry?.downloadKBps ?? 0} KB/s · ↑ {telemetry?.uploadKBps ?? 0} KB/s
          </span>
          <span className="text-[10px] text-slate-400 font-mono block">
            {activeIface} {telemetry?.gatewayLatencyMs != null ? `· ${telemetry.gatewayLatencyMs}ms ping` : ''}
          </span>
        </div>
      </div>

      {/* What Is Making Your Network Slow? (Bandwidth & Active Connection Hog Monitor) */}
      {telemetry && (
        <div className="p-4 bg-slate-950/70 border border-slate-800 rounded-xl space-y-2.5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2 border-b border-slate-800/80">
            <div>
              <h3 className="text-xs font-bold text-slate-100 flex items-center gap-2">
                <Cpu className="w-4 h-4 text-cyan-400" />
                <span>Network Slowdown &amp; Bandwidth Hog Inspector</span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300">
                  {telemetry.activeTcpCount} Active Sockets · {telemetry.linkSpeedMbps ? `${telemetry.linkSpeedMbps} Mbps Link` : telemetry.adapterName}
                </span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Identifies apps opening excessive sockets or saturating download/upload speed, alongside unrecognized LAN devices hitting your router.
              </p>
            </div>
          </div>

          {telemetry.topNetworkProcesses.length === 0 ? (
            <div className="text-[11px] font-mono text-slate-400 py-2">
              No heavy network consumers active right now. Bandwidth utilization is low.
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2 font-mono text-xs">
              {telemetry.topNetworkProcesses.slice(0, 6).map((proc) => (
                <div
                  key={proc.pid}
                  className={`p-2.5 rounded-lg border flex items-center justify-between gap-2 ${
                    proc.statusTag === 'bandwidth_hog'
                      ? 'bg-red-950/25 border-red-800/50'
                      : proc.statusTag === 'heavy_connections'
                      ? 'bg-amber-950/20 border-amber-800/40'
                      : 'bg-slate-900/60 border-slate-800/70'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="font-bold text-slate-100 truncate">
                      {proc.name} <span className="text-slate-400 font-normal">(PID {proc.pid})</span>
                    </div>
                    <div className="text-[10px] text-slate-400 truncate">
                      Peers: {proc.remoteAddresses.slice(0, 2).join(', ') || 'Local / Idle'}
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <span
                      className={`text-[10px] font-bold px-2 py-0.5 rounded block ${
                        proc.statusTag === 'bandwidth_hog'
                          ? 'bg-red-900/70 text-red-200'
                          : proc.statusTag === 'heavy_connections'
                          ? 'bg-amber-900/60 text-amber-200'
                          : 'bg-emerald-950/70 text-emerald-300'
                      }`}
                    >
                      {proc.activeConnections} Sockets
                    </span>
                    <span className="text-[10px] text-slate-400 block mt-0.5">
                      {proc.statusTag === 'bandwidth_hog'
                        ? 'Slowing Network'
                        : proc.statusTag === 'heavy_connections'
                        ? 'Elevated Traffic'
                        : `${proc.memoryMb} MB RAM`}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Devices Table / List */}
      <div className="border border-slate-800 rounded-xl overflow-hidden bg-slate-950/40">
        <div className="px-4 py-2.5 bg-slate-900/60 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Wifi className="w-4 h-4 text-blue-400" />
            <h3 className="text-xs font-bold text-slate-100 uppercase tracking-wider font-mono">
              Active Network Discovered Hosts ({devices.length})
            </h3>
          </div>
          <span className="text-[10px] text-slate-400 font-mono">
            Auto-refreshes every 25s
          </span>
        </div>

        {devices.length === 0 ? (
          <div className="py-12 text-center text-slate-400 text-xs">
            <Wifi className="w-8 h-8 text-slate-600 mx-auto mb-2 animate-pulse" />
            <span>Scanning local subnet and gathering neighbor tables...</span>
          </div>
        ) : (
          <div className="divide-y divide-slate-800/60">
            {devices.map((dev) => {
              const isAnalyzing = analyzingMac === dev.mac;
              const isEditing = editingLabelMac === dev.mac;

              return (
                <div key={dev.mac} className="p-3.5 hover:bg-slate-900/40 transition-colors space-y-2">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                    {/* Device Identifier & Vendor */}
                    <div className="flex items-center gap-3 min-w-0">
                      <div className="w-9 h-9 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-center shrink-0">
                        {getDeviceIcon(dev.vendor)}
                      </div>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-bold text-slate-100 font-mono">
                            {dev.customLabel || dev.hostname || dev.ip}
                          </span>
                          {dev.isGateway && (
                            <span className="text-[9px] font-mono font-bold bg-blue-500/20 text-blue-300 border border-blue-500/30 px-1.5 py-0.5 rounded">
                              ROUTER / GATEWAY
                            </span>
                          )}
                          {dev.isNew && (
                            <span className="text-[9px] font-mono font-bold bg-amber-500/20 text-amber-300 border border-amber-500/30 px-1.5 py-0.5 rounded">
                              NEW DEVICE
                            </span>
                          )}
                          {(dev.activeConnections ?? 0) > 0 && (
                            <span className="text-[9px] font-mono font-bold bg-cyan-950/70 text-cyan-300 border border-cyan-700/50 px-1.5 py-0.5 rounded">
                              {dev.activeConnections} Active Sockets
                            </span>
                          )}
                          <span
                            className={`text-[9px] font-mono font-bold uppercase px-1.5 py-0.5 rounded ${
                              dev.status === 'trusted'
                                ? 'bg-emerald-950/60 text-emerald-400 border border-emerald-800/40'
                                : dev.status === 'blocked'
                                ? 'bg-red-950/60 text-red-400 border border-red-800/40'
                                : 'bg-slate-800 text-slate-300'
                            }`}
                          >
                            {dev.status}
                          </span>
                        </div>
                        <div className="flex items-center gap-2 text-[11px] text-slate-400 font-mono mt-0.5">
                          <span>IP: {dev.ip}</span>
                          <span>·</span>
                          <span>MAC: {dev.mac}</span>
                          <span>·</span>
                          <span className="text-slate-300">{dev.vendor}</span>
                        </div>
                      </div>
                    </div>

                    {/* Action Buttons */}
                    <div className="flex items-center gap-1.5 shrink-0 self-end sm:self-auto">
                      <button
                        onClick={() => handleAiInspect(dev)}
                        disabled={isAnalyzing}
                        className="flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-blue-300 hover:text-white bg-blue-950/50 hover:bg-blue-900/60 border border-blue-800/50 rounded transition-colors"
                        title="Analyze host telemetry with Gemini AI"
                      >
                        <Sparkles className={`w-3 h-3 text-blue-400 ${isAnalyzing ? 'animate-spin' : ''}`} />
                        <span>{isAnalyzing ? 'AI Inspecting…' : 'AI Inspect & Guard'}</span>
                      </button>

                      {dev.status !== 'trusted' ? (
                        <button
                          onClick={() => handleTrustChange(dev.mac, 'trusted')}
                          className="flex items-center gap-1 px-2 py-1 text-[11px] text-emerald-400 hover:text-emerald-300 bg-emerald-950/40 border border-emerald-800/40 rounded transition-colors"
                          title="Mark this device as known and trusted"
                        >
                          <ShieldCheck className="w-3 h-3" />
                          <span>Trust</span>
                        </button>
                      ) : (
                        <button
                          onClick={() => handleTrustChange(dev.mac, 'untrusted')}
                          className="px-2 py-1 text-[11px] text-slate-400 hover:text-slate-200 bg-slate-900 border border-slate-800 rounded transition-colors"
                          title="Revoke trust"
                        >
                          Revoke
                        </button>
                      )}

                      {!dev.isGateway && (
                        <button
                          onClick={() => handleFirewallToggleDevice(dev)}
                          disabled={blockingMac === dev.mac}
                          className={`flex items-center gap-1 px-2 py-1 text-[11px] border rounded transition-colors ${
                            dev.status === 'blocked'
                              ? 'text-amber-300 bg-amber-950/40 border-amber-700/50 hover:bg-amber-900/50'
                              : 'text-red-400 bg-red-950/30 border-red-800/40 hover:bg-red-900/50 hover:text-white'
                          }`}
                          title={dev.status === 'blocked' ? 'Unblock device IP in Windows Firewall' : 'Block unknown/slowing device IP in Windows Firewall'}
                        >
                          <Lock className="w-3 h-3" />
                          <span>{blockingMac === dev.mac ? '…' : dev.status === 'blocked' ? 'Unblock' : 'Block IP'}</span>
                        </button>
                      )}

                      <button
                        onClick={() => {
                          setEditingLabelMac(isEditing ? null : dev.mac);
                          setLabelInput(dev.customLabel || '');
                        }}
                        className="p-1 text-slate-400 hover:text-slate-200 bg-slate-900 border border-slate-800 rounded transition-colors"
                        title="Set custom friendly label"
                      >
                        <Tag className="w-3 h-3" />
                      </button>
                    </div>
                  </div>

                  {/* Inline Label Editing */}
                  {isEditing && (
                    <div className="flex items-center gap-2 pt-1 animate-in fade-in">
                      <input
                        type="text"
                        placeholder="e.g. My iPhone, Living Room TV, Work Laptop"
                        value={labelInput}
                        onChange={(e) => setLabelInput(e.target.value)}
                        onKeyDown={(e) => e.key === 'Enter' && handleSaveLabel(dev.mac)}
                        className="flex-1 bg-slate-900 border border-slate-800 focus:border-blue-500 rounded px-2.5 py-1 text-xs text-slate-200 font-mono outline-none"
                      />
                      <button
                        onClick={() => handleSaveLabel(dev.mac)}
                        className="px-3 py-1 bg-blue-600 hover:bg-blue-500 text-white rounded text-xs font-semibold"
                      >
                        Save
                      </button>
                      <button
                        onClick={() => setEditingLabelMac(null)}
                        className="px-2 py-1 text-slate-400 hover:text-slate-200 text-xs"
                      >
                        Cancel
                      </button>
                    </div>
                  )}

                  {/* AI Analysis Result Card */}
                  {dev.aiAnalysis && (
                    <div className="p-3 bg-slate-900/70 border border-blue-900/40 rounded-lg text-xs space-y-1.5 animate-in fade-in">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-1.5">
                          <Sparkles className="w-3.5 h-3.5 text-blue-400" />
                          <span className="font-bold text-slate-200">Gemini Network Threat Briefing:</span>
                          <span className="text-slate-400">({dev.aiAnalysis.deviceCategory})</span>
                        </div>
                        <span
                          className={`font-mono text-[10px] font-bold uppercase px-1.5 py-0.5 rounded ${
                            dev.aiAnalysis.riskLevel === 'safe'
                              ? 'bg-emerald-950 text-emerald-300'
                              : 'bg-amber-950 text-amber-300'
                          }`}
                        >
                          Risk: {dev.aiAnalysis.riskLevel}
                        </span>
                      </div>
                      <p className="text-slate-300 text-[11px] leading-relaxed">
                        {dev.aiAnalysis.assessment}
                      </p>
                      <div className="text-[11px] font-mono text-blue-300 bg-blue-950/40 p-1.5 rounded border border-blue-900/30">
                        🛡️ Recommended Posture: {dev.aiAnalysis.recommendedAction}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
