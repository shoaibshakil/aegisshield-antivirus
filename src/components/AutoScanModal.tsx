import React, { useState, useEffect } from 'react';
import {
  X,
  Clock,
  FolderMinus,
  Calendar,
  CheckCircle2,
  Trash2,
  Plus,
  Shield,
  HardDrive,
  Sliders,
  AlertCircle,
} from 'lucide-react';
import {
  getAutoScanConfig,
  saveAutoScanConfig,
  getExcludedFolders,
  addExcludedFolder,
  removeExcludedFolder,
  type AutoScanConfigData,
} from '../engine/windowsApi.ts';

interface AutoScanModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const AutoScanModal: React.FC<AutoScanModalProps> = ({ isOpen, onClose }) => {
  const [activeTab, setActiveTab] = useState<'schedule' | 'exclusions'>('schedule');
  const [config, setConfig] = useState<AutoScanConfigData>({
    enabled: true,
    frequency: 'weekly',
    intervalDays: 7,
    scanType: 'system',
  });
  const [exclusions, setExclusions] = useState<string[]>([]);
  const [newExclusionInput, setNewExclusionInput] = useState('');
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (isOpen) {
      getAutoScanConfig().then(setConfig).catch(console.error);
      getExcludedFolders().then(setExclusions).catch(console.error);
    }
  }, [isOpen]);

  if (!isOpen) return null;

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 3500);
  };

  const handleUpdateInterval = async (days: number, freq: AutoScanConfigData['frequency']) => {
    setSaving(true);
    try {
      const updated = await saveAutoScanConfig({
        intervalDays: days,
        frequency: freq,
      });
      setConfig(updated);
      window.dispatchEvent(new Event('aegis-auto-scan-updated'));
      showToast(`Auto-Scan frequency set to ${freq.toUpperCase()} (Every ${days} days).`);
    } catch {
      showToast('Failed to update schedule.');
    } finally {
      setSaving(false);
    }
  };

  const handleToggleAutoScan = async () => {
    setSaving(true);
    try {
      const updated = await saveAutoScanConfig({
        enabled: !config.enabled,
      });
      setConfig(updated);
      window.dispatchEvent(new Event('aegis-auto-scan-updated'));
      showToast(updated.enabled ? 'Auto-Scan enabled.' : 'Auto-Scan paused.');
    } catch {
      showToast('Failed to update status.');
    } finally {
      setSaving(false);
    }
  };

  const handleUpdateScanType = async (scanType: 'system' | 'quick' | 'deep') => {
    try {
      const updated = await saveAutoScanConfig({ scanType });
      setConfig(updated);
      window.dispatchEvent(new Event('aegis-auto-scan-updated'));
      showToast(`Auto-Scan target depth set to ${scanType.toUpperCase()}`);
    } catch {}
  };

  const handleAddExclusion = async (pathToAdd?: string) => {
    const target = (pathToAdd || newExclusionInput).trim();
    if (!target) return;
    try {
      const updated = await addExcludedFolder(target);
      setExclusions(updated);
      setNewExclusionInput('');
      showToast(`Excluded folder added: ${target}`);
    } catch {
      showToast('Failed to add excluded path.');
    }
  };

  const handleRemoveExclusion = async (pathToRemove: string) => {
    try {
      const updated = await removeExcludedFolder(pathToRemove);
      setExclusions(updated);
      showToast(`Exclusion removed.`);
    } catch {
      showToast('Failed to remove exclusion.');
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-in fade-in duration-150">
      <div className="bg-slate-900 border border-slate-800 rounded-xl max-w-xl w-full flex flex-col shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-800 bg-slate-950/70">
          <div className="flex items-center gap-2">
            <Clock className="w-4 h-4 text-blue-400" />
            <h3 className="text-sm font-bold text-slate-100">Auto-Scan Scheduler & Folder Exclusions</h3>
          </div>
          <button
            onClick={onClose}
            className="p-1 text-slate-400 hover:text-slate-100 rounded hover:bg-slate-800 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Tab Switcher */}
        <div className="flex border-b border-slate-800 bg-slate-950/40 px-5 pt-2 gap-4 text-xs">
          <button
            onClick={() => setActiveTab('schedule')}
            className={`pb-2.5 font-medium border-b-2 transition-colors flex items-center gap-1.5 ${
              activeTab === 'schedule'
                ? 'border-blue-500 text-blue-400 font-bold'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <Calendar className="w-3.5 h-3.5" />
            <span>Auto-Scan Schedule</span>
          </button>
          <button
            onClick={() => setActiveTab('exclusions')}
            className={`pb-2.5 font-medium border-b-2 transition-colors flex items-center gap-1.5 ${
              activeTab === 'exclusions'
                ? 'border-blue-500 text-blue-400 font-bold'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <FolderMinus className="w-3.5 h-3.5" />
            <span>Folder Exclusions ({exclusions.length})</span>
          </button>
        </div>

        {toastMessage && (
          <div className="px-5 py-2 bg-emerald-950/60 border-b border-emerald-800/40 text-emerald-300 text-xs flex items-center gap-2">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>{toastMessage}</span>
          </div>
        )}

        {/* Tab 1: Auto-Scan Scheduler */}
        {activeTab === 'schedule' && (
          <div className="p-5 space-y-4">
            {/* Enable Toggle */}
            <div className="p-3.5 bg-slate-950/70 border border-slate-800 rounded-lg flex items-center justify-between">
              <div>
                <span className="text-xs font-bold text-slate-100 block">Automatic Background Scanning</span>
                <span className="text-[11px] text-slate-400">
                  Runs silently in the background with Low CPU / Zero-Lag priority.
                </span>
              </div>
              <button
                onClick={handleToggleAutoScan}
                className={`w-10 h-5 rounded-full transition-colors relative shrink-0 ml-4 ${
                  config.enabled ? 'bg-blue-600' : 'bg-slate-700'
                }`}
              >
                <div
                  className={`w-3.5 h-3.5 bg-white rounded-full transition-transform absolute top-0.5 ${
                    config.enabled ? 'left-5' : 'left-1'
                  }`}
                />
              </button>
            </div>

            {/* Frequency Options */}
            <div className="space-y-2">
              <label className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono block">
                Scan Frequency (Days / Months Interval)
              </label>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs font-mono">
                {[
                  { label: 'Daily', days: 1, freq: 'daily' as const },
                  { label: 'Every 3 Days', days: 3, freq: 'custom_days' as const },
                  { label: 'Weekly (7 Days)', days: 7, freq: 'weekly' as const },
                  { label: 'Monthly (30 Days)', days: 30, freq: 'monthly' as const },
                ].map((item) => (
                  <button
                    key={item.days}
                    onClick={() => handleUpdateInterval(item.days, item.freq)}
                    className={`p-2.5 rounded-lg border text-center transition-all ${
                      config.intervalDays === item.days
                        ? 'bg-blue-950/60 border-blue-500 text-blue-300 font-bold'
                        : 'bg-slate-950/40 border-slate-800 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                    }`}
                  >
                    <span className="block text-xs font-bold">{item.label}</span>
                    <span className="text-[10px] text-slate-500">Every {item.days}d</span>
                  </button>
                ))}
              </div>
            </div>

            {/* Target Depth */}
            <div className="space-y-2">
              <label className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono block">
                Scheduled Scan Scope
              </label>
              <div className="grid grid-cols-2 gap-2 text-xs">
                <button
                  onClick={() => handleUpdateScanType('system')}
                  className={`p-2.5 rounded-lg border text-left transition-all ${
                    config.scanType === 'system'
                      ? 'bg-blue-950/60 border-blue-500 text-blue-300 font-semibold'
                      : 'bg-slate-950/40 border-slate-800 text-slate-400 hover:border-slate-700'
                  }`}
                >
                  <span className="font-bold block text-slate-200">Full System & All Drives</span>
                  <span className="text-[11px] text-slate-400">Scans all fixed disks, startup vectors, memory.</span>
                </button>
                <button
                  onClick={() => handleUpdateScanType('quick')}
                  className={`p-2.5 rounded-lg border text-left transition-all ${
                    config.scanType === 'quick'
                      ? 'bg-blue-950/60 border-blue-500 text-blue-300 font-semibold'
                      : 'bg-slate-950/40 border-slate-800 text-slate-400 hover:border-slate-700'
                  }`}
                >
                  <span className="font-bold block text-slate-200">Quick Criticals Sweep</span>
                  <span className="text-[11px] text-slate-400">Sweeps running processes and startup keys.</span>
                </button>
              </div>
            </div>

            {/* Next Scheduled Countdown */}
            <div className="p-3 bg-slate-950/50 border border-slate-800/80 rounded-lg text-xs font-mono text-slate-400 flex items-center justify-between">
              <span>Next Scheduled Auto-Scan:</span>
              <span className="text-blue-400 font-bold">
                {config.nextScan ? new Date(config.nextScan).toLocaleDateString() : 'Pending'}
              </span>
            </div>
          </div>
        )}

        {/* Tab 2: Folder Exclusions */}
        {activeTab === 'exclusions' && (
          <div className="p-5 space-y-4">
            <div>
              <label className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono block mb-1">
                Add Folder or Path to Skip During Scans
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  placeholder="e.g. D:\Games or C:\MySecretFolder"
                  value={newExclusionInput}
                  onChange={(e) => setNewExclusionInput(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && handleAddExclusion()}
                  className="flex-1 bg-slate-950 border border-slate-800 focus:border-blue-500 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 placeholder:text-slate-500 outline-none"
                />
                <button
                  onClick={() => handleAddExclusion()}
                  disabled={!newExclusionInput.trim()}
                  className="px-3 py-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Add</span>
                </button>
              </div>

              {/* Quick Presets */}
              <div className="flex items-center gap-1.5 mt-2 flex-wrap text-[10px] font-mono">
                <span className="text-slate-500">Presets:</span>
                <button
                  onClick={() => handleAddExclusion('D:\\Games')}
                  className="px-2 py-0.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded"
                >
                  + D:\Games
                </button>
                <button
                  onClick={() => handleAddExclusion('C:\\SteamLibrary')}
                  className="px-2 py-0.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded"
                >
                  + C:\SteamLibrary
                </button>
              </div>
            </div>

            {/* Excluded Folders List */}
            <div className="space-y-1.5">
              <span className="text-[11px] font-mono uppercase tracking-wider text-slate-400 block">
                Excluded Folders & Whitelist ({exclusions.length})
              </span>
              <div className="border border-slate-800 rounded-lg overflow-hidden bg-slate-950/40 divide-y divide-slate-800/60 max-h-48 overflow-y-auto">
                {exclusions.length === 0 ? (
                  <div className="p-4 text-center text-xs text-slate-500 font-mono">
                    No folders excluded. AegisShield will scan all directories.
                  </div>
                ) : (
                  exclusions.map((folder, idx) => (
                    <div key={idx} className="p-2.5 px-3 flex items-center justify-between text-xs font-mono hover:bg-slate-900/40">
                      <span className="text-slate-300 truncate max-w-sm">{folder}</span>
                      <button
                        onClick={() => handleRemoveExclusion(folder)}
                        className="p-1 text-slate-400 hover:text-red-400 rounded transition-colors"
                        title="Remove exclusion"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        )}

        {/* Footer */}
        <div className="px-5 py-3 border-t border-slate-800 bg-slate-950/80 flex items-center justify-between">
          <span className="text-[11px] text-slate-400">Settings automatically saved and applied.</span>
          <button
            onClick={onClose}
            className="px-4 py-1.5 text-xs font-semibold text-white bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors border border-slate-700"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
};
