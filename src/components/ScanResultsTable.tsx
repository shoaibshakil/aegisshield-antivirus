import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Lock,
  Trash2,
  Eye,
  Search,
  Filter,
  FileCode,
  Check,
  Zap,
  CheckCheck,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react';
import type { ScanResult, ThreatSeverity } from '../engine/types.ts';

interface ScanResultsTableProps {
  results: ScanResult[];
  onInspect: (result: ScanResult) => void;
  onQuarantine: (result: ScanResult) => void;
  onShred: (result: ScanResult) => void;
  onRemediateAll?: () => void;
  onWhitelistAll?: () => void;
  onCleanJunk?: () => void;
}

export const ScanResultsTable: React.FC<ScanResultsTableProps> = ({
  results,
  onInspect,
  onQuarantine,
  onShred,
  onRemediateAll,
  onWhitelistAll,
  onCleanJunk,
}) => {
  const [filter, setFilter] = useState<'all' | 'malicious' | 'suspicious' | 'clean'>('all');
  const [search, setSearch] = useState('');
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);

  const activeThreats = results.filter(
    (r) => (r.status === 'malicious' || r.status === 'suspicious') && !r.quarantined && !r.shredded
  );
  const unresolvedThreatsCount = activeThreats.length;

  const filteredResults = results.filter((item) => {
    if (filter !== 'all' && item.status !== filter) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        item.name.toLowerCase().includes(q) ||
        item.path.toLowerCase().includes(q) ||
        (item.threatName && item.threatName.toLowerCase().includes(q)) ||
        item.sha256.toLowerCase().includes(q)
      );
    }
    return true;
  });

  useEffect(() => {
    setCurrentPage(1);
  }, [filter, search]);

  const totalPages = Math.max(1, Math.ceil(filteredResults.length / pageSize));
  const validPage = Math.min(currentPage, totalPages);
  const pagedResults = filteredResults.slice((validPage - 1) * pageSize, validPage * pageSize);

  const maliciousCount = results.filter((r) => r.status === 'malicious').length;
  const suspiciousCount = results.filter((r) => r.status === 'suspicious').length;
  const cleanCount = results.filter((r) => r.status === 'clean').length;

  return (
    <div className="space-y-3">
      {/* 1. Prominent One-Click Fix Action Banner (Visible when active threats exist) */}
      {unresolvedThreatsCount > 0 && onRemediateAll && (
        <div className="p-3 bg-gradient-to-r from-red-950/70 via-slate-900 to-red-950/50 border border-red-700/60 rounded-xl flex flex-col sm:flex-row sm:items-center justify-between gap-3 shadow-lg shadow-red-950/40 animate-in slide-in-from-top-1">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-red-600/20 border border-red-500/40 flex items-center justify-center text-red-400 shrink-0">
              <ShieldAlert className="w-5 h-5 animate-pulse text-red-400" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className="text-xs font-bold text-red-200">
                  {unresolvedThreatsCount} Threat{unresolvedThreatsCount > 1 ? 's' : ''} Detected ({maliciousCount} Malicious, {suspiciousCount} Suspicious)
                </span>
                <span className="text-[10px] bg-red-900/70 text-red-200 border border-red-800 px-1.5 py-0.2 rounded font-mono font-bold uppercase tracking-wider">
                  Action Required
                </span>
              </div>
              <p className="text-[11px] text-red-300/80 mt-0.5 truncate">
                Instantly quarantine all identified trojans and suspicious binaries into the AES-GCM vault with one click.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0 self-start sm:self-auto">
            {onWhitelistAll && (
              <button
                onClick={onWhitelistAll}
                className="px-2.5 py-1.5 text-xs text-slate-300 hover:text-white bg-slate-800/80 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors font-medium whitespace-nowrap"
                title="Mark all flagged items as safe false positives"
              >
                Whitelist All
              </button>
            )}
            <button
              onClick={onRemediateAll}
              className="flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-bold text-white bg-red-600 hover:bg-red-500 active:scale-95 rounded-lg transition-all shadow-md shadow-red-900/60 whitespace-nowrap"
            >
              <Lock className="w-3.5 h-3.5" />
              <span>Fix All {unresolvedThreatsCount} Issues At Once</span>
            </button>
          </div>
        </div>
      )}

      {/* Table Toolbar & Segmented Filter */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-2.5">
        {/* Segmented Filter Control */}
        <div className="flex items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg text-xs overflow-x-auto">
          <button
            onClick={() => setFilter('all')}
            className={`px-3 py-1 rounded font-medium transition-colors whitespace-nowrap ${
              filter === 'all'
                ? 'bg-slate-800 text-slate-100 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            All Items ({results.length})
          </button>
          <button
            onClick={() => setFilter('malicious')}
            className={`px-3 py-1 rounded font-medium transition-colors whitespace-nowrap ${
              filter === 'malicious'
                ? 'bg-red-950/60 text-red-300 border border-red-900/50'
                : 'text-slate-400 hover:text-red-300'
            }`}
          >
            Malicious ({maliciousCount})
          </button>
          <button
            onClick={() => setFilter('suspicious')}
            className={`px-3 py-1 rounded font-medium transition-colors whitespace-nowrap ${
              filter === 'suspicious'
                ? 'bg-amber-950/60 text-amber-300 border border-amber-900/50'
                : 'text-slate-400 hover:text-amber-300'
            }`}
          >
            Suspicious ({suspiciousCount})
          </button>
          <button
            onClick={() => setFilter('clean')}
            className={`px-3 py-1 rounded font-medium transition-colors whitespace-nowrap ${
              filter === 'clean'
                ? 'bg-emerald-950/60 text-emerald-300 border border-emerald-900/50'
                : 'text-slate-400 hover:text-emerald-300'
            }`}
          >
            Clean ({cleanCount})
          </button>
        </div>

        {/* Right Actions: One-Click Fix in Toolbar + Clean Junk + Search Input */}
        <div className="flex items-center gap-2">
          {onCleanJunk && (
            <button
              onClick={onCleanJunk}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-emerald-300 hover:text-white bg-emerald-950/50 hover:bg-emerald-900/60 border border-emerald-800/60 rounded-lg transition-colors whitespace-nowrap shrink-0"
              title="Delete non-essential Windows temporary files, crash dumps, and caches safely"
            >
              <Trash2 className="w-3.5 h-3.5 text-emerald-400" />
              <span>Clean Safe Junk</span>
            </button>
          )}

          {unresolvedThreatsCount > 0 && onRemediateAll && (
            <button
              onClick={onRemediateAll}
              className="flex items-center gap-1 px-3 py-1.5 text-xs font-bold text-white bg-red-600 hover:bg-red-500 rounded-lg transition-colors shadow-sm whitespace-nowrap shrink-0"
            >
              <Zap className="w-3.5 h-3.5 text-amber-300" />
              <span>Fix All ({unresolvedThreatsCount})</span>
            </button>
          )}

          <div className="relative flex-1 sm:w-64">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search filename, threat, or hash…"
              className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder:text-slate-400 focus:outline-none focus:border-blue-500 font-mono"
            />
          </div>
        </div>
      </div>

      {/* High-Density Results Table */}
      {filteredResults.length === 0 ? (
        <div className="py-12 text-center border border-dashed border-slate-800/80 rounded-xl bg-slate-950/30 text-xs text-slate-400">
          No files matching the active filter criteria.
        </div>
      ) : (
        <div className="border border-slate-800 rounded-xl overflow-hidden bg-slate-950/40">
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 text-[11px] uppercase tracking-wider">
                <tr>
                  <th className="px-4 py-2.5">File & Location</th>
                  <th className="px-4 py-2.5">Threat Status</th>
                  <th className="px-4 py-2.5">Risk Score</th>
                  <th className="px-4 py-2.5">Entropy</th>
                  <th className="px-4 py-2.5">Size</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-300">
                {pagedResults.map((item) => {
                  const isMalicious = item.status === 'malicious';
                  const isSuspicious = item.status === 'suspicious';

                  return (
                    <tr
                      key={item.id}
                      className={`hover:bg-slate-900/40 transition-colors ${
                        item.quarantined
                          ? 'opacity-60 bg-slate-950/80'
                          : isMalicious
                          ? 'bg-red-950/10'
                          : isSuspicious
                          ? 'bg-amber-950/10'
                          : ''
                      }`}
                    >
                      {/* Name & Path */}
                      <td className="px-4 py-2.5 font-sans">
                        <div className="flex items-center gap-2">
                          <FileCode
                            className={`w-4 h-4 shrink-0 ${
                              isMalicious
                                ? 'text-red-400'
                                : isSuspicious
                                ? 'text-amber-400'
                                : 'text-slate-400'
                            }`}
                          />
                          <div className="truncate max-w-xs">
                            <span className="font-semibold text-slate-100 block font-mono text-xs truncate">
                              {item.name}
                            </span>
                            <span className="text-[10px] text-slate-400 font-mono truncate block">
                              {item.path}
                            </span>
                          </div>
                        </div>
                      </td>

                      {/* Status */}
                      <td className="px-4 py-2.5">
                        {item.quarantined ? (
                          <span className="text-amber-400 text-xs font-semibold flex items-center gap-1">
                            <Lock className="w-3 h-3" />
                            <span>Quarantined</span>
                          </span>
                        ) : item.shredded ? (
                          <span className="text-slate-400 text-xs font-semibold flex items-center gap-1">
                            <Trash2 className="w-3 h-3" />
                            <span>Shredded</span>
                          </span>
                        ) : isMalicious ? (
                          <div className="space-y-0.5">
                            <span className="text-red-400 font-bold block truncate max-w-[200px]">
                              {item.threatName || 'Malicious Threat'}
                            </span>
                            <span className="text-[10px] text-red-400/80 uppercase">
                              Threat Detected
                            </span>
                          </div>
                        ) : isSuspicious ? (
                          <div className="space-y-0.5">
                            <span className="text-amber-400 font-semibold block truncate max-w-[200px]">
                              {item.threatName || 'Heuristic Anomaly'}
                            </span>
                            <span className="text-[10px] text-amber-400/80 uppercase">
                              Suspicious
                            </span>
                          </div>
                        ) : (
                          <span className="text-emerald-400 flex items-center gap-1 font-semibold text-xs">
                            <Check className="w-3.5 h-3.5" />
                            <span>Clean</span>
                          </span>
                        )}
                      </td>

                      {/* Risk Score */}
                      <td className="px-4 py-2.5 tabular-nums">
                        <div className="flex items-center gap-2">
                          <span
                            className={`font-bold ${
                              item.riskScore >= 70
                                ? 'text-red-400'
                                : item.riskScore >= 30
                                ? 'text-amber-400'
                                : 'text-emerald-400'
                            }`}
                          >
                            {item.riskScore}
                          </span>
                          <div className="w-16 bg-slate-800 h-1.5 rounded-full overflow-hidden hidden md:block">
                            <div
                              className={`h-full ${
                                item.riskScore >= 70
                                  ? 'bg-red-500'
                                  : item.riskScore >= 30
                                  ? 'bg-amber-500'
                                  : 'bg-emerald-500'
                              }`}
                              style={{ width: `${item.riskScore}%` }}
                            />
                          </div>
                        </div>
                      </td>

                      {/* Shannon Entropy */}
                      <td className="px-4 py-2.5 tabular-nums">
                        <span
                          className={
                            item.entropy >= 7.2
                              ? 'text-red-400 font-bold'
                              : item.entropy >= 6.5
                              ? 'text-amber-400'
                              : 'text-slate-400'
                          }
                        >
                          {item.entropy.toFixed(2)}
                        </span>
                      </td>

                      {/* Size */}
                      <td className="px-4 py-2.5 tabular-nums text-slate-400">
                        {(item.size / 1024).toFixed(1)} KB
                      </td>

                      {/* Actions */}
                      <td className="px-4 py-2.5 text-right whitespace-nowrap font-sans">
                        <div className="flex items-center justify-end gap-1.5">
                          <button
                            onClick={() => onInspect(item)}
                            className="p-1.5 text-slate-300 hover:text-white hover:bg-slate-800 rounded transition-colors"
                            title="Inspect PE Headers, Win32 APIs & Hashes"
                          >
                            <Eye className="w-3.5 h-3.5 text-blue-400" />
                          </button>

                          {!item.quarantined && !item.shredded && (isMalicious || isSuspicious) && (
                            <>
                              <button
                                onClick={() => onQuarantine(item)}
                                className="p-1.5 text-amber-400 hover:text-amber-300 hover:bg-amber-950/40 rounded transition-colors"
                                title="Quarantine (AES-GCM Encrypted Isolation)"
                              >
                                <Lock className="w-3.5 h-3.5" />
                              </button>
                              <button
                                onClick={() => onShred(item)}
                                className="p-1.5 text-red-400 hover:text-red-300 hover:bg-red-950/40 rounded transition-colors"
                                title="Shred (DoD 3-Pass Overwrite)"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Pagination Controls */}
          {filteredResults.length > 0 && (
            <div className="px-4 py-3 bg-slate-900/60 border-t border-slate-800/80 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-slate-400">
              <div className="flex items-center gap-2">
                <span>
                  Showing <strong className="text-slate-200">{(validPage - 1) * pageSize + 1}</strong> to{' '}
                  <strong className="text-slate-200">{Math.min(validPage * pageSize, filteredResults.length)}</strong> of{' '}
                  <strong className="text-slate-200">{filteredResults.length}</strong> items
                </span>
                <span className="text-slate-600">|</span>
                <div className="flex items-center gap-1.5">
                  <span className="text-[11px] text-slate-500">Per page:</span>
                  <select
                    value={pageSize}
                    onChange={(e) => {
                      setPageSize(Number(e.target.value));
                      setCurrentPage(1);
                    }}
                    className="bg-slate-950 border border-slate-800 rounded px-1.5 py-0.5 text-slate-300 text-xs focus:outline-none focus:border-cyan-500"
                  >
                    <option value={25}>25</option>
                    <option value={50}>50</option>
                    <option value={100}>100</option>
                    <option value={250}>250</option>
                  </select>
                </div>
              </div>

              {totalPages > 1 && (
                <div className="flex items-center gap-1">
                  <button
                    disabled={validPage <= 1}
                    onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                    className="p-1 rounded bg-slate-800/70 hover:bg-slate-700 disabled:opacity-30 disabled:hover:bg-slate-800/70 text-slate-300 transition-colors"
                    title="Previous Page"
                  >
                    <ChevronLeft className="w-4 h-4" />
                  </button>

                  <span className="px-2.5 py-1 rounded bg-slate-950 border border-slate-800 text-slate-300 font-mono text-xs font-semibold">
                    Page {validPage} / {totalPages}
                  </span>

                  <button
                    disabled={validPage >= totalPages}
                    onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                    className="p-1 rounded bg-slate-800/70 hover:bg-slate-700 disabled:opacity-30 disabled:hover:bg-slate-800/70 text-slate-300 transition-colors"
                    title="Next Page"
                  >
                    <ChevronRight className="w-4 h-4" />
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
