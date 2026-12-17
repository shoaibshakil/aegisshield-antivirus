import React from 'react';
import {
  Zap,
  CheckCircle2,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react';
import type { HealthScoreBreakdown } from '../engine/healthScore.ts';

interface SecurityHealthGaugeProps {
  health: HealthScoreBreakdown;
  onRemediateAll: () => void;
  onNavigateToShields: () => void;
  onNavigateToAdvisor: () => void;
}

export const SecurityHealthGauge: React.FC<SecurityHealthGaugeProps> = ({
  health,
  onRemediateAll,
  onNavigateToShields,
  onNavigateToAdvisor,
}) => {
  const isHealthy = health.score >= 90;
  const isWarning = health.score >= 50 && health.score < 90;

  const accentPrimary = isHealthy ? '#10b981' : isWarning ? '#f59e0b' : '#ef4444';
  const accentSecondary = isHealthy ? '#06b6d4' : isWarning ? '#fb923c' : '#f43f5e';

  const radius = 28;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (health.score / 100) * circumference;

  return (
    <div className="p-4 sm:p-5 rounded-2xl card-3d spatial-grid-bg relative overflow-hidden">
      {/* Subtle static ambient light highlight (no continuous GPU animation) */}
      <div
        className="absolute -right-20 -top-24 w-64 h-64 rounded-full opacity-15 pointer-events-none"
        style={{
          background: `radial-gradient(circle, ${accentPrimary} 0%, transparent 70%)`,
        }}
      />

      <div className="relative flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        {/* Left: Lightweight 3D Isometric Faceted SVG Shield Core + Score */}
        <div className="flex items-center gap-4 shrink-0">
          <div className="relative w-20 h-20 flex items-center justify-center shrink-0">
            {/* 3D Isometric Shield Vector + Telemetry Arc */}
            <svg className="w-20 h-20" viewBox="0 0 84 84" aria-hidden="true">
              <defs>
                <linearGradient id="aegisShieldLeft" x1="0" y1="0" x2="1" y2="1">
                  <stop offset="0%" stopColor={accentPrimary} stopOpacity="0.95" />
                  <stop offset="100%" stopColor="#0f172a" stopOpacity="0.95" />
                </linearGradient>
                <linearGradient id="aegisShieldRight" x1="1" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={accentSecondary} stopOpacity="0.85" />
                  <stop offset="100%" stopColor="#020617" stopOpacity="0.95" />
                </linearGradient>
                <linearGradient id="aegisBaseRing" x1="0" y1="0" x2="1" y2="0">
                  <stop offset="0%" stopColor={accentPrimary} />
                  <stop offset="100%" stopColor={accentSecondary} />
                </linearGradient>
              </defs>

              {/* Orbital 3D Base Ring */}
              <circle
                cx="42"
                cy="42"
                r={radius + 8}
                stroke="rgba(148,163,184,0.14)"
                strokeWidth="3"
                fill="none"
              />
              <circle
                cx="42"
                cy="42"
                r={radius + 8}
                stroke="url(#aegisBaseRing)"
                strokeWidth="3"
                strokeDasharray={2 * Math.PI * (radius + 8)}
                strokeDashoffset={
                  2 * Math.PI * (radius + 8) - (health.score / 100) * (2 * Math.PI * (radius + 8))
                }
                strokeLinecap="round"
                fill="none"
                transform="rotate(-90 42 42)"
              />

              {/* 3D Isometric Pedestal Shadow */}
              <ellipse cx="42" cy="64" rx="16" ry="4" fill="rgba(0,0,0,0.55)" />

              {/* Left 3D Shield Facet */}
              <path
                d="M42 18 L24 25 L24 41 C24 51 32 58 42 62 Z"
                fill="url(#aegisShieldLeft)"
                stroke="rgba(255,255,255,0.22)"
                strokeWidth="0.9"
              />
              {/* Right 3D Shield Facet */}
              <path
                d="M42 18 L60 25 L60 41 C60 51 52 58 42 62 Z"
                fill="url(#aegisShieldRight)"
                stroke="rgba(255,255,255,0.12)"
                strokeWidth="0.9"
              />
              {/* Specular Top Edge */}
              <path
                d="M42 21 L27 27 L42 33 L57 27 Z"
                fill="rgba(255,255,255,0.14)"
              />
              {/* Center Score Badge */}
              <text
                x="42"
                y="45"
                textAnchor="middle"
                fill="#ffffff"
                fontSize="12"
                fontWeight="800"
                fontFamily="monospace"
              >
                {health.score}%
              </text>
            </svg>
          </div>

          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`text-[10px] font-mono font-bold uppercase px-2 py-0.5 rounded-md border ${
                  isHealthy
                    ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300'
                    : isWarning
                    ? 'bg-amber-950/60 border-amber-500/40 text-amber-300'
                    : 'bg-red-950/60 border-red-500/40 text-red-300'
                }`}
              >
                {health.rating} Posture
              </span>
              <span className="text-[11px] font-mono text-slate-400">
                Offline + Hybrid Engine Armed
              </span>
            </div>
            <h2 className="text-base font-extrabold tracking-tight text-slate-100">
              {isHealthy
                ? 'System Shielded & Hardened'
                : isWarning
                ? 'Attention Advised on Security Posture'
                : 'Active Threat Interception Needed'}
            </h2>
            <p className="text-xs text-slate-400 max-w-md">
              Real-time File Watcher, Ransomware Burst Monitor, USB Guard &amp; Defender cooperation telemetry.
            </p>
          </div>
        </div>

        {/* Right: 3 Raised 3D Bento Sub-Factor Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 flex-1">
          {/* Factor 1 */}
          <div className="p-3 rounded-xl bg-slate-900/75 border border-slate-800/90 shadow-[inset_0_1px_0_rgba(255,255,255,0.06)] space-y-1">
            <div className="flex items-center justify-between text-[11px] font-mono">
              <span className="text-slate-400">Threat Posture</span>
              {health.threatsPenalty === 0 ? (
                <span className="text-emerald-400 font-bold flex items-center gap-1">
                  <CheckCircle2 className="w-3.5 h-3.5" /> Clean
                </span>
              ) : (
                <span className="text-red-400 font-bold flex items-center gap-1">
                  <ShieldAlert className="w-3.5 h-3.5" /> -{health.threatsPenalty}%
                </span>
              )}
            </div>
            <p className="text-[11px] text-slate-300 truncate" title={health.factors.threatsDescription}>
              {health.factors.threatsDescription}
            </p>
          </div>

          {/* Factor 2 */}
          <div
            onClick={onNavigateToShields}
            className="p-3 rounded-xl card-3d-interactive cursor-pointer space-y-1"
          >
            <div className="flex items-center justify-between text-[11px] font-mono">
              <span className="text-slate-400">Defense Shields</span>
              <span className="text-cyan-400 font-bold flex items-center gap-1">
                <ShieldCheck className="w-3.5 h-3.5" />
                {health.shieldsBonus === 25 ? '5/5 ON' : `${health.shieldsBonus}/25`}
              </span>
            </div>
            <p className="text-[11px] text-slate-300 truncate" title={health.factors.shieldsDescription}>
              {health.factors.shieldsDescription}
            </p>
          </div>

          {/* Factor 3 */}
          <div
            onClick={onNavigateToAdvisor}
            className="p-3 rounded-xl card-3d-interactive cursor-pointer space-y-1"
          >
            <div className="flex items-center justify-between text-[11px] font-mono">
              <span className="text-slate-400">OS Hardening</span>
              {health.vulnerabilityPenalty === 0 ? (
                <span className="text-emerald-400 font-bold flex items-center gap-1">
                  <CheckCircle2 className="w-3.5 h-3.5" /> Secured
                </span>
              ) : (
                <span className="text-amber-400 font-bold flex items-center gap-1">
                  <SlidersHorizontal className="w-3.5 h-3.5" /> -{health.vulnerabilityPenalty}%
                </span>
              )}
            </div>
            <p className="text-[11px] text-slate-300 truncate" title={health.factors.vulnerabilitiesDescription}>
              {health.factors.vulnerabilitiesDescription}
            </p>
          </div>
        </div>

        {/* Action Button if score < 100 */}
        {health.score < 100 && (
          <div className="shrink-0 self-start xl:self-center">
            <button
              onClick={onRemediateAll}
              className={`flex items-center gap-1.5 px-3.5 py-2 text-xs font-bold text-white rounded-xl transition-all whitespace-nowrap ${
                health.threatsPenalty > 0
                  ? 'bg-red-600 hover:bg-red-500 shadow-lg shadow-red-950/50'
                  : 'btn-3d-primary'
              }`}
            >
              <Zap className="w-3.5 h-3.5 text-amber-300" />
              <span>{health.threatsPenalty > 0 ? 'Fix All Threats' : 'Boost to 100%'}</span>
            </button>
          </div>
        )}
      </div>

      {/* Unused variable keep clean for TS */}
      <span className="hidden">{circumference + strokeDashoffset}</span>
    </div>
  );
};

