/**
 * AegisShield Real-Time Security Health Score Engine
 * Calculates a dynamic, transparent security percentage (0-100%) based on:
 * - Active un-quarantined/un-shredded threats from scans
 * - Active status of Core Defense Shields (File, Behavior, Ransomware, Web, USB)
 * - System vulnerability and hardening posture
 */

import type { ScanResult, ShieldStatus, VulnerabilityItem } from './types.ts';

export interface HealthScoreBreakdown {
  score: number; // 0 - 100
  rating: 'Optimal' | 'Protected' | 'Warning' | 'Critical';
  ratingColor: string;
  threatsPenalty: number;
  shieldsBonus: number;
  vulnerabilityPenalty: number;
  factors: {
    threatsDescription: string;
    shieldsDescription: string;
    vulnerabilitiesDescription: string;
  };
}

export function calculateSecurityHealthScore(
  results: ScanResult[],
  shields: ShieldStatus,
  vulnerabilities: VulnerabilityItem[]
): HealthScoreBreakdown {
  let score = 100;

  // 1. Calculate Active Unremediated Threats
  const activeMalicious = results.filter(
    (r) => r.status === 'malicious' && !r.quarantined && !r.shredded
  ).length;

  const activeSuspicious = results.filter(
    (r) => r.status === 'suspicious' && !r.quarantined && !r.shredded
  ).length;

  const threatsPenalty = activeMalicious * 25 + activeSuspicious * 10;
  score -= threatsPenalty;

  // 2. Core Shields Active State (Total 25 points weight)
  // File (6%), Behavior (6%), Ransomware (6%), Web (4%), USB (3%)
  let disabledShieldPenalty = 0;
  let activeShieldCount = 0;
  if (shields.fileShield) activeShieldCount++; else disabledShieldPenalty += 6;
  if (shields.behaviorShield) activeShieldCount++; else disabledShieldPenalty += 6;
  if (shields.ransomwareShield) activeShieldCount++; else disabledShieldPenalty += 6;
  if (shields.webShield) activeShieldCount++; else disabledShieldPenalty += 4;
  if (shields.usbShield) activeShieldCount++; else disabledShieldPenalty += 3;
  score -= disabledShieldPenalty;

  // 3. System Vulnerabilities (Total 20 points weight)
  const unmitigatedVulns = vulnerabilities.filter((v) => v.status === 'vulnerable');
  let vulnPenalty = 0;
  for (const v of unmitigatedVulns) {
    if (v.severity === 'critical') vulnPenalty += 8;
    else if (v.severity === 'warning') vulnPenalty += 4;
    else vulnPenalty += 2;
  }
  // Cap vulnerability penalty at 25
  vulnPenalty = Math.min(25, vulnPenalty);
  score -= vulnPenalty;

  // Bound score between 5% and 100%
  score = Math.max(5, Math.min(100, Math.round(score)));

  let rating: HealthScoreBreakdown['rating'] = 'Optimal';
  let ratingColor = 'text-emerald-400';

  if (score >= 90) {
    rating = 'Optimal';
    ratingColor = 'text-emerald-400';
  } else if (score >= 75) {
    rating = 'Protected';
    ratingColor = 'text-blue-400';
  } else if (score >= 50) {
    rating = 'Warning';
    ratingColor = 'text-amber-400';
  } else {
    rating = 'Critical';
    ratingColor = 'text-red-400';
  }

  const threatsDescription =
    activeMalicious > 0 || activeSuspicious > 0
      ? `${activeMalicious} malicious & ${activeSuspicious} suspicious active threat(s) need quarantine (-${threatsPenalty}%)`
      : 'No active threats detected. All scanned items secure.';

  const shieldsDescription =
    activeShieldCount === 5
      ? 'All 5 Core Defense Shields armed and guarding.'
      : `${5 - activeShieldCount} Core Defense Shield(s) disabled (-${disabledShieldPenalty}%)`;

  const vulnerabilitiesDescription =
    unmitigatedVulns.length === 0
      ? 'Windows system hardening policies fully compliant.'
      : `${unmitigatedVulns.length} Windows configuration loophole(s) detected (-${vulnPenalty}%)`;

  return {
    score,
    rating,
    ratingColor,
    threatsPenalty,
    shieldsBonus: 25 - disabledShieldPenalty,
    vulnerabilityPenalty: vulnPenalty,
    factors: {
      threatsDescription,
      shieldsDescription,
      vulnerabilitiesDescription,
    },
  };
}
