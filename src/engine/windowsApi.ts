/**
 * AegisShield Native Windows OS Bridge
 * Connects the UI to live Windows system metrics, process management,
 * persistence audit, junk cleaner, and vulnerability remediation.
 */

import type { ScanResult, VulnerabilityItem } from './types.ts';

export interface WindowsSystemStats {
  os: {
    platform: string;
    release: string;
    type: string;
    hostname: string;
    arch: string;
    uptimeSeconds: number;
  };
  memory: {
    totalMb: number;
    freeMb: number;
    usedMb: number;
    usedPercent: number;
    appHeapUsedMb: number;
    appRssMb: number;
  };
  cpu: {
    model: string;
    cores: number;
    speedMHz: number;
  };
}

export interface WindowsProcess {
  pid: number;
  name: string;
  path: string;
  company: string;
  memoryMb: number;
  isSuspicious: boolean;
  suspicionReason?: string;
  riskScore: number;
}

export interface WindowsAuditReport {
  GeneratedAt?: string;
  HostName?: string;
  OSVersion?: string;
  RegistryPersistence?: { Key: string; Name: string; Command: string; IsSuspicious: boolean }[];
  ScheduledTasks?: { TaskName: string; TaskPath: string; Command: string; State: string; IsSuspicious: boolean }[];
  WmiPersistence?: { Name: string; Command: string; IsSuspicious: boolean }[];
  DefenderStatus?: {
    AntivirusEnabled?: boolean;
    RealTimeProtectionEnabled?: boolean;
    IoavProtectionEnabled?: boolean;
    AntivirusSignatureLastUpdated?: string;
    Note?: string;
  };
  FirewallStatus?: Record<string, boolean>;
}

export async function remediateWindowsPersistence(params: {
  type: 'registry' | 'task' | 'wmi';
  keyPath?: string;
  name: string;
  taskPath?: string;
  action?: 'disable' | 'remove';
}): Promise<{ success: boolean; message: string }> {
  const res = await fetch('/api/windows/audit/remediate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  return res.json();
}

export interface WindowsJunkGroup {
  id: string;
  name: string;
  location: string;
  category: string;
  fileCount: number;
  sizeBytes: number;
  files: string[];
}

export async function getLiveWindowsStats(): Promise<WindowsSystemStats | null> {
  try {
    const res = await fetch('/api/windows/system-stats');
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

export async function getLiveWindowsProcesses(): Promise<WindowsProcess[]> {
  try {
    const res = await fetch('/api/windows/processes');
    if (!res.ok) return [];
    return await res.json();
  } catch {
    return [];
  }
}

export async function killLiveProcess(pid: number): Promise<{ success: boolean; message: string }> {
  const res = await fetch('/api/windows/kill-process', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pid }),
  });
  return await res.json();
}

export async function runLiveWindowsAudit(): Promise<WindowsAuditReport> {
  const res = await fetch('/api/windows/audit/run');
  if (!res.ok) throw new Error('Audit failed');
  return await res.json();
}

export async function scanRealWindowsJunk(): Promise<WindowsJunkGroup[]> {
  const res = await fetch('/api/windows/junk/scan');
  if (!res.ok) throw new Error('Junk scan failed');
  return await res.json();
}

export async function cleanRealWindowsJunk(categoryIds?: string[]): Promise<{ cleanedCount: number; freedBytes: number }> {
  const res = await fetch('/api/windows/junk/clean', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ categoryIds }),
  });
  if (!res.ok) throw new Error('Junk cleaning failed');
  return await res.json();
}

export async function optimizeRealWindowsRAM(): Promise<{ freedMb: number; currentHeapMb: number; currentFreeMb?: number; totalMb?: number }> {
  const res = await fetch('/api/windows/ram/optimize', {
    method: 'POST',
  });
  if (!res.ok) throw new Error('RAM optimization failed');
  return await res.json();
}

export interface BackgroundRamStats {
  active: boolean;
  lastPurge: number;
  totalFreedMb: number;
  currentUsagePercent: number;
  freeMb: number;
  totalMb: number;
}

export async function fetchBackgroundRamGuardStats(): Promise<BackgroundRamStats | null> {
  try {
    const res = await fetch('/api/windows/ram/guard-stats');
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

export async function checkRealWindowsVulnerabilities(): Promise<VulnerabilityItem[]> {
  const res = await fetch('/api/windows/vulnerabilities/check');
  if (!res.ok) throw new Error('Vulnerability check failed');
  return await res.json();
}

export async function fixRealWindowsVulnerability(mitigationCommand: string): Promise<{ success: boolean; output: string }> {
  const res = await fetch('/api/windows/vulnerabilities/fix', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mitigationCommand }),
  });
  if (!res.ok) throw new Error('Fix failed');
  return await res.json();
}

export async function scanRealDiskFile(filePath: string): Promise<ScanResult> {
  const res = await fetch('/api/windows/scan-file', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ filePath }),
  });
  if (!res.ok) throw new Error('Scan failed');
  return await res.json();
}

export async function scanRealWindowsDirectory(
  dirPath: string,
  scanDepth: 'quick' | 'deep' = 'deep',
  maxFiles = 400
): Promise<ScanResult[]> {
  const res = await fetch('/api/windows/scan-directory', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ dirPath, scanDepth, maxFiles }),
  });
  if (!res.ok) throw new Error('Directory scan failed');
  return await res.json();
}

export async function shredRealDiskFile(filePath: string): Promise<boolean> {
  const res = await fetch('/api/windows/shred-file', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ filePath }),
  });
  if (!res.ok) return false;
  const data = await res.json();
  return Boolean(data.success);
}

export async function quarantineRealDiskFile(filePath: string, threatName?: string, riskScore?: number) {
  const res = await fetch('/api/windows/quarantine/add', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ filePath, threatName, riskScore }),
  });
  if (!res.ok) throw new Error('Disk quarantine failed');
  return await res.json();
}

export async function batchQuarantineRealDiskFiles(
  items: { filePath: string; threatName?: string; riskScore?: number }[]
): Promise<{ quarantined: any[]; failedCount: number }> {
  const res = await fetch('/api/windows/quarantine/batch-add', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ items }),
  });
  if (!res.ok) throw new Error('Batch disk quarantine failed');
  return await res.json();
}

export async function listDiskQuarantine(): Promise<any[]> {
  try {
    const res = await fetch('/api/windows/quarantine/list');
    if (!res.ok) return [];
    return await res.json();
  } catch {
    return [];
  }
}

export async function restoreDiskQuarantine(id: string): Promise<{ success: boolean; restoredPath: string }> {
  const res = await fetch('/api/windows/quarantine/restore', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id }),
  });
  if (!res.ok) throw new Error('Failed to restore quarantined file');
  return await res.json();
}

export async function purgeDiskQuarantine(id: string): Promise<boolean> {
  const res = await fetch('/api/windows/quarantine/purge', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id }),
  });
  if (!res.ok) return false;
  const data = await res.json();
  return Boolean(data.success);
}

export interface BlockedDomainRecord {
  domain: string;
  blockedAt: string;
  threatCategory: string;
  source: 'ai_hunter' | 'user_manual' | 'zero_day_feed';
}

export async function listBlockedDomains(): Promise<BlockedDomainRecord[]> {
  try {
    const res = await fetch('/api/windows/web-block/list');
    if (!res.ok) return [];
    return await res.json();
  } catch {
    return [];
  }
}

export async function blockWindowsDomain(
  domain: string,
  category = 'Malicious Domain / Phishing'
): Promise<{ success: boolean; message: string; domain: string }> {
  const res = await fetch('/api/windows/web-block/add', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain, category }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.message || 'Failed to block domain');
  }
  return await res.json();
}

export async function unblockWindowsDomain(domain: string): Promise<{ success: boolean; domain: string }> {
  const res = await fetch('/api/windows/web-block/remove', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain }),
  });
  if (!res.ok) throw new Error('Failed to unblock domain');
  return await res.json();
}

// Logical Drives
export interface LogicalDriveInfo {
  deviceId: string;
  volumeName: string;
  driveType: number;
  freeSpaceBytes: number;
  totalSizeBytes: number;
  freeSpaceGb: string;
  totalSizeGb: string;
}

export async function getWindowsLogicalDrives(): Promise<LogicalDriveInfo[]> {
  try {
    const res = await fetch('/api/windows/drives');
    if (!res.ok) return [];
    return await res.json();
  } catch {
    return [];
  }
}

// Exclusions
export async function getExcludedFolders(): Promise<string[]> {
  try {
    const res = await fetch('/api/windows/exclusions');
    if (!res.ok) return [];
    return await res.json();
  } catch {
    return [];
  }
}

export async function addExcludedFolder(folderPath: string): Promise<string[]> {
  const res = await fetch('/api/windows/exclusions/add', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ path: folderPath }),
  });
  if (!res.ok) throw new Error('Failed to add exclusion');
  const data = await res.json();
  return data.exclusions || [];
}

export async function removeExcludedFolder(folderPath: string): Promise<string[]> {
  const res = await fetch('/api/windows/exclusions/remove', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ path: folderPath }),
  });
  if (!res.ok) throw new Error('Failed to remove exclusion');
  const data = await res.json();
  return data.exclusions || [];
}

// Auto-Scan Scheduler
export interface AutoScanConfigData {
  enabled: boolean;
  frequency: 'daily' | 'weekly' | 'monthly' | 'custom_days';
  intervalDays: number;
  scanType: 'system' | 'quick' | 'deep';
  lastScan?: string;
  nextScan?: string;
}

export async function getAutoScanConfig(): Promise<AutoScanConfigData> {
  const res = await fetch('/api/windows/auto-scan');
  if (!res.ok) throw new Error('Failed to load auto-scan config');
  return await res.json();
}

export async function saveAutoScanConfig(update: Partial<AutoScanConfigData>): Promise<AutoScanConfigData> {
  const res = await fetch('/api/windows/auto-scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(update),
  });
  if (!res.ok) throw new Error('Failed to save auto-scan config');
  const data = await res.json();
  return data.config;
}

// Full System & Multi-Drive Real Scan
export async function scanRealWindowsSystem(
  scanDepth: 'system' | 'quick' | 'deep' = 'system',
  maxFilesPerDrive = 250
): Promise<ScanResult[]> {
  const res = await fetch('/api/windows/scan-system', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scanDepth, maxFilesPerDrive }),
  });
  if (!res.ok) throw new Error('Full system scan failed');
  return await res.json();
}

// AegisShield Zero-Extension Web Sinkhole Sync
export async function syncAegisThreatDomains(): Promise<{
  success: boolean;
  syncedCount: number;
  message: string;
}> {
  const res = await fetch('/api/windows/web-block/sync-threats', {
    method: 'POST',
  });
  if (!res.ok) throw new Error('Failed to sync threat domains to hosts');
  return await res.json();
}

export const syncBitdefenderThreatDomains = syncAegisThreatDomains;

// Local Network Scanner & Intruder Watchdog
export interface NetworkDeviceRecord {
  ip: string;
  mac: string;
  hostname: string;
  vendor: string;
  isKnown: boolean;
  isNew: boolean;
  status: 'trusted' | 'untrusted' | 'suspicious' | 'blocked';
  customLabel?: string;
  firstSeen: string;
  lastSeen: string;
  interfaceName?: string;
  isGateway?: boolean;
  activeConnections?: number;
  aiAnalysis?: {
    riskLevel: 'safe' | 'warning' | 'critical';
    deviceCategory: string;
    assessment: string;
    recommendedAction: string;
  };
}

export interface NetworkSlowdownProcess {
  pid: number;
  name: string;
  activeConnections: number;
  remoteAddresses: string[];
  memoryMb: number;
  statusTag: 'normal' | 'heavy_connections' | 'bandwidth_hog';
}

export interface NetworkProtectionTelemetry {
  downloadKBps: number;
  uploadKBps: number;
  linkSpeedMbps: number;
  gatewayIp: string;
  gatewayLatencyMs: number | null;
  activeTcpCount: number;
  topNetworkProcesses: NetworkSlowdownProcess[];
  remoteIpConnectionCounts: Record<string, number>;
  adapterName: string;
}

export async function scanLocalNetworkDevices(light = false): Promise<{
  devices: NetworkDeviceRecord[];
  newIntrudersCount: number;
  totalDevices: number;
  activeInterface: string;
  telemetry?: NetworkProtectionTelemetry;
}> {
  const res = await fetch(light ? '/api/windows/network/devices?light=1' : '/api/windows/network/devices');
  if (!res.ok) throw new Error('Failed to scan network');
  return await res.json();
}

export async function blockNetworkDeviceIp(
  ip: string,
  mac?: string
): Promise<{ success: boolean; message: string; ip: string }> {
  const res = await fetch('/api/windows/network/block-device', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ip, mac }),
  });
  if (!res.ok) throw new Error('Failed to firewall-block device IP');
  return await res.json();
}

export async function unblockNetworkDeviceIp(
  ip: string,
  mac?: string
): Promise<{ success: boolean; message: string; ip: string }> {
  const res = await fetch('/api/windows/network/unblock-device', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ip, mac }),
  });
  if (!res.ok) throw new Error('Failed to remove firewall block');
  return await res.json();
}

export async function setNetworkDeviceTrust(
  mac: string,
  status: 'trusted' | 'untrusted' | 'suspicious' | 'blocked',
  customLabel?: string
): Promise<NetworkDeviceRecord> {
  const res = await fetch('/api/windows/network/trust', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mac, status, customLabel }),
  });
  if (!res.ok) throw new Error('Failed to update device trust');
  const data = await res.json();
  return data.device;
}

export async function aiAnalyzeNetworkDevice(device: {
  ip: string;
  mac: string;
  vendor: string;
  hostname: string;
}): Promise<{
  riskLevel: 'safe' | 'warning' | 'critical';
  deviceCategory: string;
  assessment: string;
  recommendedAction: string;
  online: boolean;
}> {
  const res = await fetch('/api/ai/analyze-network-device', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(device),
  });
  if (!res.ok) throw new Error('AI device analysis failed');
  return await res.json();
}

// ==========================================
// Microsoft Defender Dual-Shield Coexistence Bridge
// ==========================================
export interface MicrosoftDefenderStatus {
  antivirusEnabled: boolean;
  realTimeProtectionEnabled: boolean;
  runningMode: string;
  controlledFolderAccessEnabled: boolean;
  cfaAllowedApp: boolean;
  processExcluded: boolean;
  signatureVersion: string;
  engineVersion: string;
  amServiceEnabled: boolean;
  registeredProviders: string[];
  coexistenceMode: 'active_dual_shield' | 'cooperative';
  mutualTrustSynced: boolean;
}

export async function fetchMicrosoftDefenderStatus(): Promise<MicrosoftDefenderStatus | null> {
  try {
    const res = await fetch('/api/windows/defender/status');
    if (!res.ok) return null;
    const data = await res.json();
    return data.status || null;
  } catch {
    return null;
  }
}

export async function syncMicrosoftDefender(): Promise<{ success: boolean; message: string }> {
  const res = await fetch('/api/windows/defender/sync', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  });
  if (!res.ok) throw new Error('Failed to synchronize Defender coexistence');
  return await res.json();
}

// ==========================================
// Smart Junk & Non-Essential Temporary Cleaner
// ==========================================
export interface SmartJunkCleanResult {
  success: boolean;
  cleanedCount: number;
  freedBytes: number;
  freedMb: number;
  message: string;
}

export async function executeSmartJunkClean(): Promise<SmartJunkCleanResult> {
  const res = await fetch('/api/windows/smart-clean', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  });
  if (!res.ok) throw new Error('Failed to run smart junk cleanup');
  return await res.json();
}

// ==========================================
// Autonomous Network-Connected AI Threat Learning
// ==========================================
export interface AIAutoLearnResult {
  success: boolean;
  learned: boolean;
  newSignaturesCount: number;
  totalDefinitions: number;
  message: string;
  networkConnected: boolean;
}

export async function triggerAIAutoLearn(threats: any[] = []): Promise<AIAutoLearnResult> {
  const res = await fetch('/api/ai/auto-learn', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ threats }),
  });
  if (!res.ok) throw new Error('Failed to run AI auto-learning');
  return await res.json();
}

// ==========================================
// Real-Time System Watchdog & Alerts (Firewall & Performance)
// ==========================================
export interface SystemHealthAlert {
  id: string;
  category: 'firewall' | 'performance' | 'security';
  level: 'critical' | 'warning' | 'info';
  title: string;
  description: string;
  actionLabel: string;
  actionType: 'fix_firewall' | 'optimize_ram' | 'arm_shields' | 'recheck';
  timestamp: number;
}

export interface RealTimeSystemStatus {
  hasAlerts: boolean;
  alerts: SystemHealthAlert[];
  firewall: {
    domain: boolean;
    private: boolean;
    public: boolean;
    isAllEnabled: boolean;
  };
  performance: {
    usedMb: number;
    totalMb: number;
    usedPercent: number;
    isHighMemory: boolean;
    topProcess?: { name: string; memoryMb: number; pid: number };
  };
  isAdmin: boolean;
}

export async function fetchSystemHealthAlerts(): Promise<RealTimeSystemStatus | null> {
  try {
    const res = await fetch('/api/windows/health-alerts');
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

export async function remediateFirewall(): Promise<{ success: boolean; message: string }> {
  const res = await fetch('/api/windows/firewall/remediate', {
    method: 'POST',
  });
  if (!res.ok) throw new Error('Failed to remediate Windows Firewall');
  return await res.json();
}

export async function configureStartupAdmin(enabled: boolean): Promise<{ success: boolean; message: string }> {
  const res = await fetch('/api/windows/startup-admin', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled }),
  });
  if (!res.ok) throw new Error('Failed to configure elevated startup');
  return await res.json();
}

// ==========================================
// Real-Time Offline Background Shields (File, Canary, USB, Behavior)
// ==========================================
export interface RealTimeDetectionEvent {
  id: string;
  timestamp: number;
  shield: 'file' | 'ransomware' | 'usb' | 'behavior' | 'web';
  filePath: string;
  threatName: string;
  riskScore: number;
  action: 'quarantined' | 'blocked_alert' | 'scanned_clean';
}

export interface BackgroundWebVerificationEntry {
  domain: string;
  isSafe: boolean;
  riskScore: number;
  category: string;
  verifiedAt: number;
  action: 'allowed' | 'sinkholed';
}

export interface ConnectedUsbPhoneDevice {
  id: string;
  name: string;
  kind: 'phone' | 'usb_storage' | 'bad_usb_risk' | 'usb_device';
  pnpClass: string;
  driveLetter?: string;
  status: 'protected' | 'warning' | 'quarantined_threat';
  transferGuardActive: boolean;
  lastSeen: number;
  notes: string;
}

export interface RealTimeGuardStatus {
  running: boolean;
  fileShieldEnabled: boolean;
  behaviorShieldEnabled: boolean;
  ransomwareShieldEnabled: boolean;
  usbShieldEnabled: boolean;
  webShieldEnabled?: boolean;
  clipboardShieldEnabled?: boolean;
  autoRunDisabled?: boolean;
  usbOutboundGuardCount?: number;
  phonesProtectedCount?: number;
  connectedUsbPhones?: ConnectedUsbPhoneDevice[];
  watchedDirectories: string[];
  canaryFiles: string[];
  filesInspectedCount: number;
  threatsQuarantinedCount: number;
  usbDrivesScannedCount: number;
  webUrlsVerifiedCount?: number;
  webThreatsBlockedCount?: number;
  clipboardThreatsBlockedCount?: number;
  ransomwareKillsCount?: number;
  recentWebVerifications?: BackgroundWebVerificationEntry[];
  storageMediaType?: 'HDD' | 'SSD' | 'NVMe' | 'Unknown';
  recentDetections: RealTimeDetectionEvent[];
}

export interface AppUpdateCheckResult {
  success: boolean;
  currentVersion: string;
  latestVersion: string;
  updateAvailable: boolean;
  releaseTitle?: string;
  releaseNotes?: string;
  releaseUrl?: string;
  installerName?: string;
  installerSizeMb?: number;
  expectedSha256?: string;
  publishedAt?: string;
  error?: string;
}

export async function checkForAppUpdate(): Promise<AppUpdateCheckResult> {
  const res = await fetch('/api/app/update/check');
  return res.json();
}

export async function installVerifiedAppUpdate(): Promise<{
  success: boolean;
  message: string;
  filePath?: string;
  sha256?: string;
}> {
  const res = await fetch('/api/app/update/install', { method: 'POST' });
  return res.json();
}

export async function scanConnectedUsbAndPhones(): Promise<{
  success: boolean;
  devices: ConnectedUsbPhoneDevice[];
  guard: RealTimeGuardStatus | null;
}> {
  const res = await fetch('/api/windows/usb-devices/scan', { method: 'POST' });
  if (!res.ok) throw new Error('USB/Phone inspection failed');
  return res.json();
}

export async function verifyLiveDnsWebDomains(): Promise<{
  success: boolean;
  checked: number;
  blocked: number;
  status: RealTimeGuardStatus | null;
}> {
  const res = await fetch('/api/windows/web-shield/verify-live', { method: 'POST' });
  if (!res.ok) throw new Error('Live DNS verification failed');
  return res.json();
}

export async function fetchRealTimeGuardStatus(): Promise<RealTimeGuardStatus | null> {
  try {
    const res = await fetch('/api/windows/realtime-guard/status');
    if (!res.ok) return null;
    const data = await res.json();
    return data.status || null;
  } catch {
    return null;
  }
}

export async function syncRealTimeGuardConfig(config: {
  fileShield?: boolean;
  behaviorShield?: boolean;
  ransomwareShield?: boolean;
  usbShield?: boolean;
  clipboardShield?: boolean;
}): Promise<RealTimeGuardStatus | null> {
  try {
    const res = await fetch('/api/windows/realtime-guard/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(config),
    });
    if (!res.ok) return null;
    const data = await res.json();
    return data.status || null;
  } catch {
    return null;
  }
}



