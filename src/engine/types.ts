/**
 * AegisShield Threat Intelligence & Security Engine Types
 */

export type ThreatSeverity = 'clean' | 'suspicious' | 'malicious';
export type ScanType = 'quick' | 'deep' | 'system';

export interface AutoScanConfig {
  enabled: boolean;
  frequency: 'daily' | 'weekly' | 'monthly' | 'custom_days';
  intervalDays: number;
  scanType: 'system' | 'quick' | 'deep';
  lastScan?: string;
  nextScan?: string;
}

export interface ExclusionRule {
  id: string;
  path: string;
  addedAt: string;
  type: 'folder' | 'file';
}

export interface NetworkDevice {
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
  aiAnalysis?: {
    riskLevel: 'safe' | 'warning' | 'critical';
    deviceCategory: string;
    assessment: string;
    recommendedAction: string;
  };
}

export interface PESection {
  name: string;
  virtualSize: number;
  virtualAddress: number;
  rawSize: number;
  entropy: number;
  isPacked: boolean;
  characteristics: number;
  isExecutable?: boolean;
  isWritable?: boolean;
}

export interface PEHeaderInfo {
  isPE: boolean;
  machine: string; // e.g., 'x64 (AMD64)', 'i386 (x86)', 'ARM64'
  numberOfSections: number;
  timestamp: string;
  rawTimestamp?: number;
  isSuspiciousTimestamp?: boolean;
  subsystem: string; // 'Windows GUI', 'Windows CUI', 'Native'
  entryPoint: string;
  entryPointOutsideCodeSection?: boolean;
  hasAuthenticodeSignature?: boolean;
  sections: PESection[];
  detectedPacker?: string; // e.g., 'UPX', 'Themida', 'ASPack'
}

export interface MatchedRule {
  ruleId: string;
  ruleName: string;
  category: 'trojan' | 'ransomware' | 'stealer' | 'spyware' | 'dropper' | 'exploit' | 'script' | 'webshell' | 'eicar_test';
  severity: ThreatSeverity;
  riskWeight?: number;
  description: string;
  mitreAttack?: string[];
  matchedPattern?: string;
}

export interface ThreatDetails {
  isPE?: boolean;
  peInfo?: PEHeaderInfo;
  matchedRules: MatchedRule[];
  suspiciousAPIs: string[];
  highEntropySections: string[];
  description?: string;
  heuristicIndicators: string[];
  mitreAttack: string[];
}

export interface ScanResult {
  id: string;
  name: string;
  path: string;
  size: number;
  type: string;
  extension: string;
  status: ThreatSeverity;
  threatName?: string;
  riskScore: number; // 0 - 100
  entropy: number; // 0.00 - 8.00
  sha256: string;
  details: ThreatDetails;
  timestamp: number;
  fileHandle?: FileSystemFileHandle;
  fileObj?: File;
  quarantined?: boolean;
  shredded?: boolean;
}

export interface QuarantineItem {
  id: string;
  name: string;
  originalPath: string;
  quarantineDate: number;
  threatName: string;
  riskScore: number;
  sha256: string;
  size: number;
  encryptedBase64: string;
  iv: string;
  salt: string;
  fileExtension: string;
  keyMode?: 'idb-nonextractable';
}

export interface ScanMetrics {
  status: 'idle' | 'scanning' | 'paused' | 'completed' | 'cancelled';
  scanType: ScanType;
  filesScanned: number;
  threatsFound: number;
  suspiciousFound: number;
  cleanFound: number;
  bytesProcessed: number;
  startTime: number;
  durationSeconds: number;
  currentFilePath: string;
  scanSpeedFilesPerSec: number;
  memoryUsageMb: number;
}

export interface ScanEngineOptions {
  scanDepth: ScanType; // 'quick' | 'deep'
  entropyThreshold: number; // default 7.2
  checkArchives: boolean;
  heuristicSensitivity: 'standard' | 'aggressive';
  ecoMode: boolean; // Low CPU & RAM throttle mode
  backgroundScan: boolean; // Background continuous watcher
}

// AegisShield Core Shields Configuration
export interface ShieldStatus {
  fileShield: boolean;
  webShield: boolean;
  behaviorShield: boolean;
  ransomwareShield: boolean;
  usbShield: boolean;
  clipboardShield?: boolean;
  ecoMode: boolean;
}

// Vulnerability & Security Advisor Types
export interface VulnerabilityItem {
  id: string;
  title: string;
  category: 'System' | 'Network' | 'Account' | 'Storage';
  severity: 'critical' | 'warning' | 'info';
  status: 'vulnerable' | 'secured';
  description: string;
  recommendation: string;
  mitigation: string;
}

// System Performance & Junk Cleaner Types
export interface SystemJunkItem {
  id: string;
  name: string;
  location: string;
  category: 'Windows Temp' | 'Browser Cache' | 'Prefetch & Logs' | 'Crash Dumps';
  sizeBytes: number;
  cleaned: boolean;
}
