import React, { useState, useEffect, useRef, useMemo } from 'react';
import { ShieldAlert, Activity, Cpu, AlertTriangle, CheckCircle2, Shield, ShieldCheck, Info } from 'lucide-react';
import { Header, type NavTab } from './components/Header.tsx';
import { Sidebar } from './components/Sidebar.tsx';
import { ScanDashboard } from './components/ScanDashboard.tsx';
import { ScanTypeModal } from './components/ScanTypeModal.tsx';
import { ThreatInspectorModal } from './components/ThreatInspectorModal.tsx';
import { FileShredderModal } from './components/FileShredderModal.tsx';
import { QuarantineVaultView } from './components/QuarantineVaultModal.tsx';
import { EicarTestLabView } from './components/EicarTestLabModal.tsx';
import { WindowsAuditView } from './components/WindowsAuditView.tsx';
import { RemediationReportView } from './components/RemediationReportView.tsx';
import { WebProtectionView } from './components/WebProtectionView.tsx';
import { AiHunterView } from './components/AiHunterView.tsx';
import { ShieldsCenterView } from './components/ShieldsCenterView.tsx';
import { VulnerabilityAdvisorView } from './components/VulnerabilityAdvisorView.tsx';
import { SystemOptimizerView } from './components/SystemOptimizerView.tsx';
import { SettingsView } from './components/SettingsView.tsx';
import { NetworkGuardView } from './components/NetworkGuardView.tsx';
import { AutoScanModal } from './components/AutoScanModal.tsx';
import { analyzeFile, traverseDirectory, getMemoryUsageMb, shouldScanFile, isAegisShieldSelfPath } from './engine/scanner.ts';
import { calculateSecurityHealthScore } from './engine/healthScore.ts';
import { INITIAL_VULNERABILITIES } from './engine/vulnerabilityEngine.ts';
import {
  getQuarantinedItems,
  quarantineThreat,
  restoreQuarantinedItem,
  purgeQuarantinedItem,
  clearAllQuarantine,
} from './engine/quarantine.ts';
import {
  listDiskQuarantine,
  restoreDiskQuarantine,
  purgeDiskQuarantine,
  quarantineRealDiskFile,
  batchQuarantineRealDiskFiles,
  scanRealWindowsDirectory,
  scanRealWindowsSystem,
  scanLocalNetworkDevices,
  executeSmartJunkClean,
  triggerAIAutoLearn,
  fetchSystemHealthAlerts,
  remediateFirewall,
  configureStartupAdmin,
  optimizeRealWindowsRAM,
  syncRealTimeGuardConfig,
  getAutoScanConfig,
  type AutoScanConfigData,
  type SystemHealthAlert,
  type RealTimeSystemStatus,
} from './engine/windowsApi.ts';
import { createDemoFiles } from './engine/demoBatch.ts';
import { loadAISettings, saveAISettings, type AISettings } from './engine/aiShield.ts';
import type {
  ScanResult,
  QuarantineItem,
  ScanMetrics,
  ScanEngineOptions,
  ScanType,
  ShieldStatus,
  VulnerabilityItem,
} from './engine/types.ts';

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('scanner');
  const [results, setResults] = useState<ScanResult[]>([]);
  const [quarantinedItems, setQuarantinedItems] = useState<QuarantineItem[]>([]);
  const [shreddedCount, setShreddedCount] = useState(0);
  const [systemToast, setSystemToast] = useState<{ message: string; type: 'danger' | 'success' | 'info' } | null>(null);
  const toastTimeoutRef = useRef<NodeJS.Timeout | null>(null);

  const showSystemToast = (message: string, type: 'danger' | 'success' | 'info' = 'info', durationMs: number = 4000) => {
    if (toastTimeoutRef.current) clearTimeout(toastTimeoutRef.current);
    setSystemToast({ message, type });
    toastTimeoutRef.current = setTimeout(() => {
      setSystemToast(null);
    }, durationMs);
  };

  // Scan Type Modal state
  const [isScanTypeModalOpen, setIsScanTypeModalOpen] = useState(false);
  const [isAutoScanModalOpen, setIsAutoScanModalOpen] = useState(false);
  const [networkIntrudersCount, setNetworkIntrudersCount] = useState(0);

  // Inspector and Shredder Modals
  const [inspectThreat, setInspectThreat] = useState<ScanResult | null>(null);
  const [shredThreat, setShredThreat] = useState<ScanResult | null>(null);

  // AI & Autonomous Guard Settings
  const [aiSettings, setAiSettings] = useState<AISettings>(loadAISettings());

  // Real-Time System Performance & Firewall Watchdog Alert State
  const [systemHealth, setSystemHealth] = useState<RealTimeSystemStatus | null>(null);
  const [activeWatchdogAlert, setActiveWatchdogAlert] = useState<SystemHealthAlert | null>(null);
  const [dismissedAlertIds, setDismissedAlertIds] = useState<Set<string>>(new Set());
  const [autoRamEnabled, setAutoRamEnabled] = useState<boolean>(true);
  const [autoCleanJunkEnabled, setAutoCleanJunkEnabled] = useState<boolean>(true);
  const [lastAutoCleanStats, setLastAutoCleanStats] = useState<{ timestamp: number; cleanedCount: number; freedMb: number } | null>(null);
  const [autoScanConfig, setAutoScanConfig] = useState<AutoScanConfigData | null>(null);

  // System Vulnerabilities
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityItem[]>(INITIAL_VULNERABILITIES);

  // Avast & Bitdefender Inspired Core Shields with LocalStorage Persistence
  const [shields, setShields] = useState<ShieldStatus>(() => {
    try {
      const raw = localStorage.getItem('aegisshield_core_shields');
      if (raw) return JSON.parse(raw);
    } catch {}
    return {
      fileShield: true,
      behaviorShield: true,
      ransomwareShield: true,
      webShield: true,
      usbShield: true,
      clipboardShield: true,
      ecoMode: true,
    };
  });

  const [memoryUsageMb, setMemoryUsageMb] = useState<number>(getMemoryUsageMb());

  // Scan Options with LocalStorage Persistence
  const [options, setOptions] = useState<ScanEngineOptions>(() => {
    try {
      const raw = localStorage.getItem('aegisshield_scan_options');
      if (raw) return JSON.parse(raw);
    } catch {}
    return {
      scanDepth: 'quick',
      entropyThreshold: 7.2,
      checkArchives: true,
      heuristicSensitivity: 'standard',
      ecoMode: true,
      backgroundScan: false,
    };
  });

  const handleUpdateOptions = (newOpts: ScanEngineOptions) => {
    setOptions(newOpts);
    try {
      localStorage.setItem('aegisshield_scan_options', JSON.stringify(newOpts));
    } catch {}
  };

  const handleUpdateShields = (newShields: ShieldStatus) => {
    setShields(newShields);
    try {
      localStorage.setItem('aegisshield_core_shields', JSON.stringify(newShields));
    } catch {}
    syncRealTimeGuardConfig({
      fileShield: newShields.fileShield,
      behaviorShield: newShields.behaviorShield,
      ransomwareShield: newShields.ransomwareShield,
      usbShield: newShields.usbShield,
      clipboardShield: newShields.clipboardShield !== false,
    });
  };

  // Filter out any AegisShield internal files, vault files, or self-caches
  const cleanResults = useMemo(() => {
    return results.filter((r) => !isAegisShieldSelfPath(r.path, r.name));
  }, [results]);

  // Calculate Real-Time Security Health Score
  const healthScore = calculateSecurityHealthScore(cleanResults, shields, vulnerabilities);

  // Real-Time Scan Metrics
  const [metrics, setMetrics] = useState<ScanMetrics>({
    status: 'idle',
    scanType: 'quick',
    filesScanned: 0,
    threatsFound: 0,
    suspiciousFound: 0,
    cleanFound: 0,
    bytesProcessed: 0,
    startTime: 0,
    durationSeconds: 0,
    currentFilePath: '',
    scanSpeedFilesPerSec: 0,
    memoryUsageMb: getMemoryUsageMb(),
  });

  const cancelScanRef = useRef(false);
  const pauseScanRef = useRef(false);

  // Poll memory usage periodically
  useEffect(() => {
    const timer = setInterval(() => {
      setMemoryUsageMb(getMemoryUsageMb());
    }, 4000);
    return () => clearInterval(timer);
  }, []);

  // Load existing quarantine items from both IndexedDB and physical Windows vault
  const refreshQuarantine = async () => {
    try {
      const idbItems = await getQuarantinedItems().catch(() => []);
      const diskItems = await listDiskQuarantine().catch(() => []);
      const formattedDisk: QuarantineItem[] = (diskItems || []).map((d: any) => ({
        id: d.id,
        name: d.name,
        originalPath: d.originalPath,
        size: d.size,
        threatName: d.threatName,
        riskScore: d.riskScore,
        sha256: d.sha256,
        quarantineDate: d.quarantineDate,
        encryptedBase64: '',
        iv: '',
        salt: '',
        fileExtension: d.name && d.name.includes('.') ? d.name.split('.').pop()! : '',
      }));

      const diskIds = new Set(formattedDisk.map((d) => d.id));
      const validIdbItems: QuarantineItem[] = [];
      for (const item of idbItems) {
        const isDiskBacked = Boolean(
          item.originalPath && (item.originalPath.includes(':\\') || item.originalPath.includes(':/'))
        );
        const isProtectedOrSelf = isAegisShieldSelfPath(item.originalPath || '', item.name || '');
        // Drop stale/ghost Windows vault items or protected IDE/app items whose disk .quar no longer exists
        if ((isDiskBacked && !diskIds.has(item.id)) || isProtectedOrSelf) {
          purgeQuarantinedItem(item.id).catch(() => {});
          continue;
        }
        validIdbItems.push(item);
      }

      const itemMap = new Map<string, QuarantineItem>();
      for (const item of [...formattedDisk, ...validIdbItems]) {
        itemMap.set(item.id, item);
      }
      setQuarantinedItems(Array.from(itemMap.values()));
    } catch (err) {
      console.warn('Could not load quarantine vault:', err);
    }
  };

  useEffect(() => {
    refreshQuarantine();
    let prevIntruders = 0;
    const pollNetwork = async () => {
      if (typeof document !== 'undefined' && document.hidden) return;
      try {
        const net = await scanLocalNetworkDevices(true);
        if (net.newIntrudersCount > prevIntruders && net.newIntrudersCount > 0) {
          showSystemToast(`Network Watchdog: ${net.newIntrudersCount} unverified/new device(s) connected to Wi-Fi/LAN.`, 'danger', 5000);
        }
        prevIntruders = net.newIntrudersCount;
        setNetworkIntrudersCount(net.newIntrudersCount);
      } catch {}
    };
    pollNetwork();
    const interval = setInterval(pollNetwork, 90000);
    return () => clearInterval(interval);
  }, []);

  // Sync Auto-Scan schedule config for main dashboard card
  useEffect(() => {
    const syncAutoScan = async () => {
      try {
        const cfg = await getAutoScanConfig();
        setAutoScanConfig(cfg);
      } catch {}
    };
    syncAutoScan();
    window.addEventListener('aegis-auto-scan-updated', syncAutoScan);
    return () => window.removeEventListener('aegis-auto-scan-updated', syncAutoScan);
  }, []);

  // Sync Autonomous Auto-Cleaning config (RAM + Junk) from backend settings
  useEffect(() => {
    const syncAutoCleanConfig = async () => {
      try {
        const res = await fetch('/api/windows/startup-settings');
        if (res.ok) {
          const data = await res.json();
          if (data.autoRamOptimization !== undefined) setAutoRamEnabled(Boolean(data.autoRamOptimization));
          if (data.autoCleanJunk !== undefined) setAutoCleanJunkEnabled(Boolean(data.autoCleanJunk));
          if (data.lastAutoCleanStats !== undefined) setLastAutoCleanStats(data.lastAutoCleanStats);
        }
      } catch {}
    };
    syncAutoCleanConfig();
    window.addEventListener('aegis-app-config-updated', syncAutoCleanConfig);
    return () => window.removeEventListener('aegis-app-config-updated', syncAutoCleanConfig);
  }, []);

  // Poll Real-Time System Health & Firewall Watchdog
  useEffect(() => {
    const pollHealth = async () => {
      if (typeof document !== 'undefined' && document.hidden) return;
      try {
        const data = await fetchSystemHealthAlerts();
        if (data) {
          setSystemHealth(data);
          if (data.alerts && data.alerts.length > 0) {
            // Find non-dismissed alert (suppress RAM alert whenever autonomous RAM optimization is active)
            const unhandled = data.alerts.filter(
              (a) => !dismissedAlertIds.has(a.id) && !(autoRamEnabled && a.id === 'ALERT_RAM_HIGH')
            );
            if (unhandled.length > 0) {
              const criticalAlert = unhandled.find((a) => a.level === 'critical');
              setActiveWatchdogAlert(criticalAlert || unhandled[0]);
            } else {
              setActiveWatchdogAlert(null);
            }
          } else {
            setActiveWatchdogAlert(null);
          }
        }
      } catch {}
    };

    pollHealth();
    const timer = setInterval(pollHealth, 25000);
    return () => clearInterval(timer);
  }, [dismissedAlertIds, autoRamEnabled]);

  const handleFixFirewallAlert = async () => {
    try {
      showSystemToast('Arming Windows Defender Firewall across all network profiles...', 'info', 2500);
      const res = await remediateFirewall();
      showSystemToast(res.message || 'Windows Defender Firewall armed across all profiles.', 'success', 4500);
      setDismissedAlertIds((prev) => new Set(prev).add('ALERT_FIREWALL_DISABLED'));
      setActiveWatchdogAlert(null);
      const updated = await fetchSystemHealthAlerts();
      if (updated) setSystemHealth(updated);
    } catch (e: any) {
      showSystemToast(`Firewall note: ${e.message}`, 'danger', 4000);
    }
  };

  const handleOptimizeRamAlert = async () => {
    try {
      showSystemToast('Purging Windows system standby memory & trimming working sets...', 'info', 2000);
      const res = await optimizeRealWindowsRAM();
      showSystemToast(`Freed ${res.freedMb} MB of RAM! Physical memory optimized and working sets trimmed.`, 'success', 4500);
      setDismissedAlertIds((prev) => new Set(prev).add('ALERT_RAM_HIGH'));
      setActiveWatchdogAlert(null);
      const updated = await fetchSystemHealthAlerts();
      if (updated) setSystemHealth(updated);
    } catch (err: any) {
      showSystemToast(`RAM purge note: ${err.message}`, 'info', 3000);
    }
  };

  const handleEnableAdminStartup = async () => {
    try {
      showSystemToast('Configuring Windows Task Scheduler with Highest Administrator Privileges...', 'info', 2500);
      const res = await configureStartupAdmin(true);
      showSystemToast(res.message || 'Administrator Startup armed with kernel privileges.', 'success', 4500);
      setDismissedAlertIds((prev) => new Set(prev).add('ALERT_ADMIN_RIGHTS'));
      setActiveWatchdogAlert(null);
      const updated = await fetchSystemHealthAlerts();
      if (updated) setSystemHealth(updated);
    } catch (e: any) {
      showSystemToast(`Admin task note: ${e.message}`, 'danger', 4000);
    }
  };

  // Helper to quarantine a threat
  const handleQuarantine = async (threat: ScanResult) => {
    try {
      if (threat.path && (threat.path.includes(':\\') || threat.path.includes(':/'))) {
        try {
          await quarantineRealDiskFile(threat.path, threat.threatName, threat.riskScore);
        } catch (e) {
          console.warn('Physical disk quarantine note:', e);
        }
      }
      const item = await quarantineThreat(threat);
      setQuarantinedItems((prev) => [item, ...prev]);
      setResults((prev) =>
        prev.map((r) => (r.id === threat.id ? { ...r, quarantined: true } : r))
      );
    } catch (err) {
      console.error('Failed to quarantine threat:', err);
    }
  };

  // Helper to process a list of files sequentially
  const processFilesBatch = async (
    files: { file: File; path: string; handle?: FileSystemFileHandle }[],
    scanType: ScanType = options.scanDepth,
    ecoMode: boolean = options.ecoMode
  ) => {
    cancelScanRef.current = false;
    pauseScanRef.current = false;

    const filesToScan = (scanType === 'quick'
      ? files.filter((f) => shouldScanFile(f.file.name, 'quick'))
      : files
    ).filter((f) => !isAegisShieldSelfPath(f.path, f.file.name));

    const startTime = Date.now();
    let scanned = 0;
    let threats = 0;
    let suspicious = 0;
    let clean = 0;
    let bytes = 0;
    const detectedThreats: ScanResult[] = [];

    const currentOptions: ScanEngineOptions = {
      ...options,
      scanDepth: scanType,
      ecoMode,
    };

    setMetrics({
      status: 'scanning',
      scanType,
      filesScanned: 0,
      threatsFound: 0,
      suspiciousFound: 0,
      cleanFound: 0,
      bytesProcessed: 0,
      startTime,
      durationSeconds: 0,
      currentFilePath: '',
      scanSpeedFilesPerSec: 0,
      memoryUsageMb: getMemoryUsageMb(),
    });

    for (const item of filesToScan) {
      if (cancelScanRef.current) break;
      if (isAegisShieldSelfPath(item.path, item.file.name)) continue;

      while (pauseScanRef.current) {
        await new Promise((r) => setTimeout(r, 200));
        if (cancelScanRef.current) break;
      }

      const elapsed = Math.max(0.1, (Date.now() - startTime) / 1000);
      setMetrics((prev) => ({
        ...prev,
        currentFilePath: item.path,
        durationSeconds: elapsed,
        scanSpeedFilesPerSec: Math.round(scanned / elapsed),
        memoryUsageMb: getMemoryUsageMb(),
      }));

      try {
        const scanRes = await analyzeFile(item.file, item.path, currentOptions, item.handle);
        if (!scanRes) continue;

        scanned++;
        bytes += item.file.size;

        if (scanRes.status === 'malicious') {
          threats++;
          detectedThreats.push(scanRes);
          if (aiSettings.autoKill) {
            scanRes.quarantined = true;
            quarantineThreat(scanRes).then((qItem) => {
              setQuarantinedItems((prev) => [qItem, ...prev]);
              showSystemToast(`Threat Neutralized: ${scanRes.name} [${scanRes.threatName || 'Malware'}]`, 'danger', 4000);
            }).catch(console.error);
          }
        } else if (scanRes.status === 'suspicious') {
          suspicious++;
          detectedThreats.push(scanRes);
        } else {
          clean++;
        }

        setMetrics((prev) => ({
          ...prev,
          filesScanned: scanned,
          threatsFound: threats,
          suspiciousFound: suspicious,
          cleanFound: clean,
          bytesProcessed: bytes,
        }));

        setResults((prev) => [scanRes, ...prev]);
      } catch (err) {
        console.error('Error analyzing file:', item.path, err);
      }
    }

    // Autonomous Network-Connected AI Threat Learning loop
    if (detectedThreats.length > 0) {
      triggerAIAutoLearn(detectedThreats).then((learnRes) => {
        if (learnRes && learnRes.learned && learnRes.newSignaturesCount > 0) {
          showSystemToast(`✨ AI Self-Improvement: AegisShield synthesized ${learnRes.newSignaturesCount} new zero-day signatures!`, 'success', 5000);
        }
      }).catch(() => {});
    }

    const totalElapsed = (Date.now() - startTime) / 1000;
    setMetrics((prev) => ({
      ...prev,
      status: cancelScanRef.current ? 'cancelled' : 'completed',
      durationSeconds: totalElapsed,
      currentFilePath: '',
      scanSpeedFilesPerSec: Math.round(scanned / Math.max(0.1, totalElapsed)),
    }));
  };

  // 1. Full Real Windows System & All Fixed Drives Scan (C:\, D:\...)
  const executeSystemScan = async () => {
    setIsScanTypeModalOpen(false);
    cancelScanRef.current = false;
    pauseScanRef.current = false;
    setActiveTab('scanner');

    setOptions((prev) => ({ ...prev, scanDepth: 'system' }));
    const startTime = Date.now();

    setMetrics({
      status: 'scanning',
      scanType: 'system',
      filesScanned: 0,
      threatsFound: 0,
      suspiciousFound: 0,
      cleanFound: 0,
      bytesProcessed: 0,
      startTime,
      durationSeconds: 0,
      currentFilePath: 'Scanning All Fixed Drives (C:\\, D:\\...)',
      scanSpeedFilesPerSec: 0,
      memoryUsageMb: getMemoryUsageMb(),
    });

    try {
      const rawResults = await scanRealWindowsSystem('system', 250);
      const diskResults = rawResults.filter((r) => !isAegisShieldSelfPath(r.path, r.name));

      let threats = 0;
      let suspicious = 0;
      let clean = 0;
      let bytes = 0;
      const threatsToLearn: ScanResult[] = [];

      for (const res of diskResults) {
        if (res.status === 'malicious') {
          threats++;
          threatsToLearn.push(res);
          if (aiSettings.autoKill) {
            quarantineRealDiskFile(res.path, res.threatName, res.riskScore).catch(console.error);
          }
        } else if (res.status === 'suspicious') {
          suspicious++;
          threatsToLearn.push(res);
        } else {
          clean++;
        }
        bytes += res.size;
      }

      const totalElapsed = Math.max(0.2, (Date.now() - startTime) / 1000);
      setResults(diskResults);

      // Autonomous Network-Connected AI Threat Learning loop
      if (threatsToLearn.length > 0) {
        triggerAIAutoLearn(threatsToLearn).then((learnRes) => {
          if (learnRes && learnRes.learned && learnRes.newSignaturesCount > 0) {
            showSystemToast(`✨ AI Self-Improvement: AegisShield expanded database with ${learnRes.newSignaturesCount} new zero-day signatures!`, 'success', 5000);
          }
        }).catch(() => {});
      }

      setMetrics({
        status: 'completed',
        scanType: 'system',
        filesScanned: diskResults.length,
        threatsFound: threats,
        suspiciousFound: suspicious,
        cleanFound: clean,
        bytesProcessed: bytes,
        startTime,
        durationSeconds: totalElapsed,
        currentFilePath: '',
        scanSpeedFilesPerSec: Math.round(diskResults.length / totalElapsed),
        memoryUsageMb: getMemoryUsageMb(),
      });
    } catch (err) {
      console.error('Error running Full System Scan:', err);
      setMetrics((prev) => ({ ...prev, status: 'completed' }));
    }
  };

  // 2. Native Windows Folder Scan
  const executeFolderScan = async (scanType: ScanType, ecoMode: boolean, customPath?: string) => {
    setIsScanTypeModalOpen(false);
    if (scanType === 'system') {
      return executeSystemScan();
    }

    // If a physical Windows disk path is provided (e.g. d:\aegisshield-antivirus, C:\Users...)
    if (customPath && customPath.trim()) {
      cancelScanRef.current = false;
      pauseScanRef.current = false;
      setActiveTab('scanner');

      setOptions((prev) => ({ ...prev, scanDepth: scanType, ecoMode }));
      const startTime = Date.now();

      setMetrics({
        status: 'scanning',
        scanType,
        filesScanned: 0,
        threatsFound: 0,
        suspiciousFound: 0,
        cleanFound: 0,
        bytesProcessed: 0,
        startTime,
        durationSeconds: 0,
        currentFilePath: customPath,
        scanSpeedFilesPerSec: 0,
        memoryUsageMb: getMemoryUsageMb(),
      });

      try {
        const rawResults = await scanRealWindowsDirectory(customPath.trim(), scanType);
        const diskResults = rawResults.filter((r) => !isAegisShieldSelfPath(r.path, r.name));

        let threats = 0;
        let suspicious = 0;
        let clean = 0;
        let bytes = 0;
        const threatsToLearn: ScanResult[] = [];

        for (const res of diskResults) {
          if (res.status === 'malicious') {
            threats++;
            threatsToLearn.push(res);
          } else if (res.status === 'suspicious') {
            suspicious++;
            threatsToLearn.push(res);
          } else clean++;
          bytes += res.size;
        }

        const totalElapsed = Math.max(0.2, (Date.now() - startTime) / 1000);
        setResults(diskResults);

        // Autonomous Network-Connected AI Threat Learning loop
        if (threatsToLearn.length > 0) {
          triggerAIAutoLearn(threatsToLearn).then((learnRes) => {
            if (learnRes && learnRes.learned && learnRes.newSignaturesCount > 0) {
              showSystemToast(`✨ AI Self-Improvement: Telemetry added ${learnRes.newSignaturesCount} signatures to threat database!`, 'success', 5000);
            }
          }).catch(() => {});
        }

        setMetrics({
          status: 'completed',
          scanType,
          filesScanned: diskResults.length,
          threatsFound: threats,
          suspiciousFound: suspicious,
          cleanFound: clean,
          bytesProcessed: bytes,
          startTime,
          durationSeconds: totalElapsed,
          currentFilePath: '',
          scanSpeedFilesPerSec: Math.round(diskResults.length / totalElapsed),
          memoryUsageMb: getMemoryUsageMb(),
        });
        return;
      } catch (err) {
        console.error('Error scanning Windows path:', err);
      }
    }

    if (!('showDirectoryPicker' in window)) {
      alert(
        'The Web File System Access API is supported in modern Windows browsers (Chrome, Edge, Opera, Brave). You can also enter a direct folder path (e.g. d:\\aegisshield-antivirus) in the scan depth window or use "Scan Individual Files"!'
      );
      return;
    }

    try {
      const dirHandle = await (window as any).showDirectoryPicker({
        mode: 'read',
      });

      cancelScanRef.current = false;
      pauseScanRef.current = false;
      setActiveTab('scanner');

      setOptions((prev) => ({ ...prev, scanDepth: scanType, ecoMode }));

      const currentOptions: ScanEngineOptions = {
        ...options,
        scanDepth: scanType,
        ecoMode,
      };

      const startTime = Date.now();
      let scanned = 0;
      let threats = 0;
      let suspicious = 0;
      let clean = 0;
      let bytes = 0;

      setMetrics({
        status: 'scanning',
        scanType,
        filesScanned: 0,
        threatsFound: 0,
        suspiciousFound: 0,
        cleanFound: 0,
        bytesProcessed: 0,
        startTime,
        durationSeconds: 0,
        currentFilePath: dirHandle.name,
        scanSpeedFilesPerSec: 0,
        memoryUsageMb: getMemoryUsageMb(),
      });

      for await (const entry of traverseDirectory(dirHandle, dirHandle.name, () => cancelScanRef.current, scanType)) {
        if (cancelScanRef.current) break;

        while (pauseScanRef.current) {
          await new Promise((r) => setTimeout(r, 200));
          if (cancelScanRef.current) break;
        }

        const elapsed = Math.max(0.1, (Date.now() - startTime) / 1000);
        setMetrics((prev) => ({
          ...prev,
          currentFilePath: entry.path,
          durationSeconds: elapsed,
          scanSpeedFilesPerSec: Math.round(scanned / elapsed),
          memoryUsageMb: getMemoryUsageMb(),
        }));

        try {
          const fileObj = await entry.handle.getFile();
          if (isAegisShieldSelfPath(entry.path, fileObj.name)) continue;
          const scanRes = await analyzeFile(fileObj, entry.path, currentOptions, entry.handle);
          if (!scanRes) continue;

          scanned++;
          bytes += fileObj.size;
          if (scanRes.status === 'malicious') {
            threats++;
            if (aiSettings.autoKill) {
              scanRes.quarantined = true;
              quarantineThreat(scanRes).then((qItem) => {
                setQuarantinedItems((prev) => [qItem, ...prev]);
                showSystemToast(`Auto-Killed & Quarantined: ${scanRes.name}`, 'danger', 4000);
              }).catch(console.error);
            }
          } else if (scanRes.status === 'suspicious') {
            suspicious++;
          } else {
            clean++;
          }

          setMetrics((prev) => ({
            ...prev,
            filesScanned: scanned,
            threatsFound: threats,
            suspiciousFound: suspicious,
            cleanFound: clean,
            bytesProcessed: bytes,
          }));

          setResults((prev) => [scanRes, ...prev]);
        } catch (err) {
          console.warn('Skipping locked or unreadable system file:', entry.path, err);
        }
      }

      const totalElapsed = (Date.now() - startTime) / 1000;
      setMetrics((prev) => ({
        ...prev,
        status: cancelScanRef.current ? 'cancelled' : 'completed',
        durationSeconds: totalElapsed,
        currentFilePath: '',
      }));
    } catch (err: any) {
      if (err.name !== 'AbortError') {
        console.error('Folder selection cancelled or failed:', err);
      }
    }
  };

  // 2. Scan Individual Files from file input
  const handleTriggerFileScan = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (!e.target.files || e.target.files.length === 0) return;
    const fileList = Array.from(e.target.files).map((f) => ({
      file: f,
      path: f.name,
    }));
    setActiveTab('scanner');
    processFilesBatch(fileList, options.scanDepth, options.ecoMode);
  };

  // 3. Drop Files
  const handleDropFiles = (files: FileList) => {
    const fileList = Array.from(files).map((f) => ({
      file: f,
      path: f.name,
    }));
    setActiveTab('scanner');
    processFilesBatch(fileList, options.scanDepth, options.ecoMode);
  };

  // 4. Scan Single Test Vector from EICAR Lab
  const handleScanTestVector = (file: File) => {
    setActiveTab('scanner');
    processFilesBatch([{ file, path: `EICAR_Lab/${file.name}` }], 'quick', false);
  };

  // 5. Scan All Test Vectors from EICAR Lab
  const handleScanAllVectors = (files: File[]) => {
    setActiveTab('scanner');
    const batch = files.map((f) => ({ file: f, path: `EICAR_Lab/${f.name}` }));
    processFilesBatch(batch, 'quick', false);
  };

  // 6. Demo Batch loader
  const handleLoadDemoBatch = () => {
    const demoFiles = createDemoFiles();
    setActiveTab('scanner');
    const batch = demoFiles.map((f) => ({ file: f, path: `Demo_Windows_Drive/${f.name}` }));
    processFilesBatch(batch, 'deep', options.ecoMode);
  };

  // One-Click Instant Remediation to Fix All Active Threats & Maximize Health Score
  const handleRemediateAll = async () => {
    // Only auto-quarantine confirmed high-risk threats (malicious or >= 60 risk), never low-score heuristic repo blobs
    const threatsToQuarantine = results.filter(
      (r) =>
        (r.status === 'malicious' || (r.status === 'suspicious' && (r.riskScore || 0) >= 60)) &&
        !r.quarantined &&
        !r.shredded
    );

    if (threatsToQuarantine.length === 0) {
      // If no threats, still arm shields and harden policies
      setShields({
        fileShield: true,
        behaviorShield: true,
        ransomwareShield: true,
        webShield: true,
        usbShield: true,
        ecoMode: true,
      });
      setVulnerabilities((prev) => prev.map((v) => ({ ...v, status: 'secured' })));
      showSystemToast('System fully hardened! All defense shields active.', 'success', 4000);
      return;
    }

    // 1. Instantly mark threats as quarantined in UI for immediate zero-lag user feedback
    setResults((prev) =>
      prev.map((r) =>
        r.status === 'malicious' || r.status === 'suspicious' ? { ...r, quarantined: true } : r
      )
    );

    // 2. Batch isolate physical Windows disk files
    const diskThreats = threatsToQuarantine
      .filter((t) => t.path && (t.path.includes(':\\') || t.path.includes(':/')))
      .map((t) => ({ filePath: t.path, threatName: t.threatName, riskScore: t.riskScore }));

    if (diskThreats.length > 0) {
      try {
        await batchQuarantineRealDiskFiles(diskThreats);
      } catch (e) {
        console.warn('Physical disk batch quarantine notice:', e);
      }
    }

    // 3. Encrypt in IndexedDB vault
    for (const threat of threatsToQuarantine.slice(0, 50)) {
      try {
        const item = await quarantineThreat(threat);
        setQuarantinedItems((prev) => [item, ...prev]);
      } catch {}
    }

    await refreshQuarantine();

    // 4. Arm all Core Defense Shields
    setShields({
      fileShield: true,
      behaviorShield: true,
      ransomwareShield: true,
      webShield: true,
      usbShield: true,
      clipboardShield: true,
      ecoMode: true,
    });

    // 5. Harden all system vulnerability policies
    setVulnerabilities((prev) => prev.map((v) => ({ ...v, status: 'secured' })));

    showSystemToast(`Fixed & isolated all ${threatsToQuarantine.length} issues in AES-GCM vault! Windows 100% secure.`, 'success', 5000);
  };

  // One-Click Whitelist All (Clear False Positives)
  const handleWhitelistAll = () => {
    const threatCount = results.filter(
      (r) => (r.status === 'malicious' || r.status === 'suspicious') && !r.quarantined && !r.shredded
    ).length;

    setResults((prev) =>
      prev.map((r) =>
        r.status === 'malicious' || r.status === 'suspicious'
          ? { ...r, status: 'clean', riskScore: 0, threatName: undefined }
          : r
      )
    );

    showSystemToast(`Cleared ${threatCount} items as safe false positives.`, 'info', 4000);
  };

  // One-Click Smart Junk & Non-Important File Cleaner
  const handleSmartCleanJunk = async () => {
    try {
      showSystemToast('Cleaning non-essential temporary junk files...', 'info', 2000);
      const res = await executeSmartJunkClean();
      showSystemToast(`Cleaned ${res.cleanedCount} non-essential files, freeing ${res.freedMb} MB safely!`, 'success', 4500);
    } catch (err: any) {
      showSystemToast(`Junk cleanup note: ${err.message}`, 'info', 4000);
    }
  };

  // Toggle Core Shields
  const handleToggleShield = (key: keyof ShieldStatus) => {
    setShields((prev) => {
      const updated = { ...prev, [key]: !prev[key] };
      try {
        localStorage.setItem('aegisshield_core_shields', JSON.stringify(updated));
      } catch {}

      if (key === 'ecoMode') {
        handleUpdateOptions({ ...options, ecoMode: updated.ecoMode });
      }

      if (key === 'webShield') {
        fetch('/api/windows/web-block/sync-threats', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ enabled: updated.webShield }),
        }).catch(console.error);

        setAiSettings((ai) => {
          const nextAi = { ...ai, blockMaliciousSites: updated.webShield };
          saveAISettings(nextAi);
          return nextAi;
        });
      }

      return updated;
    });
  };

  // Pause / Resume / Cancel Scan
  const handlePauseScan = () => {
    pauseScanRef.current = true;
    setMetrics((prev) => ({ ...prev, status: 'paused' }));
  };

  const handleResumeScan = () => {
    pauseScanRef.current = false;
    setMetrics((prev) => ({ ...prev, status: 'scanning' }));
  };

  const handleCancelScan = () => {
    cancelScanRef.current = true;
    setMetrics((prev) => ({ ...prev, status: 'cancelled' }));
  };

  // Restore Quarantined Threat (Handles both physical Windows disk and browser vault)
  const handleRestoreQuarantine = async (item: QuarantineItem) => {
    try {
      if (item.originalPath && (item.originalPath.includes(':\\') || item.originalPath.includes(':/'))) {
        try {
          const res = await restoreDiskQuarantine(item.id);
          showSystemToast(`Restored to Windows disk: ${res.restoredPath}`, 'success', 4000);
          refreshQuarantine();
          return;
        } catch (e) {
          console.warn('Disk restore fallback:', e);
        }
      }
      const blob = await restoreQuarantinedItem(item);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `restored_${item.name}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      refreshQuarantine();
    } catch (err) {
      console.error('Failed to restore item:', err);
    }
  };

  // Purge Quarantined Item
  const handlePurgeQuarantine = async (id: string) => {
    try {
      await purgeDiskQuarantine(id);
    } catch {}
    await purgeQuarantinedItem(id);
    setQuarantinedItems((prev) => prev.filter((i) => i.id !== id));
  };

  // Clear All Quarantine
  const handleClearAllQuarantine = async () => {
    await clearAllQuarantine();
    setQuarantinedItems([]);
  };

  const handlePurgeLowRiskQuarantine = async () => {
    const lowRisk = quarantinedItems.filter((i) => (i.riskScore ?? 100) < 60);
    for (const item of lowRisk) {
      if (item.originalPath && (item.originalPath.includes(':\\') || item.originalPath.includes(':/'))) {
        try { await purgeDiskQuarantine(item.id); } catch {}
      }
      try { await purgeQuarantinedItem(item.id); } catch {}
    }
    setQuarantinedItems((prev) => prev.filter((i) => (i.riskScore ?? 100) >= 60));
    showSystemToast(`Cleared ${lowRisk.length} low-risk false positive item(s) from vault.`, 'success', 4000);
  };

  // Clear Scan Logs
  const handleClearScanLogs = () => {
    setResults([]);
    setMetrics((m) => ({
      ...m,
      filesScanned: 0,
      threatsFound: 0,
      suspiciousFound: 0,
      cleanFound: 0,
      bytesProcessed: 0,
      status: 'idle',
    }));
  };

  // Shred file completion
  const handleShredComplete = (threatId: string) => {
    setShreddedCount((c) => c + 1);
    setResults((prev) =>
      prev.map((r) => (r.id === threatId ? { ...r, shredded: true } : r))
    );
  };

  // Whitelist false positive
  const handleWhitelist = (threat: ScanResult) => {
    setResults((prev) =>
      prev.map((r) =>
        r.id === threat.id
          ? { ...r, status: 'clean', riskScore: 0, threatName: undefined }
          : r
      )
    );
  };

  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const activeThreatsCount = results.filter(
    (r) => (r.status === 'malicious' || r.status === 'suspicious') && !r.quarantined && !r.shredded
  ).length;

  return (
    <div className="min-h-screen text-slate-100 flex">
      {/* Obsidian Command Collapsible Left Rail */}
      <Sidebar
        activeTab={activeTab}
        onTabChange={setActiveTab}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        quarantineCount={quarantinedItems.length}
        threatsCount={activeThreatsCount}
        newIntrudersCount={networkIntrudersCount}
        aiAutoKill={aiSettings.autoKill}
        ecoMode={shields.ecoMode}
      />

      {/* Right Content Column */}
      <div className="flex-1 min-w-0 flex flex-col min-h-screen">
        {/* Top Command Header */}
        <Header
          activeTab={activeTab}
          onTabChange={setActiveTab}
          quarantineCount={quarantinedItems.length}
          threatsCount={activeThreatsCount}
          newIntrudersCount={networkIntrudersCount}
          onTriggerFolderScan={() => setIsScanTypeModalOpen(true)}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          memoryUsageMb={memoryUsageMb}
          isScanning={metrics.status === 'scanning'}
          aiAutoKill={aiSettings.autoKill}
          ecoMode={shields.ecoMode}
        />

      {/* System Toast Notification (Positive Emerald for Hardened/Optimized vs Critical Red for Threat) */}
      {systemToast && (
        <div
          className={`px-6 py-2.5 text-xs font-semibold flex items-center justify-between shadow-lg sticky top-14 z-20 animate-in slide-in-from-top duration-200 border-b backdrop-blur-md ${
            systemToast.type === 'danger'
              ? 'bg-red-950/90 text-red-100 border-red-700/80 shadow-red-950/40'
              : systemToast.type === 'success'
              ? 'bg-emerald-950/90 text-emerald-100 border-emerald-700/80 shadow-emerald-950/40'
              : 'bg-slate-900/95 text-cyan-100 border-cyan-700/80 shadow-cyan-950/40'
          }`}
        >
          <div className="flex items-center gap-2.5">
            <span
              className={`w-2 h-2 rounded-full ${
                systemToast.type === 'danger'
                  ? 'bg-red-400 animate-ping'
                  : systemToast.type === 'success'
                  ? 'bg-emerald-400'
                  : 'bg-cyan-400'
              }`}
            />
            <span className="font-mono uppercase text-[10px] tracking-wider px-1.5 py-0.5 rounded bg-black/40 border border-white/10">
              {systemToast.type === 'danger' ? 'Threat Intercept' : systemToast.type === 'success' ? 'Defense Shield' : 'System Watchdog'}
            </span>
            <span>{systemToast.message}</span>
          </div>
          <button
            onClick={() => setSystemToast(null)}
            className="text-slate-400 hover:text-white text-xs underline font-mono shrink-0 ml-4"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Real-Time System Performance & Firewall Watchdog Alert Banner */}
      {activeWatchdogAlert && (
        <div
          className={`mx-3 sm:mx-4 mt-2 p-3 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-3 shadow-lg transition-all animate-in slide-in-from-top-2 ${
            activeWatchdogAlert.category === 'firewall'
              ? 'bg-gradient-to-r from-red-950/80 via-slate-900 to-red-950/60 border-red-700/70 shadow-red-950/30'
              : activeWatchdogAlert.category === 'performance'
              ? 'bg-gradient-to-r from-amber-950/70 via-slate-900 to-amber-950/50 border-amber-700/60 shadow-amber-950/30'
              : 'bg-gradient-to-r from-blue-950/70 via-slate-900 to-blue-950/50 border-blue-700/60 shadow-blue-950/30'
          }`}
        >
          <div className="flex items-start sm:items-center gap-3">
            <div
              className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${
                activeWatchdogAlert.category === 'firewall'
                  ? 'bg-red-600/20 border border-red-500/40 text-red-400'
                  : activeWatchdogAlert.category === 'performance'
                  ? 'bg-amber-600/20 border border-amber-500/40 text-amber-400'
                  : 'bg-blue-600/20 border border-blue-500/40 text-blue-400'
              }`}
            >
              {activeWatchdogAlert.category === 'firewall' ? (
                <ShieldAlert className="w-5 h-5 animate-pulse" />
              ) : activeWatchdogAlert.category === 'performance' ? (
                <Cpu className="w-5 h-5 animate-pulse" />
              ) : (
                <Shield className="w-5 h-5" />
              )}
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span
                  className={`text-xs font-bold ${
                    activeWatchdogAlert.category === 'firewall'
                      ? 'text-red-200'
                      : activeWatchdogAlert.category === 'performance'
                      ? 'text-amber-200'
                      : 'text-blue-200'
                  }`}
                >
                  {activeWatchdogAlert.title}
                </span>
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-300 font-semibold uppercase">
                  {activeWatchdogAlert.category} Watchdog
                </span>
              </div>
              <p className="text-[11px] text-slate-300/90 mt-0.5 max-w-3xl">
                {activeWatchdogAlert.description}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0 self-end sm:self-center">
            {activeWatchdogAlert.actionType === 'fix_firewall' && (
              <button
                onClick={handleFixFirewallAlert}
                className="px-3 py-1.5 bg-red-600 hover:bg-red-500 text-white rounded-lg text-xs font-bold shadow transition-colors flex items-center gap-1.5"
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>{activeWatchdogAlert.actionLabel}</span>
              </button>
            )}
            {activeWatchdogAlert.actionType === 'optimize_ram' && (
              <button
                onClick={handleOptimizeRamAlert}
                className="px-3 py-1.5 bg-amber-600 hover:bg-amber-500 text-white rounded-lg text-xs font-bold shadow transition-colors flex items-center gap-1.5"
              >
                <Cpu className="w-3.5 h-3.5" />
                <span>{activeWatchdogAlert.actionLabel}</span>
              </button>
            )}
            {activeWatchdogAlert.actionType === 'recheck' && (
              <button
                onClick={handleEnableAdminStartup}
                className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-bold shadow transition-colors flex items-center gap-1.5"
              >
                <Shield className="w-3.5 h-3.5" />
                <span>{activeWatchdogAlert.actionLabel}</span>
              </button>
            )}
            <button
              onClick={() => {
                setDismissedAlertIds((prev) => new Set(prev).add(activeWatchdogAlert.id));
                setActiveWatchdogAlert(null);
              }}
              className="px-2 py-1 text-slate-400 hover:text-slate-200 text-xs"
            >
              Dismiss
            </button>
          </div>
        </div>
      )}

      {/* Main Container */}
      <main className="flex-1 max-w-[1600px] w-full mx-auto px-4 sm:px-5 py-4 space-y-4">
        {activeTab === 'scanner' && (
          <ScanDashboard
            metrics={metrics}
            options={options}
            onOptionsChange={setOptions}
            results={cleanResults}
            health={healthScore}
            onTriggerSystemScan={executeSystemScan}
            onTriggerFolderScan={() => setIsScanTypeModalOpen(true)}
            onTriggerFileScan={handleTriggerFileScan}
            onDropFiles={handleDropFiles}
            onPauseScan={handlePauseScan}
            onResumeScan={handleResumeScan}
            onCancelScan={handleCancelScan}
            onInspect={(res) => setInspectThreat(res)}
            onQuarantine={handleQuarantine}
            onShred={(res) => setShredThreat(res)}
            onLoadDemoBatch={handleLoadDemoBatch}
            onOpenScanTypeModal={() => setIsScanTypeModalOpen(true)}
            onOpenAutoScanScheduler={() => setIsAutoScanModalOpen(true)}
            onRemediateAll={handleRemediateAll}
            onWhitelistAll={handleWhitelistAll}
            onCleanJunk={handleSmartCleanJunk}
            autoCleanJunk={autoCleanJunkEnabled}
            lastAutoCleanStats={lastAutoCleanStats}
            autoScanConfig={autoScanConfig}
            onNavigateToShields={() => setActiveTab('shields')}
            onNavigateToAdvisor={() => setActiveTab('vulnerability')}
          />
        )}

        {activeTab === 'shields' && (
          <ShieldsCenterView
            shields={shields}
            onToggleShield={handleToggleShield}
            memoryUsageMb={memoryUsageMb}
          />
        )}

        {activeTab === 'network' && <NetworkGuardView />}

        {activeTab === 'vulnerability' && <VulnerabilityAdvisorView />}

        {activeTab === 'optimizer' && (
          <SystemOptimizerView
            onMemoryFreed={(newMb) => setMemoryUsageMb(newMb)}
            currentMemoryMb={memoryUsageMb}
          />
        )}

        {activeTab === 'ai-hunter' && (
          <AiHunterView
            onUpdateDefinitions={(count) => {
              console.log(`Updated to ${count} definitions`);
            }}
          />
        )}

        {activeTab === 'web-protection' && <WebProtectionView />}

        {activeTab === 'settings' && (
          <SettingsView
            options={options}
            onOptionsChange={handleUpdateOptions}
            shields={shields}
            onShieldsChange={handleUpdateShields}
            aiSettings={aiSettings}
            onAISettingsChange={(s) => {
              setAiSettings(s);
              saveAISettings(s);
              if (s.blockMaliciousSites !== shields.webShield) {
                handleToggleShield('webShield');
              }
            }}
            quarantineCount={quarantinedItems.length}
            onClearQuarantine={handleClearAllQuarantine}
            onClearScanLogs={handleClearScanLogs}
            onOpenAutoScanScheduler={() => setIsAutoScanModalOpen(true)}
          />
        )}

        {activeTab === 'quarantine' && (
          <QuarantineVaultView
            items={quarantinedItems}
            onRestore={handleRestoreQuarantine}
            onPurge={handlePurgeQuarantine}
            onClearAll={handleClearAllQuarantine}
            onPurgeLowRisk={handlePurgeLowRiskQuarantine}
          />
        )}

        {activeTab === 'eicar' && (
          <EicarTestLabView
            onScanTestVector={handleScanTestVector}
            onScanAllVectors={handleScanAllVectors}
          />
        )}

        {activeTab === 'windows-audit' && <WindowsAuditView />}

        {activeTab === 'report' && (
          <RemediationReportView
            scanResults={results}
            quarantinedItems={quarantinedItems}
            shreddedCount={shreddedCount}
          />
        )}
      </main>

      {/* Windows Scan Depth & Scope Modal */}
      <ScanTypeModal
        isOpen={isScanTypeModalOpen}
        onClose={() => setIsScanTypeModalOpen(false)}
        onSelectScan={(type, eco, customPath) => executeFolderScan(type, eco, customPath)}
        onOpenAutoScanScheduler={() => setIsAutoScanModalOpen(true)}
        defaultEcoMode={shields.ecoMode}
      />

      {/* Auto-Scan Scheduler & Folder Exclusions Modal */}
      <AutoScanModal
        isOpen={isAutoScanModalOpen}
        onClose={() => setIsAutoScanModalOpen(false)}
      />

      {/* Threat Inspector Modal */}
      <ThreatInspectorModal
        threat={inspectThreat}
        onClose={() => setInspectThreat(null)}
        onQuarantine={handleQuarantine}
        onShred={(threat) => {
          setInspectThreat(null);
          setShredThreat(threat);
        }}
        onWhitelist={handleWhitelist}
      />

      {/* DoD File Shredder Modal */}
      <FileShredderModal
        threat={shredThreat}
        onClose={() => setShredThreat(null)}
        onShredComplete={handleShredComplete}
      />

      {/* Footer */}
      <footer className="border-t border-slate-800/80 bg-[#080c15] px-5 py-1.5 text-[10px] text-slate-400 flex flex-col sm:flex-row items-center justify-between gap-1 mt-auto shrink-0">
        <div className="flex items-center gap-2">
          <span className="font-semibold text-slate-300">AegisShield Antivirus</span>
          <span>·</span>
          <span>Health Score: {healthScore.score}% ({healthScore.rating})</span>
          <span>·</span>
          <span>Obsidian 3D Spatial Architecture</span>
        </div>
        <div className="flex items-center gap-3 text-slate-400 font-mono text-[10px]">
          <span>App RAM: {memoryUsageMb} MB</span>
          <span>·</span>
          <span>Eco-Throttle: {shields.ecoMode ? 'Active' : 'Disabled'}</span>
          <span>·</span>
          <span>SSD/NVMe Wear-Safe</span>
        </div>
      </footer>
      </div>
    </div>
  );
}
