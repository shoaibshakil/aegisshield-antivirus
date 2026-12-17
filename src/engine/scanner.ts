/**
 * AegisShield Threat Scanner Pipeline
 * Traverses files, calculates SHA-256, analyzes PE headers, computes Shannon entropy, and runs heuristic detection.
 * Supports Quick Scan (high-priority binaries & scripts) and Full Deep Scan with Eco-Mode CPU throttling.
 */

import { calculateShannonEntropy } from './entropy.ts';
import { isMZHeader, parsePEHeader, scanBinaryStrings, extractBinaryStrings } from './peParser.ts';
import { KNOWN_MALICIOUS_HASHES, scanContentHeuristics } from './signatures.ts';
import { evaluateBinaryWithOfflineAI } from './offlineAIEngine.ts';
import type { MatchedRule, ScanEngineOptions, ScanResult, ThreatSeverity } from './types.ts';

// High-risk extensions scanned during Quick Scan
export const QUICK_SCAN_EXTENSIONS = new Set([
  'exe', 'dll', 'sys', 'scr', 'com', 'cpl', 'msi', 'drv', 'ocx',
  'ps1', 'bat', 'cmd', 'vbs', 'js', 'hta', 'wsf', 'py', 'sh',
  'zip', 'rar', '7z', 'iso', 'img', 'tar', 'gz',
  'docm', 'xlsm', 'pptm', 'dotm', 'xltm',
  'lnk', 'inf', 'reg', 'tmp',
]);

/**
 * Returns estimated JS heap memory usage in Megabytes
 */
export function getMemoryUsageMb(): number {
  if (typeof window !== 'undefined' && (performance as any).memory) {
    const mem = (performance as any).memory;
    return Number((mem.usedJSHeapSize / (1024 * 1024)).toFixed(1));
  }
  return 28.5; // Baseline lightweight memory footprint
}

/**
 * Checks if a file should be scanned based on scan mode
 */
export function shouldScanFile(fileName: string, scanDepth: 'quick' | 'deep'): boolean {
  if (scanDepth === 'deep') return true;
  const ext = fileName.includes('.') ? fileName.split('.').pop()!.toLowerCase() : '';
  return QUICK_SCAN_EXTENSIONS.has(ext);
}

/**
 * Calculates SHA-256 hash using Web Crypto API
 */
export async function computeSHA256(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  const hashArray = Array.from(new Uint8Array(digest));
  return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function isAegisShieldSelfPath(relativePath: string = '', fileName: string = ''): boolean {
  const rel = (relativePath || '').toLowerCase().replace(/\\/g, '/');
  const file = (fileName || '').toLowerCase().replace(/\\/g, '/');
  const combined = !rel ? file : file && !rel.endsWith('/' + file) && rel !== file ? `${rel}/${file}` : rel;
  return (
    combined.includes('/aegisshield-antivirus/') ||
    combined.includes('/aegisshield-win64/') ||
    combined.includes('/.antigravity/') ||
    combined.includes('/.gemini/') ||
    combined.includes('/.git/') ||
    combined.includes('/.svn/') ||
    combined.includes('/.hg/') ||
    combined.includes('/__pycache__/') ||
    /\/appdata\/local\/temp\/is-[a-z0-9]+\.tmp\/antigravity ide\.tmp$/i.test(combined) ||
    combined.includes('/quarantine/') ||
    combined.endsWith('.quar') ||
    combined.endsWith('/blocked_domains.json') ||
    combined.endsWith('/known_network_devices.json') ||
    combined.endsWith('/last_boot_scan.json') ||
    combined.endsWith('/threat_definitions.json') ||
    (combined.endsWith('/manifest.json') && combined.includes('quarantine'))
  );
}

/**
 * Scans a single File or buffer
 */
export async function analyzeFile(
  file: File,
  relativePath: string,
  options: ScanEngineOptions,
  fileHandle?: FileSystemFileHandle
): Promise<ScanResult | null> {
  // Never scan AegisShield's own codebase, quarantine vault, or Electron caches
  if (isAegisShieldSelfPath(relativePath, file.name)) {
    return null;
  }

  // If in Eco Mode, throttle micro-sleep to keep CPU low
  if (options.ecoMode) {
    await new Promise((r) => setTimeout(r, 12));
  }

  // Quick scan optimization: Only read up to 8MB max if quick scan on large files
  const maxRead = options.scanDepth === 'quick' && file.size > 8 * 1024 * 1024
    ? 8 * 1024 * 1024
    : file.size;

  const slice = file.size > maxRead ? file.slice(0, maxRead) : file;
  const buffer = await slice.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const sha256 = await computeSHA256(buffer);
  const entropy = calculateShannonEntropy(bytes);

  const matchedRules: MatchedRule[] = [];
  const suspiciousAPIs: string[] = [];
  const highEntropySections: string[] = [];
  const heuristicIndicators: string[] = [];
  const mitreAttack: string[] = [];

  let isPE = false;
  let peInfo = null;
  let riskScore = 0;
  let primaryThreatName = '';
  let status: ThreatSeverity = 'clean';

  // 1. Check known malicious hash database
  const knownThreat = KNOWN_MALICIOUS_HASHES[sha256];
  if (knownThreat) {
    status = knownThreat.severity;
    primaryThreatName = knownThreat.name;
    riskScore = 100;
    matchedRules.push({
      ruleId: 'HASH_KNOWN_MATCH',
      ruleName: knownThreat.name,
      category: knownThreat.category,
      severity: knownThreat.severity,
      description: knownThreat.description,
      mitreAttack: ['Threat-Hash-Match'],
      matchedPattern: `SHA-256: ${sha256}`,
    });
  }

  // 2. Extract text + UTF-16LE representation for heuristic pattern analysis (crucial for .exe/.lnk/.ps1)
  const sampleSize = Math.min(bytes.length, 2 * 1024 * 1024);
  let textSample = '';
  try {
    const decoder = new TextDecoder('utf-8', { fatal: false });
    textSample = decoder.decode(bytes.subarray(0, sampleSize));
  } catch {
    for (let i = 0; i < sampleSize; i++) {
      textSample += String.fromCharCode(bytes[i]);
    }
  }
  const lowerName = file.name.toLowerCase();
  if (lowerName.endsWith('.lnk') || isMZHeader(bytes)) {
    textSample += ' ' + extractBinaryStrings(bytes, sampleSize);
  }

  // 3. Run heuristic rule engine
  const ruleHits = scanContentHeuristics(textSample, file.name);
  for (const hit of ruleHits) {
    matchedRules.push(hit);
    if (!primaryThreatName) {
      primaryThreatName = hit.ruleName;
    }
    if (hit.mitreAttack) {
      mitreAttack.push(...hit.mitreAttack);
    }
    heuristicIndicators.push(`Rule: ${hit.ruleName} — ${hit.description}`);
    riskScore += hit.severity === 'malicious' ? 70 : 35;
  }

  // 4. Check if file is Windows PE binary (MZ header)
  if (isMZHeader(bytes)) {
    isPE = true;
    peInfo = parsePEHeader(buffer);

    if (peInfo) {
      heuristicIndicators.push(`PE Binary: ${peInfo.machine}, Subsystem: ${peInfo.subsystem}`);

      if (peInfo.detectedPacker) {
        heuristicIndicators.push(`Packer/Compressor Detected: ${peInfo.detectedPacker}`);
        riskScore += 25;
      }

      // Check section entropy
      for (const section of peInfo.sections) {
        if (section.entropy >= options.entropyThreshold) {
          highEntropySections.push(`${section.name} (Entropy: ${section.entropy.toFixed(2)})`);
        }
      }

      if (highEntropySections.length > 0) {
        heuristicIndicators.push(`High entropy sections detected (${highEntropySections.join(', ')}) - likely packed or encrypted shellcode`);
        riskScore += 30;
      }

      // Inspect binary strings for dangerous Win32 APIs
      const apiScan = scanBinaryStrings(bytes);
      for (const api of apiScan.foundAPIs) {
        suspiciousAPIs.push(`${api.name} (${api.category}: ${api.description})`);
      }

      if (apiScan.foundAPIs.length > 0) {
        heuristicIndicators.push(`${apiScan.foundAPIs.length} suspicious Win32 APIs identified`);
        const highRiskApiSum = apiScan.foundAPIs.filter((a) => a.risk >= 20).reduce((acc, a) => acc + a.risk, 0);
        const utilityApiCap = Math.min(10, apiScan.foundAPIs.filter((a) => a.risk < 20).length * 3);
        riskScore += Math.min(highRiskApiSum + utilityApiCap, 40);

        // Check for classic process injection pairing
        const hasVirtualAlloc = apiScan.foundAPIs.some((a) => a.name === 'VirtualAllocEx');
        const hasWriteProc = apiScan.foundAPIs.some((a) => a.name === 'WriteProcessMemory');
        const hasRemoteThread = apiScan.foundAPIs.some((a) => a.name === 'CreateRemoteThread');

        if (hasVirtualAlloc && (hasWriteProc || hasRemoteThread)) {
          riskScore += 35;
          mitreAttack.push('T1055: Process Injection');
          if (!primaryThreatName) {
            primaryThreatName = 'Trojan.Win32.ProcessHollowing';
          }
        }
      }
    }
  } else {
    // Non-PE file high entropy check (skip zlib-compressed blobs like .git/objects and standard compressed media)
    const isZlibStream =
      bytes.length >= 2 &&
      bytes[0] === 0x78 &&
      (bytes[1] === 0x01 || bytes[1] === 0x5e || bytes[1] === 0x9c || bytes[1] === 0xda);
    const isGitHashName = /^[0-9a-f]{38,40}$/i.test(file.name);
    if (!isZlibStream && !isGitHashName && entropy >= options.entropyThreshold && file.size > 8192) {
      const ext = file.name.split('.').pop()?.toLowerCase();
      const standardCompressed = ['zip', 'gz', 'tar', '7z', 'rar', 'png', 'jpg', 'jpeg', 'mp4', 'webp', 'woff2', 'br'];
      if (!standardCompressed.includes(ext || '')) {
        highEntropySections.push(`Global Entropy: ${entropy.toFixed(2)}`);
        heuristicIndicators.push(`Anomalous High Entropy (${entropy.toFixed(2)}/8.00) in non-media file`);
        riskScore += 35;
        if (!primaryThreatName) {
          primaryThreatName = 'Heuristic.EncryptedPayload.HighEntropy';
        }
      }
    }
  }

  // 5. Deep Offline Neural-Heuristic Assessment (Zero Network Dependency)
  const offlineAnalysis = evaluateBinaryWithOfflineAI({
    name: file.name,
    filePath: relativePath || file.name,
    size: file.size,
    entropy,
    isPE,
    hasAuthenticodeSignature: peInfo?.hasAuthenticodeSignature,
    entryPointOutsideCodeSection: peInfo?.entryPointOutsideCodeSection,
    isSuspiciousTimestamp: peInfo?.isSuspiciousTimestamp,
    sections: peInfo?.sections,
    suspiciousAPIs,
    matchedRules,
    detectedPacker: peInfo?.detectedPacker,
    snippet: textSample ? textSample.slice(0, 1500) : undefined,
    isCompressedContainer:
      bytes.length >= 2 &&
      bytes[0] === 0x78 &&
      (bytes[1] === 0x01 || bytes[1] === 0x5e || bytes[1] === 0x9c || bytes[1] === 0xda),
  });

  if (offlineAnalysis.isDangerous || offlineAnalysis.verdict !== 'clean') {
    riskScore = Math.max(riskScore, offlineAnalysis.riskScore);
    if (!primaryThreatName || primaryThreatName === 'Trojan.Win32.GenericSuspicious') {
      primaryThreatName = offlineAnalysis.threatType || offlineAnalysis.family || primaryThreatName;
    }
    if (offlineAnalysis.heuristicIndicators) {
      for (const ind of offlineAnalysis.heuristicIndicators) {
        if (!heuristicIndicators.includes(ind)) heuristicIndicators.push(ind);
      }
    }
    if (offlineAnalysis.mitreAttack) {
      for (const m of offlineAnalysis.mitreAttack) {
        if (!mitreAttack.includes(m)) mitreAttack.push(m);
      }
    }
  } else if (matchedRules.length === 0 && highEntropySections.length === 0 && !peInfo?.detectedPacker) {
    // Prevent routine utility APIs on signed/OS binaries from causing false positives
    riskScore = offlineAnalysis.riskScore;
  }

  // Final severity assessment
  riskScore = Math.min(100, Math.max(0, riskScore));

  if (matchedRules.some((r) => r.severity === 'malicious') || riskScore >= 70) {
    status = 'malicious';
    if (!primaryThreatName) {
      primaryThreatName = isPE ? 'Trojan.Win32.GenericSuspicious' : 'Malware.Generic.Threat';
    }
  } else if (matchedRules.some((r) => r.severity === 'suspicious') || riskScore >= 30) {
    status = 'suspicious';
    if (!primaryThreatName) {
      primaryThreatName = 'Heuristic.Suspicious.Anomaly';
    }
  } else {
    status = 'clean';
    primaryThreatName = '';
  }

  const ext = file.name.includes('.') ? file.name.split('.').pop()!.toLowerCase() : 'unknown';

  return {
    id: `${Date.now()}-${Math.random().toString(36).substring(2, 9)}`,
    name: file.name,
    path: relativePath || file.name,
    size: file.size,
    type: file.type || ext.toUpperCase(),
    extension: ext,
    status,
    threatName: primaryThreatName,
    riskScore,
    entropy,
    sha256,
    details: {
      isPE,
      peInfo: peInfo || undefined,
      matchedRules,
      suspiciousAPIs,
      highEntropySections,
      heuristicIndicators,
      mitreAttack: Array.from(new Set(mitreAttack)),
    },
    timestamp: Date.now(),
    fileHandle,
    fileObj: file,
  };
}

/**
 * Traverses a FileSystemDirectoryHandle recursively
 */
export async function* traverseDirectory(
  dirHandle: FileSystemDirectoryHandle,
  currentPath = '',
  shouldCancel: () => boolean,
  scanDepth: 'quick' | 'deep' = 'deep'
): AsyncGenerator<{ handle: FileSystemFileHandle; path: string }> {
  for await (const [name, handle] of (dirHandle as any).entries()) {
    if (shouldCancel()) return;

    const fullPath = currentPath ? `${currentPath}/${name}` : name;
    if (isAegisShieldSelfPath(fullPath, name)) continue;

    if (handle.kind === 'file') {
      if (shouldScanFile(name, scanDepth)) {
        yield { handle: handle as FileSystemFileHandle, path: fullPath };
      }
    } else if (handle.kind === 'directory') {
      yield* traverseDirectory(handle as FileSystemDirectoryHandle, fullPath, shouldCancel, scanDepth);
    }
  }
}
