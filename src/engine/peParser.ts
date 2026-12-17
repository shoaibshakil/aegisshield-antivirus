/**
 * Windows Portable Executable (PE) Parser & Header Analyzer
 * Analyzes binary headers, sections, packers, and suspicious Win32 API imports/strings.
 */

import { calculateShannonEntropy } from './entropy.ts';
import type { PEHeaderInfo, PESection } from './types.ts';

// Known Windows Machine Types
const MACHINE_TYPES: Record<number, string> = {
  0x014c: 'i386 (Intel 32-bit)',
  0x8664: 'AMD64 (x64 64-bit)',
  0xaa64: 'ARM64 (Windows on ARM)',
  0x01c0: 'ARM (32-bit)',
  0x0200: 'Intel Itanium (IA-64)',
};

// Known Windows Subsystems
const SUBSYSTEM_TYPES: Record<number, string> = {
  1: 'Native (Device Driver / Subsystem)',
  2: 'Windows GUI (Graphical)',
  3: 'Windows CUI (Console)',
  7: 'POSIX CUI',
  9: 'Windows CE GUI',
  10: 'EFI Application',
};

// Suspicious Win32 APIs commonly used for malware behaviors
export const DANGEROUS_WIN32_APIS: { name: string; category: string; description: string; risk: number }[] = [
  // Process Injection & Memory Manipulation
  { name: 'VirtualAllocEx', category: 'Injection', description: 'Allocates memory in remote processes (Process Injection)', risk: 25 },
  { name: 'NtAllocateVirtualMemory', category: 'Injection', description: 'Native NT syscall for stealth memory allocation', risk: 28 },
  { name: 'WriteProcessMemory', category: 'Injection', description: 'Writes shellcode into another process address space', risk: 30 },
  { name: 'NtWriteVirtualMemory', category: 'Injection', description: 'Native NT syscall for stealth process memory write', risk: 32 },
  { name: 'CreateRemoteThread', category: 'Injection', description: 'Executes injected thread in remote process (Hollowing)', risk: 35 },
  { name: 'NtUnmapViewOfSection', category: 'Hollowing', description: 'Unmaps legitimate process memory before replacement', risk: 35 },
  { name: 'QueueUserAPC', category: 'Injection', description: 'Asynchronous Procedure Call injection into threads', risk: 25 },
  { name: 'SetThreadContext', category: 'Hollowing', description: 'Hijacks thread execution context', risk: 30 },
  { name: 'VirtualProtect', category: 'Evasion', description: 'Modifies memory page protections to RWX for shellcode', risk: 12 },

  // Keylogging, Screen Capture & Surveillance
  { name: 'SetWindowsHookExA', category: 'Spyware', description: 'Hooks global keyboard/mouse events (Keylogger)', risk: 30 },
  { name: 'SetWindowsHookExW', category: 'Spyware', description: 'Hooks global keyboard/mouse events (Keylogger)', risk: 30 },
  { name: 'GetAsyncKeyState', category: 'Spyware', description: 'Polls physical keystrokes asynchronously', risk: 20 },
  { name: 'MiniDumpWriteDump', category: 'CredentialAccess', description: 'Dumps process memory (frequently used on LSASS)', risk: 35 },
  { name: 'CryptUnprotectData', category: 'Stealer', description: 'Decrypts Windows DPAPI protected browser/wallet secrets', risk: 28 },

  // Anti-Analysis & Defense Evasion
  { name: 'IsDebuggerPresent', category: 'Anti-Debug', description: 'Detects debugger presence to evade analysis', risk: 10 },
  { name: 'CheckRemoteDebuggerPresent', category: 'Anti-Debug', description: 'Checks for active attached debugging tools', risk: 12 },
  { name: 'AmsiScanBuffer', category: 'DefenseEvasion', description: 'References Windows AMSI scanner interface (tampering indicator)', risk: 35 },
  { name: 'EtwEventWrite', category: 'DefenseEvasion', description: 'References ETW event logging (telemetry blinding target)', risk: 30 },
  { name: 'AdjustTokenPrivileges', category: 'Privilege', description: 'Escalates security privileges (e.g., SeDebugPrivilege)', risk: 15 },
  { name: 'OpenProcessToken', category: 'Privilege', description: 'Inspects and modifies process security tokens', risk: 10 },

  // Network Dropper, Persistence & Execution
  { name: 'URLDownloadToFile', category: 'Dropper', description: 'Directly downloads remote payloads to disk via URLMon', risk: 28 },
  { name: 'WinHttpOpen', category: 'Network', description: 'Raw HTTP C2 communication / payload staging', risk: 10 },
  { name: 'CryptStringToBinary', category: 'Evasion', description: 'Decodes embedded Base64 / Hex payloads in memory', risk: 12 },
  { name: 'RegSetValueExA', category: 'Persistence', description: 'Writes Windows Registry keys (Autorun persistence)', risk: 12 },
  { name: 'RegSetValueExW', category: 'Persistence', description: 'Writes Windows Registry keys (Autorun persistence)', risk: 12 },
  { name: 'ShellExecuteEx', category: 'Execution', description: 'Spawns external processes with elevated parameters', risk: 12 },
  { name: 'WinExec', category: 'Execution', description: 'Legacy arbitrary command execution API', risk: 18 },

  // Ransomware Crypto
  { name: 'CryptEncrypt', category: 'Crypto', description: 'Windows native cryptographic encryption routines', risk: 14 },
  { name: 'CryptGenKey', category: 'Crypto', description: 'Generates encryption session keys', risk: 12 },
];

// Packer Section Indicators
const PACKER_SIGNATURES: { pattern: RegExp; packerName: string }[] = [
  { pattern: /^upx[0-9]?$/i, packerName: 'UPX (Ultimate Packer for eXecutables)' },
  { pattern: /^aspack$/i, packerName: 'ASPack Executable Compressor' },
  { pattern: /^petite$/i, packerName: 'Petite PE Packer' },
  { pattern: /^themida$/i, packerName: 'Themida / WinLicense Protector' },
  { pattern: /^vmp[0-9]?$/i, packerName: 'VMProtect Code Virtualizer' },
  { pattern: /^mpress[0-9]?$/i, packerName: 'MPRESS High-Ratio Packer' },
  { pattern: /^fsg!?$/i, packerName: 'FSG Fast Small Good Packer' },
  { pattern: /^pec2/i, packerName: 'PECompact Protector' },
];

/**
 * Checks if file starts with MZ header
 */
export function isMZHeader(data: Uint8Array): boolean {
  return data.length >= 2 && data[0] === 0x4D && data[1] === 0x5A; // 'M', 'Z'
}

/**
 * Parses PE headers and extracts sections and suspicious indicators
 */
export function parsePEHeader(buffer: ArrayBuffer): PEHeaderInfo | null {
  const data = new Uint8Array(buffer);
  const view = new DataView(buffer);

  if (!isMZHeader(data) || data.length < 64) {
    return null;
  }

  // Offset to PE Header is at 0x3C in DOS header (e_lfanew)
  const peOffset = view.getUint32(0x3C, true);

  if (peOffset <= 0 || peOffset + 24 > data.length) {
    return null;
  }

  // Check PE Signature: 'PE\0\0' (0x00004550)
  if (
    data[peOffset] !== 0x50 || // 'P'
    data[peOffset + 1] !== 0x45 || // 'E'
    data[peOffset + 2] !== 0x00 ||
    data[peOffset + 3] !== 0x00
  ) {
    return null;
  }

  const coffOffset = peOffset + 4;
  const machineId = view.getUint16(coffOffset, true);
  const numberOfSections = view.getUint16(coffOffset + 2, true);
  const timeDateStamp = view.getUint32(coffOffset + 4, true);
  const sizeOfOptionalHeader = view.getUint16(coffOffset + 16, true);

  const machineName = MACHINE_TYPES[machineId] || `Unknown (0x${machineId.toString(16)})`;
  let dateFormatted = 'Unknown';
  try {
    dateFormatted = new Date(timeDateStamp * 1000).toISOString().split('T')[0];
  } catch {}
  const nowEpoch = Math.floor(Date.now() / 1000);
  const isSuspiciousTimestamp =
    timeDateStamp === 0 ||
    timeDateStamp > nowEpoch + 86400 * 30 ||
    timeDateStamp < 788918400; // Before 1995

  let subsystem = 'Unknown';
  let entryPoint = '0x0';
  let entryPointRVA = 0;
  let hasAuthenticodeSignature = false;

  const optionalHeaderOffset = coffOffset + 20;
  if (sizeOfOptionalHeader >= 68 && optionalHeaderOffset + sizeOfOptionalHeader <= data.length) {
    const magic = view.getUint16(optionalHeaderOffset, true);
    const isPE32Plus = magic === 0x20b; // 64-bit

    entryPointRVA = view.getUint32(optionalHeaderOffset + 16, true);
    entryPoint = `0x${entryPointRVA.toString(16).toUpperCase()}`;

    const subsystemOffset = optionalHeaderOffset + 68;
    if (subsystemOffset + 2 <= data.length) {
      const subCode = view.getUint16(subsystemOffset, true);
      subsystem = SUBSYSTEM_TYPES[subCode] || `Custom (${subCode})`;
      if (isPE32Plus) {
        subsystem += ' [64-bit PE32+]';
      }
    }

    // Check Security Data Directory (Index 4) for embedded Authenticode digital signature
    const numRvaOffset = optionalHeaderOffset + (isPE32Plus ? 108 : 92);
    const certDirOffset = optionalHeaderOffset + (isPE32Plus ? 144 : 128);
    if (numRvaOffset + 4 <= data.length && certDirOffset + 8 <= data.length) {
      const numRvas = view.getUint32(numRvaOffset, true);
      if (numRvas > 4) {
        const certFileOffset = view.getUint32(certDirOffset, true);
        const certSize = view.getUint32(certDirOffset + 4, true);
        if (certFileOffset > 0 && certSize > 64 && certFileOffset + certSize <= data.length + 1024 * 1024) {
          hasAuthenticodeSignature = true;
        }
      }
    }
  }

  // Parse Section Headers
  const sectionTableOffset = optionalHeaderOffset + sizeOfOptionalHeader;
  const sections: PESection[] = [];
  let detectedPacker: string | undefined;
  let entryPointOutsideCodeSection = false;

  for (let i = 0; i < numberOfSections && i < 32; i++) {
    const secOffset = sectionTableOffset + i * 40;
    if (secOffset + 40 > data.length) break;

    // 8-byte section name
    let name = '';
    for (let c = 0; c < 8; c++) {
      const charCode = data[secOffset + c];
      if (charCode === 0) break;
      if (charCode >= 32 && charCode <= 126) {
        name += String.fromCharCode(charCode);
      }
    }
    name = name.trim();

    const virtualSize = view.getUint32(secOffset + 8, true);
    const virtualAddress = view.getUint32(secOffset + 12, true);
    const rawSize = view.getUint32(secOffset + 16, true);
    const rawPointer = view.getUint32(secOffset + 20, true);
    const characteristics = view.getUint32(secOffset + 36, true);

    const isExecutable = Boolean(characteristics & 0x20000000); // IMAGE_SCN_MEM_EXECUTE
    const isWritable = Boolean(characteristics & 0x80000000);   // IMAGE_SCN_MEM_WRITE

    // Check if Entry Point resides inside a suspicious non-standard section (not .text / CODE)
    const secSpan = Math.max(virtualSize, rawSize);
    if (entryPointRVA > 0 && entryPointRVA >= virtualAddress && entryPointRVA < virtualAddress + secSpan) {
      const lowerSec = name.toLowerCase();
      if (!lowerSec.includes('text') && !lowerSec.includes('code') && !lowerSec.includes('init')) {
        entryPointOutsideCodeSection = true;
      }
    }

    // Calculate section entropy if data is present in buffer
    let sectionEntropy = 0;
    if (rawPointer < data.length && rawSize > 0) {
      const actualSize = Math.min(rawSize, data.length - rawPointer);
      const sectionBytes = data.subarray(rawPointer, rawPointer + actualSize);
      sectionEntropy = calculateShannonEntropy(sectionBytes);
    }

    const isPacked = sectionEntropy >= 7.2;

    // Check packer names
    for (const packer of PACKER_SIGNATURES) {
      if (packer.pattern.test(name)) {
        detectedPacker = packer.packerName;
        break;
      }
    }

    sections.push({
      name: name || `sec_${i}`,
      virtualSize,
      virtualAddress,
      rawSize,
      entropy: sectionEntropy,
      isPacked,
      characteristics,
      isExecutable,
      isWritable,
    });
  }

  return {
    isPE: true,
    machine: machineName,
    numberOfSections,
    timestamp: dateFormatted,
    rawTimestamp: timeDateStamp,
    isSuspiciousTimestamp,
    subsystem,
    entryPoint,
    entryPointOutsideCodeSection,
    hasAuthenticodeSignature,
    sections,
    detectedPacker,
  };
}

/**
 * Extracts printable ASCII and UTF-16LE (Unicode) strings from binary data (.exe, .dll, .lnk)
 */
export function extractBinaryStrings(data: Uint8Array, maxBytes = 4 * 1024 * 1024): string {
  const limit = Math.min(data.length, maxBytes);
  const chunks: string[] = [];
  let current = '';

  // 1. ASCII pass
  for (let i = 0; i < limit; i++) {
    const code = data[i];
    if ((code >= 32 && code <= 126) || code === 10 || code === 13) {
      current += String.fromCharCode(code);
    } else {
      if (current.length >= 4) chunks.push(current);
      current = '';
    }
  }
  if (current.length >= 4) chunks.push(current);

  // 2. UTF-16LE (Windows Unicode) pass — catches .NET, C++, and malicious .lnk command strings
  let uCurrent = '';
  for (let i = 0; i + 1 < limit; i += 2) {
    const lo = data[i];
    const hi = data[i + 1];
    if (hi === 0 && lo >= 32 && lo <= 126) {
      uCurrent += String.fromCharCode(lo);
    } else {
      if (uCurrent.length >= 5) chunks.push(uCurrent);
      uCurrent = '';
    }
  }
  if (uCurrent.length >= 5) chunks.push(uCurrent);

  return chunks.join(' ');
}

/**
 * Searches a binary buffer (both ASCII & UTF-16LE strings) for flagged Win32 APIs and patterns
 */
export function scanBinaryStrings(data: Uint8Array): {
  foundAPIs: typeof DANGEROUS_WIN32_APIS;
  totalRisk: number;
  extractedText: string;
} {
  const extractedText = extractBinaryStrings(data, 4 * 1024 * 1024);

  const foundAPIs: typeof DANGEROUS_WIN32_APIS = [];
  let totalRisk = 0;

  for (const api of DANGEROUS_WIN32_APIS) {
    if (extractedText.includes(api.name)) {
      foundAPIs.push(api);
      totalRisk += api.risk;
    }
  }

  return { foundAPIs, totalRisk, extractedText };
}
