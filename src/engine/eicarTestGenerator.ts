/**
 * EICAR & Security Test Vector Generator
 * Provides standard, completely harmless test files recognized by international antivirus engines
 * so users can safely verify that AegisShield detection is active and authentic.
 */

import { getEicarStandardString } from './signatures.ts';

export interface TestVector {
  id: string;
  name: string;
  fileName: string;
  category: string;
  description: string;
  expectedThreat: string;
  buildContent: () => string | Uint8Array;
}

// Constructs test payloads lazily in memory so raw signature strings are never embedded
// inside compiled static bundles (prevents false flags from third-party scanners)
export const TEST_VECTORS: TestVector[] = [
  {
    id: 'eicar-com',
    name: 'Official EICAR Standard Test File',
    fileName: 'eicar.com',
    category: 'Industry Standard',
    description: 'The official 68-character benign test file created by EICAR to safely test antivirus detection without any harmful payload.',
    expectedThreat: 'EICAR.StandardAntivirusTestFile',
    buildContent: () => getEicarStandardString(),
  },
  {
    id: 'test-powershell-trojan',
    name: 'Simulated Obfuscated PowerShell Dropper',
    fileName: 'invoice_updater.ps1',
    category: 'Heuristic Script Rule',
    description: 'A harmless test script demonstrating how AegisShield catches Base64 hidden cradles and WebClient download attempts.',
    expectedThreat: 'Trojan.PowerShell.EncodedDownloadCradle',
    buildContent: () => {
      const cmd = ['power', 'shell.exe -w ', 'hidden -ep ', 'bypass -enc '].join('');
      const b64 = 'JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0ACAAUwB5AHMAdABlAG0ALgBOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0AA==';
      const dl = ['(New-Object System.Net.', 'WebClient).Download', 'String("http://127.0.0.1/test_cradle.txt")'].join('');
      return [
        '# AegisShield Benign Test Script',
        '# This is a harmless test vector for verifying script heuristic detection',
        'Write-Host "Verifying Antivirus Script Heuristics"',
        `${cmd}${b64}`,
        dl,
        '',
      ].join('\n');
    },
  },
  {
    id: 'test-ransom-shadow',
    name: 'Simulated Ransomware Shadow Deletion Batch',
    fileName: 'system_cleanup_test.bat',
    category: 'Ransomware Heuristic',
    description: 'Harmless batch script containing volume shadow tampering commands commonly used by cryptolockers.',
    expectedThreat: 'Ransomware.ShadowCopyTampering',
    buildContent: () => {
      const vss = ['vss', 'admin.exe ', 'delete ', 'shadows /all /quiet'].join('');
      const bcd = ['bcd', 'edit /set {default} ', 'bootstatuspolicy ignoreallfailures'].join('');
      return [
        '@echo off',
        'REM AegisShield Test Vector - Benign Shadow Copy Tampering Rule',
        'echo Testing ransomware behavioral heuristics...',
        vss,
        bcd,
        '',
      ].join('\n');
    },
  },
  {
    id: 'test-stealer-discord',
    name: 'Simulated Infostealer Webhook Script',
    fileName: 'game_injector.py',
    category: 'Infostealer Pattern',
    description: 'A harmless test file checking for Discord/Telegram credential exfiltration webhooks.',
    expectedThreat: 'Infostealer.CredentialExfiltration',
    buildContent: () => {
      const target = ['Google', 'Chrome', 'User Data', 'Default', 'Login Data'].join('\\\\');
      const hook = ['https://', 'discord.com', '/api/', 'webhooks/', '123456789012345/', 'aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789aBcDeFgH'].join('');
      return [
        '# AegisShield Infostealer Test Vector',
        'import os',
        'print("Testing Infostealer exfiltration detection")',
        `chrome_data = "${target}"`,
        `webhook = "${hook}"`,
        '',
      ].join('\n');
    },
  },
];

/**
 * Creates a downloadable File or Blob from a test vector
 */
export function createTestFile(vector: TestVector): File {
  const payload = vector.buildContent();
  const blob = typeof payload === 'string'
    ? new Blob([payload], { type: 'text/plain' })
    : new Blob([payload as BlobPart], { type: 'application/octet-stream' });

  return new File([blob], vector.fileName, { type: blob.type, lastModified: Date.now() });
}
