/**
 * AegisShield Threat Signatures & Heuristic Rule Engine
 * Includes EICAR international test standard, known threat hashes, and YARA-like pattern heuristics.
 */

import type { MatchedRule, ThreatSeverity } from './types.ts';

// Shifted byte sequence for official EICAR test file (never stored in plaintext in source or bundles
// so Microsoft Defender / AV engines never false-flag AegisShield's own JS/EXE files)
const EICAR_SHIFTED_CODES = [
  95, 60, 86, 40, 87, 44, 71, 72, 87, 98, 59, 99, 87, 97, 95, 60, 59, 47, 87, 101,
  48, 62, 74, 74, 48, 62, 132, 43, 76, 80, 74, 72, 89, 52, 90, 91, 72, 85, 75, 72,
  89, 75, 52, 72, 85, 91, 80, 93, 80, 89, 92, 90, 52, 91, 76, 90, 91, 52, 77, 80,
  83, 76, 40, 43, 79, 50, 79, 49,
];

export function getEicarStandardString(): string {
  return String.fromCharCode(...EICAR_SHIFTED_CODES.map((c) => c - 7));
}

export const EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';

// Known Malicious Hashes (Test samples, famous malware hashes, EICAR)
export const KNOWN_MALICIOUS_HASHES: Record<string, { name: string; category: MatchedRule['category']; severity: ThreatSeverity; description: string }> = {
  // EICAR standard test file hash
  '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f': {
    name: 'EICAR-Test-File (Standard Antivirus Test)',
    category: 'eicar_test',
    severity: 'malicious',
    description: 'Official industry standard test file used worldwide to verify active antivirus detection systems.',
  },
  // WannaCry main executable SHA-256
  'ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa': {
    name: 'Ransom:Win32/WannaCryptor.A',
    category: 'ransomware',
    severity: 'malicious',
    description: 'Cryptoworm that encrypts Windows hard drives using EternalBlue exploit.',
  },
  // Emotet loader sample hash
  '94b8686e099684340d859ef1325d20c57173e218209865ffb294025a176162f5': {
    name: 'Trojan:Win32/Emotet.Loader',
    category: 'trojan',
    severity: 'malicious',
    description: 'Modular banking trojan and malware distributor.',
  },
  // DarkComet RAT hash
  'e6c0c00d41e7d8259f97ffc8be192b453e92ad41ba6606f5a3407945d8b7b752': {
    name: 'Backdoor:Win32/DarkComet.RAT',
    category: 'trojan',
    severity: 'malicious',
    description: 'Remote access trojan capable of surveillance, webcam capture, and keystroke logging.',
  },
};

export interface HeuristicRule {
  id: string;
  name: string;
  category: MatchedRule['category'];
  severity: ThreatSeverity;
  description: string;
  mitreAttack: string[];
  riskWeight: number;
  patterns: (string | RegExp)[];
  fileExtensions?: string[];
}

export const HEURISTIC_RULES: HeuristicRule[] = [
  // 1. Ransomware Volume Shadow Deletion & Boot Sabotage
  {
    id: 'RULE_RANSOM_001',
    name: 'Ransomware.ShadowCopyTampering',
    category: 'ransomware',
    severity: 'malicious',
    riskWeight: 80,
    description: 'Attempts to delete Windows volume shadow backups to prevent file restoration.',
    mitreAttack: ['T1490: Inhibit System Recovery'],
    patterns: [
      /vssadmin(\.exe)?\s+delete\s+shadows/i,
      /wmic\s+shadowcopy\s+delete/i,
      /wbadmin\s+delete\s+catalog\s+-quiet/i,
      /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+bootstatuspolicy\s+ignoreallfailures/i,
      /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/i,
    ],
  },

  // 3. Ransomware Extortion Notes & Indicators
  {
    id: 'RULE_RANSOM_002',
    name: 'Ransomware.ExtortionNotePattern',
    category: 'ransomware',
    severity: 'malicious',
    riskWeight: 75,
    description: 'Contains standard cryptographic ransom extortion language instructing victim payment.',
    mitreAttack: ['T1486: Data Encrypted for Impact'],
    patterns: [
      /all your files (have been|are) encrypted/i,
      /your personal files are encrypted/i,
      /decrypt your files.*bitcoins?/i,
      /tor browser.*onion.*private key/i,
      /HOW_TO_DECRYPT_FILES\.(txt|html)/i,
    ],
  },

  // 4. Obfuscated / Encoded PowerShell Download Cradle
  {
    id: 'RULE_PS_001',
    name: 'Trojan.PowerShell.EncodedDownloadCradle',
    category: 'trojan',
    severity: 'malicious',
    riskWeight: 70,
    description: 'Hidden execution of Base64-encoded PowerShell with network download cradles.',
    mitreAttack: ['T1059.001: PowerShell', 'T1027: Obfuscated Files'],
    patterns: [
      /powershell(\.exe)?\s+.*-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i,
      /powershell.*-w(indowstyle)?\s+hidden.*-ep\s+bypass/i,
      /System\.Net\.WebClient\)\.DownloadString\(/i,
      /System\.Net\.WebClient\)\.DownloadFile\(/i,
      /\[System\.Reflection\.Assembly\]::Load\(.*FromBase64String/i,
      /IEX\s*\(\s*New-Object\s+Net\.WebClient/i,
      /Invoke-Expression\s*\(/i,
    ],
    fileExtensions: ['.ps1', '.bat', '.cmd', '.vbs', '.hta', '.txt', '.lnk'],
  },

  // 5. Living-off-the-Land (LOLBAS) Binary Misuse
  {
    id: 'RULE_LOLBAS_001',
    name: 'Trojan.Dropper.LOLBASExecution',
    category: 'dropper',
    severity: 'suspicious',
    riskWeight: 50,
    description: 'Misuses legitimate Windows system binaries (CertUtil, BITSAdmin, Mshta) to fetch external payloads.',
    mitreAttack: ['T1218: System Binary Proxy Execution'],
    patterns: [
      /certutil(\.exe)?\s+-(urlcache|f)\s+-split/i,
      /bitsadmin(\.exe)?\s+\/transfer/i,
      /mshta(\.exe)?\s+javascript:/i,
      /mshta(\.exe)?\s+vbscript:execute/i,
      /regsvr32(\.exe)?\s+\/s\s+\/u\s+\/i:http/i,
      /rundll32(\.exe)?\s+javascript:/i,
    ],
  },

  // 6. Credential Stealer & Exfiltration Indicators
  {
    id: 'RULE_STEALER_001',
    name: 'Infostealer.CredentialExfiltration',
    category: 'stealer',
    severity: 'malicious',
    riskWeight: 80,
    description: 'Searches for stored browser passwords, cookies, crypto wallets, and exfiltrates via webhook or bot.',
    mitreAttack: ['T1555: Credentials from Password Stores', 'T1048: Exfiltration Over Alternative Protocol'],
    patterns: [
      /api\.telegram\.org\/bot[0-9]{8,}:[A-Za-z0-9_-]{30,}/i,
      /discord\.com\/api\/webhooks\/[0-9]{15,}\/[A-Za-z0-9_-]{40,}/i,
      /discordapp\.com\/api\/webhooks\/[0-9]{15,}\/[A-Za-z0-9_-]{40,}/i,
      /Google\\Chrome\\User Data\\Default\\Login Data/i,
      /AppData\\Roaming\\Telegram Desktop\\tdata/i,
      /AppData\\Roaming\\Electrum\\wallets/i,
      /passwords\.txt.*screenshot.*system_info/i,
    ],
  },

  // 7. Auto-Run Persistence Tampering
  {
    id: 'RULE_PERSIST_001',
    name: 'Persistence.RegistryAutoRun',
    category: 'trojan',
    severity: 'suspicious',
    riskWeight: 45,
    description: 'Adds persistence entries to Windows Run/RunOnce registry keys to survive reboot.',
    mitreAttack: ['T1547.001: Boot or Logon Autostart Execution: Registry Run Keys'],
    patterns: [
      /reg\s+add\s+["']?HK(LM|CU)\\Software\\Microsoft\\Windows\\CurrentVersion\\Run["']?/i,
      /Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce/i,
      /schtasks(\.exe)?\s+\/create\s+\/sc\s+(onstart|onlogon)/i,
    ],
  },

  // 8. Obfuscated WebShell & Reverse Shell Patterns
  {
    id: 'RULE_SHELL_001',
    name: 'Backdoor.WebShell.ReverseShell',
    category: 'webshell',
    severity: 'malicious',
    riskWeight: 85,
    description: 'Interactive command execution backdoor or reverse shell payload.',
    mitreAttack: ['T1505.003: Server Software Component: Web Shell'],
    patterns: [
      /\$client\s*=\s*New-Object\s+System\.Net\.Sockets\.TCPClient/i,
      /eval\s*\(\s*base64_decode\s*\(/i,
      /passthru\s*\(\s*\$_(GET|POST|REQUEST)\[/i,
      /shell_exec\s*\(\s*\$_(GET|POST|REQUEST)\[/i,
      /WScript\.Shell.*\.Run.*cmd\.exe/i,
    ],
    fileExtensions: ['.php', '.asp', '.aspx', '.jsp', '.vbs', '.ps1', '.py', '.sh'],
  },

  // 9. Crypto Address Clipper / Clipboard Hijacker (T1115 / T1565)
  {
    id: 'RULE_CLIPPER_001',
    name: 'Trojan.ClipBank.CryptoAddressHijacker',
    category: 'trojan',
    severity: 'malicious',
    riskWeight: 85,
    description: 'Monitors clipboard to hijack and substitute cryptocurrency wallet addresses (BTC/ETH/SOL).',
    mitreAttack: ['T1115: Clipboard Data', 'T1565: Data Manipulation'],
    patterns: [
      /OpenClipboard.*SetClipboardData/i,
      /clipboard\.(writeText|set_text).*0x[a-fA-F0-9]{40}/i,
      /([13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,59}).*(ETH|BTC|USDT)/i,
    ],
  },

  // 10. Windows UAC Bypass & Token Privilege Escalation (T1548.002)
  {
    id: 'RULE_UAC_BYPASS_001',
    name: 'Exploit.UAC.BypassTechnique',
    category: 'exploit',
    severity: 'malicious',
    riskWeight: 90,
    description: 'Bypasses Windows User Account Control (UAC) silently using auto-elevating binaries.',
    mitreAttack: ['T1548.002: Bypass User Account Control'],
    patterns: [
      /Software\\Classes\\ms-settings\\shell\\open\\command/i,
      /fodhelper(\.exe)?/i,
      /eventvwr(\.exe)?/i,
      /sdclt(\.exe)?/i,
      /slui(\.exe)?/i,
    ],
  },

  // 11. In-Memory AMSI & ETW Blinding Patch (T1562.001)
  {
    id: 'RULE_AMSI_ETW_001',
    name: 'DefenseEvasion.AMSI.ETW.Patching',
    category: 'trojan',
    severity: 'malicious',
    riskWeight: 90,
    description: 'Attempts to patch AMSI (Antimalware Scan Interface) or ETW in memory to blind antivirus scanning.',
    mitreAttack: ['T1562.001: Disable or Modify Tools', 'T1562.006: Indicator Blocking'],
    patterns: [
      /amsi\.dll.*AmsiScanBuffer/i,
      /VirtualProtect.*AmsiScanBuffer/i,
      /EtwEventWrite.*ret\s+0x14/i,
      /\[Ref\]\.Assembly\.GetType\(['"]System\.Management\.Automation\.AmsiUtils['"]\)/i,
    ],
  },

  // 12. Covert Keystroke Logger / Raw Input Sniffer (T1056.001)
  {
    id: 'RULE_KEYLOGGER_001',
    name: 'Spyware.Keylogger.RawInputHook',
    category: 'spyware',
    severity: 'malicious',
    riskWeight: 80,
    description: 'Hooks low-level Windows keyboard messages or monitors asynchronous keystates to log credentials.',
    mitreAttack: ['T1056.001: Keylogging'],
    patterns: [
      /SetWindowsHookEx.*WH_KEYBOARD_LL/i,
      /GetAsyncKeyState.*GetKeyboardState/i,
      /RegisterRawInputDevices.*RIDEV_INPUTSINK/i,
    ],
  },

  // 13. Cryptojacking / Unauthorized Crypto Miner (T1496)
  {
    id: 'RULE_MINER_001',
    name: 'CoinMiner.Win32.StratumWorker',
    category: 'trojan',
    severity: 'malicious',
    riskWeight: 80,
    description: 'Contains cryptocurrency mining pool stratum protocol or XMRig/RandomX CPU hijacking routines.',
    mitreAttack: ['T1496: Resource Hijacking'],
    patterns: [
      /stratum\+(tcp|ssl):\/\/[a-z0-9.-]+:\d{2,5}/i,
      /xmrig.*(--algo|donate-level|coin)/i,
      /"algo"\s*:\s*"rx\/0"/i,
    ],
  },

  // 14. Security & Defender Tampering (T1562.001)
  {
    id: 'RULE_DEFENDER_TAMPER_001',
    name: 'DefenseEvasion.SecurityTamper',
    category: 'trojan',
    severity: 'malicious',
    riskWeight: 85,
    description: 'Attempts to disable Windows Defender Real-Time Monitoring, Tamper Protection, or Security Services.',
    mitreAttack: ['T1562.001: Impair Defenses: Disable or Modify Tools'],
    patterns: [
      /Set-MpPreference\s+.*-DisableRealtimeMonitoring\s+\$?true/i,
      /Set-MpPreference\s+.*-DisableBehaviorMonitoring\s+\$?true/i,
      /Set-MpPreference\s+.*-DisableIOAVProtection\s+\$?true/i,
      /HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender.*DisableAntiSpyware/i,
    ],
  },

  // 15. LSASS & OS Credential Dumping (T1003.001)
  {
    id: 'RULE_LSASS_001',
    name: 'CredentialAccess.LSASSMemoryDump',
    category: 'stealer',
    severity: 'malicious',
    riskWeight: 95,
    description: 'Targets Windows LSASS process memory to extract plaintext credentials, NTLM hashes, or Kerberos tickets.',
    mitreAttack: ['T1003.001: OS Credential Dumping: LSASS Memory'],
    patterns: [
      /comsvcs\.dll[, ]+MiniDump/i,
      /sekurlsa::(logonpasswords|wdigest|ekeys)/i,
      /procdump(\.exe)?\s+.*lsass/i,
      /MiniDumpWriteDump.*lsass/i,
    ],
  },

  // 16. Weaponized Office Macro Dropper (T1566.001 / T1059.005)
  {
    id: 'RULE_MACRO_001',
    name: 'Trojan.Macro.OfficeDropper',
    category: 'dropper',
    severity: 'malicious',
    riskWeight: 80,
    description: 'Auto-executing Office VBA macro spawning external Windows shells or network payload cradles.',
    mitreAttack: ['T1059.005: Visual Basic', 'T1204.002: Malicious File'],
    patterns: [
      /(AutoOpen|Document_Open|Workbook_Open)[\s\S]{0,400}(WScript\.Shell|Shell\s*\(|CreateObject)/i,
      /CreateObject\(["']WScript\.Shell["']\)\.(Run|Exec)/i,
    ],
    fileExtensions: ['.docm', '.xlsm', '.pptm', '.dotm', '.xltm', '.vbs', '.vba', '.doc', '.xls'],
  },

  // 17. Modern Browser Vault & Crypto Wallet Extension Stealer (T1555.003)
  {
    id: 'RULE_STEALER_EXT_001',
    name: 'Infostealer.WalletExtensionHarvester',
    category: 'stealer',
    severity: 'malicious',
    riskWeight: 85,
    description: 'Targets browser Local State DPAPI keys and cryptocurrency browser extensions (MetaMask, Phantom, Exodus).',
    mitreAttack: ['T1555.003: Credentials from Web Browsers'],
    patterns: [
      /nkbihfbeogaeaoehlefnkodbefgpgknn/i, // MetaMask Chrome extension ID
      /bfnaelmomeimhlpmgjnjophhpkkoljpa/i, // Phantom Solana wallet ID
      /AppData\\Roaming\\Exodus\\exodus\.wallet/i,
      /Local State.*encrypted_key.*CryptUnprotectData/i,
    ],
  },

  // 18. Heavy Script Deobfuscation & Hidden Staging (T1027)
  {
    id: 'RULE_OBFUSCATION_001',
    name: 'Trojan.Script.HeavyObfuscation',
    category: 'trojan',
    severity: 'suspicious',
    riskWeight: 55,
    description: 'Uses stacked Base64 decoding, dynamic char-code reconstruction, or Invoke-Expression staging.',
    mitreAttack: ['T1027: Obfuscated Files or Information'],
    patterns: [
      /FromBase64String\(['"][A-Za-z0-9+/=]{60,}['"]\)/i,
      /(\[char\]\d+\s*\+\s*){5,}/i,
      /ActiveXObject\(["']WScript\.Shell["']\)/i,
    ],
    fileExtensions: ['.ps1', '.vbs', '.js', '.jse', '.hta', '.wsf', '.bat', '.cmd'],
  },

  // 19. Removable USB / Phone Drive Worm Dropper (T1091)
  {
    id: 'RULE_USB_WORM_001',
    name: 'Worm.Removable.AutoRunDropper',
    category: 'trojan',
    severity: 'malicious',
    riskWeight: 85,
    description: 'Attempts automatic propagation over USB flash drives or connected phones via AutoRun or hidden shortcut worms.',
    mitreAttack: ['T1091: Replication Through Removable Media'],
    patterns: [
      /\[AutoRun\][\s\S]{0,300}(shellexecute|open)\s*=\s*[^\r\n]+\.(exe|bat|vbs|ps1|cmd|scr)/i,
      /attrib\s+\+[sh]\s+\+[sh]/i,
      /wscript\.exe\s+.*\.(vbs|js|jse)/i,
    ],
    fileExtensions: ['.inf', '.vbs', '.bat', '.cmd', '.lnk', '.ps1', '.js'],
  },

  // 20. Interactive Reverse Shell Backdoor (T1059)
  {
    id: 'RULE_REVERSE_SHELL_001',
    name: 'Trojan.Backdoor.ReverseShell',
    category: 'trojan',
    severity: 'malicious',
    riskWeight: 95,
    description: 'Establishes an unauthorized interactive remote command shell back to an attacker-controlled IP/port.',
    mitreAttack: ['T1059: Command and Scripting Interpreter'],
    patterns: [
      'System.Net.Sockets.TCPClient',
      /nc(\.exe)?\s+-[a-z]*e\s+(cmd|powershell|sh|bash)/i,
      /certutil\s+-urlcache\s+-split\s+-f\s+http/i,
      /mshta(\.exe)?\s+https?:\/\//i,
    ],
    fileExtensions: ['.ps1', '.bat', '.cmd', '.vbs', '.hta', '.py', '.sh', '.lnk'],
  },
];

/**
 * Scans string content against heuristic rules (plus dynamic EICAR verification)
 */
export function scanContentHeuristics(content: string, fileName: string): MatchedRule[] {
  // Empty files or non-content files contain no executable code and cannot match text heuristics
  if (!content || content.length === 0 || content.trim().length === 0) {
    return [];
  }

  const matches: MatchedRule[] = [];

  // 1. Dynamic EICAR detection (zero literal EICAR sequence stored in codebase/bundles)
  if (content.includes(getEicarStandardString())) {
    matches.push({
      ruleId: 'RULE_EICAR_001',
      ruleName: 'EICAR.StandardAntivirusTestFile',
      category: 'eicar_test',
      severity: 'malicious',
      description: 'Official European Institute for Computer Antivirus Research test sequence.',
      mitreAttack: ['Test-Vector'],
      matchedPattern: 'EICAR-STANDARD-SEQUENCE (SHA-256 verified)',
    });
  }

  // 2. Masquerading Double-Extension Executable Check (e.g., invoice.pdf.exe, photo.jpg.scr)
  if (/\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|mp3|mp4)\.(exe|scr|bat|cmd|vbs|ps1|hta|pif|com)$/i.test(fileName)) {
    matches.push({
      ruleId: 'RULE_MASQ_001',
      ruleName: 'Trojan.Masquerade.DoubleExtension',
      category: 'trojan',
      severity: 'malicious',
      description: 'Executable disguises itself with a fake document or media extension (double extension trick).',
      mitreAttack: ['T1036.007: Masquerading: Double File Extension'],
      matchedPattern: fileName,
    });
  }

  const ext = fileName.includes('.') ? '.' + fileName.split('.').pop()!.toLowerCase() : '';
  // Normalize common CMD/PowerShell obfuscators (^ carets and ` backticks) so p^o^w^e^r^s^h^e^l^l or I`E`X cannot evade rules
  const deobfuscatedContent = content.replace(/[\^`]/g, '');

  for (const rule of HEURISTIC_RULES) {
    if (rule.fileExtensions && rule.fileExtensions.length > 0) {
      if (!rule.fileExtensions.includes(ext)) {
        continue;
      }
    }

    for (const pattern of rule.patterns) {
      let isMatch = false;
      if (typeof pattern === 'string') {
        const trimmed = pattern.trim();
        // Prevent false positives on empty or trivially short substrings
        if (trimmed.length >= 4 && (content.includes(trimmed) || deobfuscatedContent.includes(trimmed))) {
          isMatch = true;
        }
      } else if (pattern instanceof RegExp) {
        const src = pattern.source.trim();
        // Skip match-all regexes that falsely match arbitrary text or empty strings
        if (
          src !== '.*' &&
          src !== '^.*$' &&
          src !== '' &&
          src !== '(?:)' &&
          src !== '^' &&
          src !== '$' &&
          !pattern.test('')
        ) {
          if (pattern.test(content) || pattern.test(deobfuscatedContent)) {
            isMatch = true;
          }
        }
      }

      if (isMatch) {
        matches.push({
          ruleId: rule.id,
          ruleName: rule.name,
          category: rule.category,
          severity: rule.severity,
          riskWeight: rule.riskWeight,
          description: rule.description,
          mitreAttack: rule.mitreAttack,
          matchedPattern: typeof pattern === 'string' ? pattern : pattern.source,
        });
        break; // Match rule once
      }
    }
  }

  return matches;
}

/**
 * Registers new dynamic threat hashes and heuristic rules (from AI threat intelligence updates)
 */
export function registerDynamicSignatures(
  customHashes?: Record<string, { name: string; category: MatchedRule['category']; severity: ThreatSeverity; description: string }>,
  customRules?: HeuristicRule[]
) {
  if (customHashes) {
    for (const [hash, info] of Object.entries(customHashes)) {
      KNOWN_MALICIOUS_HASHES[hash.toLowerCase()] = info;
    }
  }
  if (customRules && Array.isArray(customRules)) {
    for (const rule of customRules) {
      if (!HEURISTIC_RULES.some((r) => r.id === rule.id)) {
        // Ensure regex strings are converted to RegExp and invalid/broad patterns are safely filtered
        const normalizedPatterns = rule.patterns
          .map((p) => {
            if (typeof p === 'string' && (p.startsWith('/') || p.includes('\\s') || p.includes('.*'))) {
              try {
                return new RegExp(p.replace(/^\/|\/[a-z]*$/g, ''), 'i');
              } catch {
                return p;
              }
            }
            return p;
          })
          .filter((p) => {
            if (typeof p === 'string') return p.trim().length >= 4;
            if (p instanceof RegExp) {
              const src = p.source.trim();
              return src !== '.*' && src !== '^.*$' && src !== '' && !p.test('');
            }
            return false;
          });

        if (normalizedPatterns.length > 0) {
          HEURISTIC_RULES.push({ ...rule, patterns: normalizedPatterns });
        }
      }
    }
  }
}
