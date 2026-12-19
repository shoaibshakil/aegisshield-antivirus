# AegisShield Antivirus — Windows Edition (`v2.7.0-beta.1` Beta)

> **⚠️ BETA SOFTWARE — STILL IN ACTIVE TESTING**
> AegisShield is currently in **public Beta**. Core offline PE/heuristic inspection, real-time file/USB shields, and Defender coexistence are functional and tested, while hardware edge cases and Windows configurations continue to be refined. Always keep backups of critical work before testing quarantine/remediation actions, and report false positives via [GitHub Issues](.github/ISSUE_TEMPLATE/bug_report.md).

---

## Visual Preview (Obsidian 3D Spatial Command UI)

| Command Scanner & Health Posture | Core Shields, ClickFix & Defender Dual-Guard |
|---|---|
| ![AegisShield Command Scanner](docs/screenshots/scanner-dashboard.png) | ![AegisShield Core Shields](docs/screenshots/core-shields.png) |

| Network Guard & Bandwidth Hog Inspector | System Policy & Hardening Advisor |
|---|---|
| ![AegisShield Network Guard](docs/screenshots/network-guard.png) | ![AegisShield System Advisor](docs/screenshots/system-advisor.png) |

| Win Persistence One-Click Cleaner | In-App Smart Updater & Engine Settings |
|---|---|
| ![AegisShield Win Persistence Cleaner](docs/screenshots/win-persistence.png) | ![AegisShield Smart Updater Settings](docs/screenshots/smart-updater-settings.png) |

Showcase Web Page (for GitHub Pages): open [`docs/index.html`](docs/index.html) or enable **GitHub Pages → Source: `main` / `/docs`** in your repository Settings.

---

## Smart Windows Installer (`Beta Setup Wizard`)

AegisShield includes a smart Windows NSIS Setup Installer built with `npm run build:installer`:
- **Custom Install Directory**: Choose any drive or folder during setup (`D:\Apps\AegisShield`, `%LOCALAPPDATA%\Programs\...`, etc.).
- **Optional Home Screen Shortcut & Startup Toggle**: Choose during install whether to create a Desktop (Home Screen) icon and whether to launch quietly on Windows startup.
- **Smart In-Place Updates**: When you download and run a newer beta setup (`AegisShield-Setup-<version>.exe`), the installer automatically reads your saved `InstallLocation` from the Windows Registry, updates **that exact same directory**, and keeps your `data/` folder (Quarantine Vault, exclusions, settings) intact.

### Unsigned Beta Binary Note (Windows SmartScreen & Defender)
- Public GitHub beta releases are currently unsigned, so Windows SmartScreen may show *"Windows protected your PC"* on first launch (**More info → Run anyway**).
- Run [`Trust-With-Defender.bat`](Trust-With-Defender.bat) once as Administrator so Microsoft Defender works in **Dual-Guard Coexistence Mode** with AegisShield without flagging quarantine or decoy files.

---

## How to Use AegisShield — Feature Guide

### 1. Command Scanner & 7-Day Auto-Scan
- **Scan System**: Inspects Windows persistence vectors (Startup, `AppData`, `Temp`, `Downloads`, `Desktop`, `Documents`, `Users\Public`) and logical drives.
- **Scan Folder / Scan Files / Drag & Drop**: Inspect any specific path with PE header parsing, Shannon entropy analysis, Win32 API call checks, magic-byte masquerade checks (catches `MZ` PE executables disguised as `.jpg`/`.pdf`/`.txt`), padded-binary inspection (>50 MB executables), and `^`/`` ` `` script deobfuscation.
- **Auto-Scan**: Configure daily/weekly/custom interval sweeps and folder exclusions (`ScanDashboard → Auto-Scan`). Active schedules display directly on the main dashboard card.

### 2. Core Shields, Process Watchdog & Bidirectional USB/Phone Shield (100% Offline)
- **Active Ransomware Process Killer & ClickFix Clipboard Shield**: Automatically terminates untrusted Temp/Downloads/AppData writers when ransomware canaries or encryption bursts fire, and neutralizes `Win+R` PowerShell/MSHTA ClickFix lures or rapid crypto address swap clippers directly on the Windows clipboard offline.
- **Win Persistence One-Click Cleaner**: Inspects Registry Run/RunOnce keys, active non-Microsoft Scheduled Tasks, and WMI `CommandLineEventConsumer` backdoors with one-click Disable/Remove remediation.
- **In-App Smart Updater**: Checks official GitHub Releases in **Settings**, verifies installer SHA-256 checksums, and upgrades straight into your remembered custom install directory.
- **Real-Time File & Ransomware Shield**: Recursively monitors `Downloads`, `Desktop`, `Documents`, and `%TEMP%` with `mtime+size` caching for low SSD/NVMe wear and `0%` spam. Automatically ignores verified IDE/updater binaries (like `Antigravity` and VS Code) via canonical path checks while blocking spoofed filenames.
- **Bidirectional USB & Mobile Phone Shield**:
  - **Phone / USB → PC**: Auto-scans newly plugged USB storage drives for `autorun.inf` worms, `.lnk` droppers, and malicious scripts completely offline, and warns on composite Keyboard+Storage **BadUSB** hardware spoofing.
  - **PC → Phone / USB**: Disables Windows AutoRun (`NoDriveTypeAutoRun`) and attaches live drive watchers to connected removable drives/phone SD storage so PC malware cannot copy worms onto your phone or flash drive.
- **Live Running Process Watchdog**: Verifies cryptographic **Authenticode digital signatures** on binaries running from `Temp`, `AppData\Roaming`, or `Users\Public` so unsigned malware cannot spoof Microsoft/Google `Company` metadata, while locking critical OS processes (`svchost`, `MsMpEng`, `csrss`, `lsass`, `explorer`, `AegisShield`) with a `Protected` badge.

### 3. Web & DNS Shield (Background + Manual Verification)
- **Passive Background DNS Verifier**: Inspects newly resolved domains from Windows' in-RAM DNS client cache (`Get-DnsClientCache`) every `60s` with **zero browser SQLite or SSD history reads**, catching typosquatting, Punycode/IDN homographs, `@` authority spoofs, ephemeral phishing tunnels, and raw IP droppers.
- **Zero-Extension Hosts Sinkhole**: Blocks verified phishing/C2 domains system-wide across Chrome, Edge, Firefox, Brave, and desktop apps via `127.0.0.1` loopback warnings.

### 4. Local Network Guard & Slowdown Hog Inspector
- **What Is Slowing Down Your Network?**: Displays live Download/Upload `KB/s`, router gateway IP & ping latency (`ms`), active TCP socket counts, and top bandwidth/connection-hogging local processes.
- **New Device Alerts & One-Click IP Blocking**: Highlights unrecognized/new LAN hosts with vendor OUI lookup and lets you **Trust**, **Inspect with AI**, or **Block IP** directly in Windows Defender Firewall.

### 5. Speedup, RAM Optimizer & SSD/NVMe Wear Protection
- **Autonomous RAM Guard & Safe Auto-Clean**: Trims excess working sets only when needed (without invoking `csc.exe` every tick) and safely removes aged (`>60 min`) `%TEMP%` junk without touching active installers or IDEs.
- **Wear-Aware Shredder**: Automatically detects drive media (`SSD`/`NVMe` vs `HDD`) and uses zero-amplification truncate/TRIM cleanup on flash storage, reserving 3-pass DoD overwrites for mechanical HDDs.

### 6. Safe AI Key Storage & Sharing Safety
- **Offline-First**: All PE inspection, YARA-like heuristic rules, offline AI binary classification, USB/Phone guard, Network Guard, and Web URL evaluation work **100% offline**.
- **Optional Gemini Cloud Verification**: Add your API key under **Engine Settings**. Keys are encrypted per-machine via **AES-256-GCM** inside the Windows Registry (`HKCU\Software\AegisShield\Credentials`) and are never written to `data/config.json`.

---

## Build & Run From Source

### Prerequisites
- Windows 10 / 11 (x64)
- Node.js 20+ and npm

### Commands
```powershell
# Install dependencies
npm install

# Run development server + Vite UI (http://127.0.0.1:3000)
npm run dev

# Launch native Electron desktop app in dev mode
npm run desktop

# Type-check TypeScript
npm run lint

# Build standalone portable folder (release/AegisShield-Win64/AegisShield.exe)
npm run build:exe

# Build Smart Windows Setup Installer Wizard (release/AegisShield-Setup-2.7.0-beta.1.exe)
npm run build:installer
```

---

## License
Distributed under the [MIT License](LICENSE).
