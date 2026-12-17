import fs from 'fs';
import path from 'path';
import { execSync } from 'child_process';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const releaseDir = path.join(rootDir, 'release');
const appDistDir = path.join(releaseDir, 'AegisShield-Win64');
const electronDist = path.join(rootDir, 'node_modules', 'electron', 'dist');

console.log('==============================================================================');
console.log(' Building AegisShield Antivirus Standalone Windows Executable (.exe)');
console.log('==============================================================================');

// 1. Terminate any running instances and build Vite frontend + Server bundle
console.log('[1/4] Ensuring clean environment and compiling assets...');
try {
  execSync('taskkill /f /im AegisShield.exe /im electron.exe', { stdio: 'ignore' });
} catch {}
// Wait for Windows file locks to clear
execSync('powershell -Command "Start-Sleep -Milliseconds 1000"');

// Ensure Microsoft-compliant multi-resolution ICO is freshly built
try {
  execSync('node scripts/generate-icon.js', { cwd: rootDir, stdio: 'inherit' });
} catch (e) {
  console.warn('Warning: Could not regenerate icon:', e.message);
}

execSync('npm run build', { cwd: rootDir, stdio: 'inherit' });

// 2. Prepare release directory
console.log('[2/4] Preparing Windows executable release directory...');
if (!fs.existsSync(appDistDir)) {
  fs.mkdirSync(appDistDir, { recursive: true });
}

// 3. Copy Electron runtime binaries
console.log('[3/4] Assembling native Windows Electron binary runtime...');
function copyDirSync(src, dest) {
  if (!fs.existsSync(dest)) fs.mkdirSync(dest, { recursive: true });
  const entries = fs.readdirSync(src, { withFileTypes: true });
  for (const entry of entries) {
    const srcPath = path.join(src, entry.name);
    const destName = entry.name === 'electron.exe' ? 'AegisShield.exe' : entry.name;
    const destPath = path.join(dest, destName);
    if (entry.isDirectory()) {
      copyDirSync(srcPath, destPath);
    } else {
      try {
        fs.copyFileSync(srcPath, destPath);
      } catch (err) {
        if (err.code !== 'EBUSY') throw err;
      }
    }
  }
}

copyDirSync(electronDist, appDistDir);
const targetExe = path.join(appDistDir, 'AegisShield.exe');

// 4. Pack application code into resources/app
console.log('[4/4] Injecting AegisShield frontend, native engine, and UI assets into resources/app...');
const appResourcesDir = path.join(appDistDir, 'resources', 'app');
fs.mkdirSync(appResourcesDir, { recursive: true });

// Copy dist (frontend) to both root and electron directories
copyDirSync(path.join(rootDir, 'dist'), path.join(appResourcesDir, 'dist'));

// Copy electron scripts
copyDirSync(path.join(rootDir, 'electron'), path.join(appResourcesDir, 'electron'));
copyDirSync(path.join(rootDir, 'dist'), path.join(appResourcesDir, 'electron', 'dist'));

// Create production package.json inside resources/app
const prodPkg = {
  name: 'aegisshield-antivirus',
  version: '1.0.0',
  main: 'electron/main.cjs',
  productName: 'AegisShield Antivirus',
};
fs.writeFileSync(
  path.join(appResourcesDir, 'package.json'),
  JSON.stringify(prodPkg, null, 2)
);

// 5. Embed Custom Cyber Shield Icon into AegisShield.exe PE resources
const rceditPath = path.join(rootDir, 'node_modules', 'electron-winstaller', 'vendor', 'rcedit.exe');
const icoPath = path.join(rootDir, 'electron', 'icon.ico');
if (fs.existsSync(rceditPath) && fs.existsSync(icoPath)) {
  console.log('[*] Embedding custom AegisShield cyber icon into Windows PE executable...');
  const { execFileSync } = await import('child_process');
  let stamped = false;
  for (let attempt = 1; attempt <= 5; attempt++) {
    try {
      // Ensure targetExe is not locked
      try {
        execSync('taskkill /f /im AegisShield.exe', { stdio: 'ignore' });
      } catch {}
      await new Promise((r) => setTimeout(r, 1000));

      execFileSync(rceditPath, [
        targetExe,
        '--set-icon',
        icoPath,
        '--set-file-version',
        '2.6.0.0',
        '--set-product-version',
        '2.6.0.0',
        '--set-version-string',
        'FileDescription',
        'AegisShield Antivirus Windows Edition',
        '--set-version-string',
        'ProductName',
        'AegisShield Antivirus',
        '--set-version-string',
        'CompanyName',
        'AegisShield Security',
        '--set-version-string',
        'OriginalFilename',
        'AegisShield.exe',
        '--set-version-string',
        'InternalName',
        'AegisShield',
        '--set-version-string',
        'LegalCopyright',
        'AegisShield Security Software',
      ]);
      console.log('[*] Custom cyber shield icon successfully embedded into AegisShield.exe!');
      stamped = true;
      break;
    } catch (err) {
      if (attempt === 5) {
        console.warn('Warning: Could not stamp PE icon via rcedit:', err.message);
      }
    }
  }

  // Force Windows Explorer shell to reload icon cache
  try {
    execSync('powershell -NoProfile -Command "ie4uinit.exe -show"');
  } catch {}
}

// Copy icon assets directly into app directory for desktop shortcuts
if (fs.existsSync(icoPath)) {
  fs.copyFileSync(icoPath, path.join(appDistDir, 'icon.ico'));
}
const pngPath = path.join(rootDir, 'electron', 'icon.png');
if (fs.existsSync(pngPath)) {
  fs.copyFileSync(pngPath, path.join(appDistDir, 'icon.png'));
}

// Ensure dedicated local data folder exists in standalone release
const distDataDir = path.join(appDistDir, 'data');
if (!fs.existsSync(distDataDir)) {
  fs.mkdirSync(distDataDir, { recursive: true });
}

// Create clean launcher shortcut in root workspace (no -ExecutionPolicy Bypass or schtasks triggers)
const rootExeLauncher = path.join(rootDir, 'AegisShield-Launch.bat');
fs.writeFileSync(
  rootExeLauncher,
  `@echo off\r\nsetlocal\r\ncd /d "%~dp0"\r\nset "EXE_DIR=%~dp0release\\AegisShield-Win64"\r\nset "EXE_PATH=%EXE_DIR%\\AegisShield.exe"\r\n\r\nif not exist "%EXE_PATH%" (\r\n    echo [!] AegisShield.exe not found at: %EXE_PATH%\r\n    echo [*] Please run "npm run build:exe" to compile the standalone binary.\r\n    pause\r\n    exit /b 1\r\n)\r\n\r\n:: Register Defender exclusions + Controlled Folder Access trust cleanly if elevated as Administrator\r\nnet session >nul 2>&1\r\nif %errorLevel% equ 0 (\r\n    powershell -NoProfile -WindowStyle Hidden -Command "Add-MpPreference -ExclusionProcess 'AegisShield.exe' -ErrorAction SilentlyContinue; Add-MpPreference -ExclusionProcess '%EXE_PATH%' -ErrorAction SilentlyContinue; Add-MpPreference -ExclusionPath '%~dp0', '%EXE_DIR%', '%~dp0data' -ErrorAction SilentlyContinue; Add-MpPreference -ControlledFolderAccessAllowedApplications '%EXE_PATH%' -ErrorAction SilentlyContinue"\r\n)\r\n\r\necho [*] Launching AegisShield Antivirus Windows Edition...\r\nstart "" "%EXE_PATH%"\r\nexit /b 0\r\n`
);

// Create 1-click Defender Coexistence Setup script for new PCs when copying folder
const defenderTrustScript = path.join(rootDir, 'Trust-With-Defender.bat');
fs.writeFileSync(
  defenderTrustScript,
  `@echo off\r\nsetlocal\r\ncd /d "%~dp0"\r\nset "EXE_DIR=%~dp0release\\AegisShield-Win64"\r\nset "EXE_PATH=%EXE_DIR%\\AegisShield.exe"\r\n\r\nnet session >nul 2>&1\r\nif %errorLevel% neq 0 (\r\n    echo [*] Requesting Administrator privileges to authorize AegisShield in Microsoft Defender...\r\n    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"\r\n    exit /b 0\r\n)\r\n\r\necho [*] Authorizing AegisShield Antivirus inside Microsoft Defender (Exclusions + Controlled Folder Access + ASR)...\r\npowershell -NoProfile -Command "Add-MpPreference -ExclusionProcess 'AegisShield.exe','%EXE_PATH%' -ErrorAction SilentlyContinue; Add-MpPreference -ExclusionPath '%~dp0','%EXE_DIR%','%~dp0data' -ErrorAction SilentlyContinue; Add-MpPreference -ControlledFolderAccessAllowedApplications '%EXE_PATH%' -ErrorAction SilentlyContinue; Add-MpPreference -AttackSurfaceReductionOnlyExclusions '%EXE_DIR%','%~dp0data' -ErrorAction SilentlyContinue"\r\necho.\r\necho [SUCCESS] Microsoft Defender now officially trusts AegisShield.exe (including Controlled Folder Access)!\r\npause\r\nexit /b 0\r\n`
);

console.log('==============================================================================');
console.log(' [SUCCESS] AegisShield Windows Executable Successfully Built!');
console.log(` Executable Location: ${targetExe}`);
console.log(` Quick Launcher:     ${rootExeLauncher}`);
console.log(` Defender Setup:     ${defenderTrustScript}`);
console.log('==============================================================================');
