import fs from 'fs';
import path from 'path';
import { execSync } from 'child_process';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const releaseDir = path.join(rootDir, 'release');

console.log('==============================================================================');
console.log(' Building AegisShield Smart Windows Setup Installer (.exe)');
console.log('==============================================================================');

try {
  execSync('taskkill /f /im AegisShield.exe /im electron.exe', { stdio: 'ignore' });
} catch {}

console.log('[1/3] Generating multi-resolution icon assets...');
execSync('node scripts/generate-icon.js', { cwd: rootDir, stdio: 'inherit' });

console.log('[2/3] Compiling React frontend & Node server bundle...');
execSync('npm run build', { cwd: rootDir, stdio: 'inherit' });

console.log('[3/3] Packaging smart NSIS Windows Setup Wizard via electron-builder...');
const ebBin = path.join(rootDir, 'node_modules', '.bin', 'electron-builder.cmd');
execSync(`"${ebBin}" --win nsis --x64 --publish never`, { cwd: rootDir, stdio: 'inherit' });

const builtSetup = fs.existsSync(releaseDir)
  ? fs.readdirSync(releaseDir).find((f) => f.startsWith('AegisShield-Setup-') && f.endsWith('.exe'))
  : null;

if (!builtSetup) {
  throw new Error('NSIS installer build did not produce release/AegisShield-Setup-*.exe');
}

const fullSetupPath = path.join(releaseDir, builtSetup);
console.log('==============================================================================');
console.log(' [SUCCESS] Smart Windows Installer Built!');
console.log(` Installer Path: ${fullSetupPath}`);
console.log('==============================================================================');
