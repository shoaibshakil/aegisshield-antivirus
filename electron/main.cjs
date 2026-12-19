const { app, BrowserWindow, Tray, Menu, nativeImage, ipcMain, shell, Notification, clipboard } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');
const crypto = require('crypto');
const { spawn } = require('child_process');
const http = require('http');

// Register AppUserModelID so Windows Taskbar pins and displays the native Cyber Shield icon
if (process.platform === 'win32') {
  app.setAppUserModelId('com.aegisshield.antivirus');
}

// Single Instance Lock: prevents duplicate background processes, port 3000 conflicts, and excessive RAM
const gotSingleInstanceLock = app.requestSingleInstanceLock();
if (!gotSingleInstanceLock) {
  app.quit();
  process.exit(0);
}

app.on('second-instance', () => {
  if (mainWindow) {
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.show();
    mainWindow.focus();
  }
});

// Dedicated Local Storage Resolver for Electron (keeps 0 bytes of cache or updates on C: drive when installed on D:/custom drive)
function resolveDataDir() {
  if (process.env.AEGIS_DATA_DIR && process.env.AEGIS_DATA_DIR.trim()) {
    return path.resolve(process.env.AEGIS_DATA_DIR);
  }
  // Only treat __dirname/.. as a dev repository when running unpackaged (npm run desktop)
  if (!app.isPackaged) {
    const projectRoot = path.join(__dirname, '..');
    if (fs.existsSync(path.join(projectRoot, 'server.ts'))) {
      return path.join(projectRoot, 'data');
    }
    const repoRoot = path.resolve(projectRoot, '..', '..');
    if (fs.existsSync(path.join(repoRoot, 'server.ts'))) {
      return path.join(repoRoot, 'data');
    }
  }
  const exeDir = path.dirname(process.execPath);
  const exeDataDir = path.join(exeDir, 'data');
  try {
    if (!fs.existsSync(exeDataDir)) {
      fs.mkdirSync(exeDataDir, { recursive: true });
    }
    fs.accessSync(exeDataDir, fs.constants.W_OK);
    return exeDataDir;
  } catch {
    const localBase = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    return path.join(localBase, 'AegisShield-Data');
  }
}

const DATA_DIR = resolveDataDir();
if (!fs.existsSync(DATA_DIR)) {
  try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch {}
}
process.env.AEGIS_DATA_DIR = DATA_DIR;

// Redirect Electron runtime cache/GPUCache/storage off C: drive into local data directory
const electronUserData = path.join(DATA_DIR, 'electron');
if (!fs.existsSync(electronUserData)) {
  try { fs.mkdirSync(electronUserData, { recursive: true }); } catch {}
}
app.setPath('userData', electronUserData);

// Enforce strict disk cache caps on Chromium/Electron to permanently prevent multi-gigabyte cache inflation
app.commandLine.appendSwitch('disk-cache-size', '52428800'); // 50 MB hard disk cache limit
app.commandLine.appendSwitch('media-cache-size', '26214400'); // 25 MB media cache limit
app.commandLine.appendSwitch('disable-gpu-shader-disk-cache'); // Stop runaway GPU shader cache files

// Automatically prune overgrown caches if they ever exceed 100 MB
function pruneOvergrownCaches(userDataDir) {
  try {
    const targets = ['Cache', 'GPUCache', 'DawnGraphiteCache', 'DawnWebGPUCache'];
    for (const t of targets) {
      const p = path.join(userDataDir, t);
      if (fs.existsSync(p)) {
        try {
          let size = 0;
          const walk = (d) => {
            const ents = fs.readdirSync(d, { withFileTypes: true });
            for (const e of ents) {
              const full = path.join(d, e.name);
              if (e.isDirectory()) walk(full);
              else if (e.isFile()) size += fs.statSync(full).size;
            }
          };
          walk(p);
          if (size > 80 * 1024 * 1024) {
            fs.rmSync(p, { recursive: true, force: true });
          }
        } catch {}
      }
    }
  } catch {}
}

pruneOvergrownCaches(electronUserData);

let mainWindow = null;
let tray = null;
let serverProcess = null;
let lastServerError = null;
let activeServerPort = 3000;
let clipboardWatchTimer = null;
let lastClipboardSha256 = '';
let backendReadyForIpc = false;

function resolveUnpackedPath(targetPath) {
  if (targetPath && targetPath.includes(`app.asar${path.sep}`)) {
    const unpacked = targetPath.replace(`app.asar${path.sep}`, `app.asar.unpacked${path.sep}`);
    if (fs.existsSync(unpacked)) {
      return unpacked;
    }
  }
  return targetPath;
}

function getBootSplashHtml(statusText, isError = false) {
  const safeMsg = String(statusText || '').replace(/[<>&"]/g, (ch) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;' }[ch]));
  return `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8" />
<title>AegisShield Antivirus</title>
<style>
  html, body { margin: 0; height: 100%; background: #060a13; color: #e2e8f0; font-family: "Segoe UI", system-ui, sans-serif; display: flex; align-items: center; justify-content: center; overflow: hidden; }
  .card { text-align: center; max-width: 460px; padding: 36px; border-radius: 18px; background: rgba(15, 23, 42, 0.85); border: 1px solid ${isError ? 'rgba(248,113,113,0.4)' : 'rgba(56,189,248,0.22)'}; box-shadow: 0 24px 60px rgba(0,0,0,0.55); }
  .ring { width: 52px; height: 52px; margin: 0 auto 18px; border-radius: 999px; border: 3px solid rgba(56,189,248,0.2); border-top-color: ${isError ? '#f87171' : '#38bdf8'}; animation: spin 0.9s linear infinite; }
  h2 { margin: 0 0 8px; font-size: 18px; font-weight: 700; color: #f8fafc; }
  p { margin: 0; font-size: 13px; color: #94a3b8; line-height: 1.5; word-break: break-word; }
  button { margin-top: 18px; background: #2563eb; color: #fff; border: 0; border-radius: 8px; padding: 9px 18px; font-size: 13px; font-weight: 600; cursor: pointer; }
  @keyframes spin { to { transform: rotate(360deg); } }
</style>
</head>
<body>
  <div class="card">
    ${isError ? '' : '<div class="ring"></div>'}
    <h2>${isError ? 'AegisShield Engine Startup Alert' : 'AegisShield Antivirus'}</h2>
    <p>${safeMsg}</p>
  </div>
</body>
</html>`;
}

function probeServerOnce(port, callback) {
  const req = http.get(`http://127.0.0.1:${port}/api/ai/status`, (res) => {
    let body = '';
    res.on('data', (chunk) => { body += chunk; });
    res.on('end', () => {
      if (res.statusCode !== 200) return callback(false);
      try {
        const data = JSON.parse(body);
        const valid =
          typeof data?.engineVersion === 'string' ||
          typeof data?.online === 'boolean' ||
          typeof data?.autoKillSupported === 'boolean';
        callback(valid);
      } catch {
        callback(false);
      }
    });
  });
  req.setTimeout(800, () => {
    req.destroy();
    callback(false);
  });
  req.on('error', () => callback(false));
}

function findAvailablePort(startPort, callback) {
  const net = require('net');
  const tryPort = (candidate) => {
    if (candidate > startPort + 20) {
      return callback(startPort);
    }
    const tester = net.createServer();
    tester.once('error', () => tryPort(candidate + 1));
    tester.once('listening', () => {
      tester.close(() => callback(candidate));
    });
    tester.listen(candidate, '127.0.0.1');
  };
  tryPort(startPort);
}

function checkServerReady(port, callback, attempts = 0) {
  if (lastServerError) {
    return callback(lastServerError);
  }
  if (attempts > 120) {
    return callback(new Error('Server start timeout (30s)'));
  }

  probeServerOnce(port, (ready) => {
    if (ready) {
      callback(null);
    } else {
      setTimeout(() => checkServerReady(port, callback, attempts + 1), 250);
    }
  });
}

function startBackendServer(callback) {
  lastServerError = null;
  probeServerOnce(activeServerPort, (alreadyRunning) => {
    if (alreadyRunning) {
      console.log('Backend server is already running.');
      return callback(null);
    }

    findAvailablePort(3000, (chosenPort) => {
      activeServerPort = chosenPort;
      lastServerError = null;
      console.log(`Spawning AegisShield native backend server on port ${activeServerPort}...`);
      const projectRoot = path.join(__dirname, '..');
      const bundlePath = resolveUnpackedPath(path.join(__dirname, 'server-bundle.mjs'));
      // Always use a real directory on disk for child_process cwd (never an .asar file path)
      const realCwd = app.isPackaged ? path.dirname(process.execPath) : projectRoot;
      const logPath = path.join(DATA_DIR, 'backend.log');

      if (fs.existsSync(bundlePath)) {
        let logFd = 'ignore';
        try {
          logFd = fs.openSync(logPath, 'w');
        } catch {}

        try {
          serverProcess = spawn(process.execPath, [bundlePath], {
            cwd: realCwd,
            windowsHide: true,
            stdio: ['ignore', logFd, logFd],
            env: {
              ...process.env,
              AEGIS_DATA_DIR: DATA_DIR,
              ELECTRON_RUN_AS_NODE: '1',
              PORT: activeServerPort.toString(),
              NODE_ENV: 'production',
              NODE_OPTIONS: '--max-old-space-size=128',
            },
          });
        } catch (spawnErr) {
          lastServerError = spawnErr;
          return callback(spawnErr);
        } finally {
          if (typeof logFd === 'number') {
            try { fs.closeSync(logFd); } catch {}
          }
        }
      } else {
        try {
          serverProcess = spawn('npx', ['tsx', 'server.ts'], {
            cwd: realCwd,
            shell: true,
            windowsHide: true,
            stdio: 'inherit',
            env: {
              ...process.env,
              AEGIS_DATA_DIR: DATA_DIR,
              PORT: activeServerPort.toString(),
              NODE_OPTIONS: '--max-old-space-size=128',
            },
          });
        } catch (spawnErr) {
          lastServerError = spawnErr;
          return callback(spawnErr);
        }
      }

      if (serverProcess) {
        serverProcess.on('error', (spawnErr) => {
          console.error('Backend spawn error:', spawnErr.message);
          lastServerError = spawnErr;
        });
        serverProcess.on('exit', (code) => {
          if (!app.isQuitting && code && code !== 0 && !lastServerError) {
            lastServerError = new Error(`Security engine exited with code ${code}. Check ${logPath}`);
          }
        });
      }

      checkServerReady(activeServerPort, callback);
    });
  });
}

const isStartupHidden =
  process.argv.includes('--hidden') ||
  process.argv.includes('--background') ||
  process.argv.includes('--startup') ||
  process.argv.includes('-s');

function trimWorkingSet() {
  try {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: activeServerPort,
        path: '/api/windows/trim-memory',
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      },
      () => {}
    );
    req.on('error', () => {});
    req.end();
  } catch {}
}

function createWindow() {
  const icoPath = path.join(__dirname, 'icon.ico');
  const pngPath = path.join(__dirname, 'icon.png');
  const appIcon = fs.existsSync(icoPath) ? icoPath : (fs.existsSync(pngPath) ? pngPath : undefined);

  mainWindow = new BrowserWindow({
    width: 1280,
    height: 860,
    minWidth: 1024,
    minHeight: 700,
    title: 'AegisShield Antivirus - Windows Edition',
    backgroundColor: '#020617',
    icon: appIcon,
    show: false,
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
  });

  mainWindow.removeMenu();
  Menu.setApplicationMenu(null);

  // Security Lock: block arbitrary new windows or navigation outside AegisShield local UI
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    try {
      const parsed = new URL(url);
      if (parsed.protocol === 'https:') {
        shell.openExternal(url);
      }
    } catch {}
    return { action: 'deny' };
  });

  mainWindow.webContents.on('will-navigate', (event, targetUrl) => {
    try {
      const parsed = new URL(targetUrl);
      const isAppOrigin =
        parsed.protocol === 'http:' &&
        (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost') &&
        Number(parsed.port || activeServerPort) === activeServerPort;
      if (!isAppOrigin) {
        event.preventDefault();
      }
    } catch {
      event.preventDefault();
    }
  });

  mainWindow.on('page-title-updated', (e) => {
    e.preventDefault();
  });

  mainWindow.webContents.on('did-fail-load', (event, errorCode, errorDescription, validatedURL) => {
    if (validatedURL && validatedURL.startsWith('data:')) return;
    console.log(`Page failed to load: ${errorDescription} (${errorCode}). Retrying...`);
    setTimeout(() => {
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.loadURL(`http://127.0.0.1:${activeServerPort}`);
      }
    }, 1000);
  });

  // Render immediate dark splash while backend engine warms up (never a frozen blank screen)
  mainWindow.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(getBootSplashHtml('Starting offline defense shields and memory guard...'))}`);

  mainWindow.once('ready-to-show', () => {
    if (!isStartupHidden) {
      mainWindow.show();
    } else {
      console.log('AegisShield initialized quietly in Windows background system tray.');
      trimWorkingSet();
    }

    if (Notification.isSupported()) {
      new Notification({
        title: isStartupHidden ? 'AegisShield Silent Background Guard' : 'AegisShield Antivirus Active',
        body: isStartupHidden
          ? 'Real-time shields running in background with zero-lag optimization.'
          : 'Real-time Windows defense shields and memory guard armed.',
      }).show();
    }

    if (isStartupHidden) {
      setTimeout(() => {
        http.get(`http://127.0.0.1:${activeServerPort}/api/windows/boot-scan`, (res) => {
          let data = '';
          res.on('data', (c) => (data += c));
          res.on('end', () => {
            try {
              const b = JSON.parse(data);
              if (b.threatsFound > 0 && Notification.isSupported()) {
                new Notification({
                  title: '⚠️ AegisShield Boot Security Alert',
                  body: `Isolated ${b.threatsFound} startup threat(s) during boot scan! Click to review.`,
                }).show();
              }
            } catch {}
          });
        }).on('error', () => {});
      }, 5500);
    }
  });

  mainWindow.on('hide', () => {
    trimWorkingSet();
    try {
      const os = require('os');
      os.setPriority(process.pid, os.constants.priority.PRIORITY_BELOW_NORMAL || 10);
    } catch {}
  });

  mainWindow.on('show', () => {
    try {
      const os = require('os');
      os.setPriority(process.pid, os.constants.priority.PRIORITY_NORMAL || 0);
    } catch {}
  });

  mainWindow.on('close', (event) => {
    if (!app.isQuitting) {
      // Check if user disabled "Run in Background (Minimize to Tray)"
      let runInBackground = true;
      try {
        const configPath = path.join(DATA_DIR, 'config.json');
        if (fs.existsSync(configPath)) {
          const cfg = JSON.parse(fs.readFileSync(configPath, 'utf8'));
          if (cfg.runInBackground === false) {
            runInBackground = false;
          }
        }
      } catch {}

      if (runInBackground) {
        event.preventDefault();
        mainWindow.hide();
      } else {
        // User explicitly turned off background tray mode: quit cleanly
        app.isQuitting = true;
        app.quit();
      }
    }
  });
}

function createTray() {
  const icoPath = path.join(__dirname, 'icon.ico');
  const pngPath = path.join(__dirname, 'icon.png');
  let icon = null;

  try {
    if (fs.existsSync(icoPath)) {
      icon = nativeImage.createFromPath(icoPath).resize({ width: 16, height: 16 });
    }
  } catch {}

  if (!icon || icon.isEmpty()) {
    try {
      if (fs.existsSync(pngPath)) {
        icon = nativeImage.createFromPath(pngPath).resize({ width: 16, height: 16 });
      }
    } catch {}
  }

  if (!icon || icon.isEmpty()) {
    icon = nativeImage.createFromBuffer(
      Buffer.from('iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAAAXNSR0IArs4c6QAAAARnQU1BAACxjwv8YQUAAAAJcEhZcwAADsMAAA7DAcdvqGQAAAAiSURBVDhPY/wPBAwUACYGaoDBMIARpwE0wDCqgUEMoBgAAN7bAgM2FmHRAAAAAElFTkSuQmCC', 'base64')
    );
  }

  tray = new Tray(icon);
  tray.setToolTip('AegisShield Antivirus - Active Windows Protection (Zero-Lag Mode)');

  const updateTrayMenu = () => {
    let openAtLogin = false;
    try {
      openAtLogin = app.getLoginItemSettings().openAtLogin;
    } catch {}

    const contextMenu = Menu.buildFromTemplate([
      {
        label: 'Open AegisShield Antivirus',
        click: () => {
          if (mainWindow) {
            mainWindow.show();
            mainWindow.focus();
          }
        },
      },
      {
        label: 'Trim RAM Working Set',
        click: () => {
          trimWorkingSet();
          if (Notification.isSupported()) {
            new Notification({
              title: 'AegisShield RAM Compacted',
              body: 'Inactive memory pages released to Windows.',
            }).show();
          }
        },
      },
      { type: 'separator' },
      {
        label: 'Start with Windows (Silent Guard)',
        type: 'checkbox',
        checked: openAtLogin,
        click: (item) => {
          try {
            app.setLoginItemSettings({
              openAtLogin: item.checked,
              args: ['--hidden'],
            });
            const req = http.request(
              {
                hostname: '127.0.0.1',
                port: activeServerPort,
                path: '/api/windows/startup-settings',
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
              },
              () => {}
            );
            req.on('error', () => {});
            req.write(JSON.stringify({ enabled: item.checked }));
            req.end();
          } catch {}
        },
      },
      { type: 'separator' },
      {
        label: 'Quit AegisShield',
        click: () => {
          app.isQuitting = true;
          app.quit();
        },
      },
    ]);
    tray.setContextMenu(contextMenu);
  };

  updateTrayMenu();

  tray.on('click', () => {
    if (mainWindow) {
      if (mainWindow.isVisible()) {
        mainWindow.focus();
      } else {
        mainWindow.show();
      }
    }
  });

  tray.on('double-click', () => {
    if (mainWindow) {
      mainWindow.show();
      mainWindow.focus();
    }
  });
}

function syncCleanWindowsStartup() {
  try {
    const { execFileSync } = require('child_process');
    let exePath = process.execPath;
    if (!exePath.toLowerCase().endsWith('aegisshield.exe')) {
      const candidates = [
        path.join(__dirname, '..', '..', 'release', 'AegisShield-Win64', 'AegisShield.exe'),
        path.join(__dirname, '..', 'release', 'AegisShield-Win64', 'AegisShield.exe'),
        path.join(process.cwd(), 'release', 'AegisShield-Win64', 'AegisShield.exe'),
      ];
      for (const c of candidates) {
        if (fs.existsSync(c)) {
          exePath = path.resolve(c);
          break;
        }
      }
    }

    const q = String.fromCharCode(34);
    const expectedValue = q + exePath + q + ' --hidden';

    // Query first so we do zero registry/task modifications on normal boots (keeps Defender quiet)
    try {
      const current = execFileSync(
        'reg.exe',
        ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', '/v', 'AegisShield Antivirus'],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }
      );
      if (current && current.includes(expectedValue)) {
        return;
      }
    } catch {}

    // Purge legacy duplicates only if they actually exist
    for (const legacyName of ['AegisShield', 'AegisShield.exe']) {
      try {
        execFileSync('reg.exe', ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', '/v', legacyName], { stdio: 'ignore' });
        execFileSync('reg.exe', ['delete', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', '/v', legacyName, '/f'], { stdio: 'ignore' });
      } catch {}
    }

    // Remove redundant shortcut from Startup folder so Task Manager shows exactly ONE entry
    try {
      const startupFolder = path.join(process.env.APPDATA || '', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup');
      if (fs.existsSync(startupFolder)) {
        for (const file of fs.readdirSync(startupFolder)) {
          if (file.toLowerCase().includes('aegis')) {
            try { fs.unlinkSync(path.join(startupFolder, file)); } catch {}
          }
        }
      }
    } catch {}

    // Register the single canonical registry entry with clean standard quotes and single backslashes
    execFileSync('reg.exe', [
      'add',
      'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
      '/v', 'AegisShield Antivirus',
      '/t', 'REG_SZ',
      '/d', expectedValue,
      '/f',
    ], { stdio: 'ignore' });

    // Friendly App Metadata for Windows Task Manager
    try {
      execFileSync('reg.exe', [
        'add',
        'HKCU\\Software\\Classes\\Applications\\AegisShield.exe',
        '/v', 'FriendlyAppName',
        '/t', 'REG_SZ',
        '/d', 'AegisShield Antivirus',
        '/f',
      ], { stdio: 'ignore' });
      execFileSync('reg.exe', [
        'add',
        'HKCU\\Software\\Classes\\Applications\\AegisShield.exe',
        '/v', 'ApplicationCompany',
        '/t', 'REG_SZ',
        '/d', 'AegisShield Security',
        '/f',
      ], { stdio: 'ignore' });
    } catch {}
  } catch (e) {
    console.warn('Startup sync note:', e.message);
  }
}

function startClipboardHijackGuard() {
  if (clipboardWatchTimer) clearInterval(clipboardWatchTimer);
  const CLIP_PREFILTER = /(powershell|mshta|certutil|bitsadmin|rundll32|regsvr32|\bcurl\b|\biex\b|frombase64string|\bbc1[a-z0-9]{20,}|^0x[a-f0-9]{40}$|^T[A-Za-z1-9]{33}$|^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$)/i;

  clipboardWatchTimer = setInterval(() => {
    if (!backendReadyForIpc || app.isQuitting) return;
    try {
      const txt = clipboard.readText();
      if (!txt || txt.length < 16 || txt.length > 16384) return;
      if (txt.startsWith('[Blocked by AegisShield')) return;
      const hash = crypto.createHash('sha256').update(txt).digest('hex');
      if (hash === lastClipboardSha256) return;
      lastClipboardSha256 = hash;

      if (!CLIP_PREFILTER.test(txt.trim())) return;

      const payload = JSON.stringify({ text: txt });
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: activeServerPort,
          path: '/api/windows/clipboard/inspect',
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(payload),
          },
          timeout: 1500,
        },
        (res) => {
          let body = '';
          res.on('data', (c) => { body += c; });
          res.on('end', () => {
            try {
              const verdict = JSON.parse(body);
              if (verdict && verdict.blocked) {
                const blockedBanner = `[Blocked by AegisShield Clipboard Shield: ${verdict.threatName || 'Malicious Payload'}]`;
                lastClipboardSha256 = crypto.createHash('sha256').update(blockedBanner).digest('hex');
                clipboard.writeText(blockedBanner);
                if (Notification.isSupported()) {
                  new Notification({
                    title: 'AegisShield Blocked Clipboard / ClickFix Attack',
                    body: verdict.reason || `Neutralized ${verdict.threatName} copied to Windows clipboard.`,
                  }).show();
                }
              }
            } catch {}
          });
        }
      );
      req.on('error', () => {});
      req.write(payload);
      req.end();
    } catch {}
  }, 2500);
}

// App lifecycle
app.whenReady().then(() => {
  // 1. Immediately create system tray icon so user sees AegisShield running from the first second of boot
  createTray();

  // 2. Synchronize clean Windows Startup registration
  syncCleanWindowsStartup();

  // 3. Create window immediately (if not silent boot) and start backend server in parallel
  createWindow();
  startClipboardHijackGuard();

  startBackendServer((err) => {
    if (!mainWindow || mainWindow.isDestroyed()) return;
    if (err) {
      mainWindow.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(getBootSplashHtml(`Failed to start defense engine: ${err.message}`, true))}`);
      if (!mainWindow.isVisible()) mainWindow.show();
      return;
    }
    backendReadyForIpc = true;
    mainWindow.loadURL(`http://127.0.0.1:${activeServerPort}`);
  });

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow();
    } else if (mainWindow) {
      mainWindow.show();
      mainWindow.focus();
    }
  });
});

app.on('before-quit', () => {
  app.isQuitting = true;
  if (clipboardWatchTimer) {
    clearInterval(clipboardWatchTimer);
    clipboardWatchTimer = null;
  }
  if (serverProcess) {
    serverProcess.kill();
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    // Keep running in tray on Windows unless user selects quit
  }
});
