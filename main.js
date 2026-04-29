const { app, BrowserWindow, dialog, shell, session, ipcMain, clipboard, Menu } = require('electron');
const path = require('node:path');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const crypto = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');
const getPort = require('get-port').default;

const LOCAL_HOSTS = new Set(['127.0.0.1', 'localhost']);
const APP_TITLE = 'WHO Onboarding Wizard';

if (process.platform !== 'win32') {
  dialog.showErrorBox(APP_TITLE, 'This release is supported on Windows only.');
  app.exit(1);
}

function isRunningFromUnpackedDist() {
  // Detect if running from dist/win-unpacked without installation
  // When running unpacked: app.isPackaged is true but running from dist folder
  // This allows HTTP (with cookies) instead of HTTPS for unpacked testing
  if (!app.isPackaged) return false;
  try {
    const appPath = app.getAppPath();
    return appPath.toLowerCase().includes('win-unpacked') || appPath.toLowerCase().includes('dist\\');
  } catch {
    return false;
  }
}

const IS_TEST_RUNTIME = process.env.NODE_ENV === 'test';
const IS_RELEASE_RUNTIME = !IS_TEST_RUNTIME && app.isPackaged && !isRunningFromUnpackedDist();

// Development and Jest test runtime keep transport flexibility.
// Installed packaged releases are HTTPS-only and must not be downgraded
// via environment variables or launch wrappers.
const DEFAULT_BACKEND_SCHEME = IS_RELEASE_RUNTIME
  ? 'https'
  : (
    IS_TEST_RUNTIME
      ? 'http'
      : (process.env.WIZARD_BACKEND_SCHEME || (isRunningFromUnpackedDist() ? 'http' : (app.isPackaged ? 'https' : 'http')))
  );
const BACKEND_SCHEME = DEFAULT_BACKEND_SCHEME === 'https' ? 'https' : 'http';

if (IS_RELEASE_RUNTIME && process.env.WIZARD_BACKEND_SCHEME && process.env.WIZARD_BACKEND_SCHEME.toLowerCase() !== 'https') {
  process.stderr.write('[main] Ignoring insecure WIZARD_BACKEND_SCHEME in packaged release; forcing HTTPS.\n');
}

let backend = null;
let backendPort = null;
let backendLogStream = null;
let mainLogStream = null;
let mainWindow = null;
let guardianHeaderPort = null;
let backendImageName = null;
let tmpRoot = null;
const APP_TMP_DIR_NAME = 'who-onboarding-wizard';
const PERSISTENT_LOG_DIR_NAME = 'security-logs';
let isQuitting = false;
let shutdownInFlight = null;
let clipboardHandlerRegistered = false;
let cspHeaderPort = null;
let expectedBackendCertFingerprint = null;
const MAX_CLIPBOARD_TEXT_LENGTH = 10_000;

let shutdownToken;
let guardianToken;
let hmacSecret;
resetBackendTokens();

const singleInstanceLock = app.requestSingleInstanceLock();
if (!singleInstanceLock) {
  app.quit();
}

function resetBackendTokens() {
  shutdownToken = crypto.randomBytes(24).toString('hex');
  guardianToken = crypto.randomBytes(32).toString('hex');
  hmacSecret = crypto.randomBytes(32).toString('hex');
}


async function openUserGuidance() {
  if (!backendPort) return;
  const targetUrl = `${backendBaseUrl()}/manual?section=home`;
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.loadURL(targetUrl).catch(() => {
      // Ignore navigation errors; window may be closing.
    });
    mainWindow.focus();
    return;
  }
  try {
    const win = await createWindow();
    if (win && !win.isDestroyed()) {
      await win.loadURL(targetUrl);
      win.focus();
    }
  } catch (error) {
    appendMainLog('WARN', 'open_user_guidance_failed', { error: String(error) });
  }
}

function writeBackendBootstrapSecrets(tmpDir) {
  const bootstrapPath = path.join(tmpDir, `wizard-bootstrap-${crypto.randomBytes(8).toString('hex')}.json`);
  const payload = JSON.stringify({
    shutdownToken,
    guardianToken,
    hmacSecret,
  });
  fs.writeFileSync(bootstrapPath, payload, { encoding: 'utf8', mode: 0o600 });
  return bootstrapPath;
}

function backendBaseUrl(port = backendPort) {
  return `${BACKEND_SCHEME}://127.0.0.1:${port}`;
}

function backendTlsPaths() {
  const dir = path.join(app.getPath('userData'), 'tls');
  fs.mkdirSync(dir, { recursive: true });
  return {
    dir,
    cert: path.join(dir, 'backend.crt'),
    key: path.join(dir, 'backend.key'),
  };
}

function loadExpectedBackendFingerprint() {
  expectedBackendCertFingerprint = null;
  if (BACKEND_SCHEME !== 'https') return null;
  try {
    const { cert } = backendTlsPaths();
    if (!fs.existsSync(cert)) return null;
    const pem = fs.readFileSync(cert, 'utf8');
    const x509 = new crypto.X509Certificate(pem);
    expectedBackendCertFingerprint = String(x509.fingerprint256 || '').replaceAll(':', '').toUpperCase();
    return expectedBackendCertFingerprint;
  } catch (error) {
    appendMainLog('WARN', 'backend_tls_fingerprint_load_failed', { error: String(error) });
    return null;
  }
}

function isTrustedLoopbackCertificateHost(hostname) {
  return hostname === '127.0.0.1' || hostname === 'localhost';
}

function electronCertFingerprint256(certObj) {
  try {
    const pem = String(certObj?.data || '').trim();
    if (pem && pem.includes('BEGIN CERTIFICATE')) {
      const x509 = new crypto.X509Certificate(pem);
      return String(x509.fingerprint256 || '').replaceAll(':', '').toUpperCase();
    }
  } catch (error) {
    appendMainLog('WARN', 'electron_cert_fingerprint_from_pem_failed', { error: String(error) });
  }
  return String(certObj?.fingerprint || certObj?.fingerprint256 || '').replaceAll(':', '').toUpperCase();
}


function backendTransport() {
  return BACKEND_SCHEME === 'https' ? https : http;
}

/**
 * Get HTTPS options with proper certificate validation for localhost.
 * For HTTPS in installed mode: reads self-signed cert and passes as CA.
 * For HTTP in dev mode: returns empty options (no TLS).
 *
 * This implements the industry-standard pattern for localhost Electron apps:
 * - Trust ONLY the specific self-signed cert that the backend uses
 * - Validate with rejectUnauthorized: true (strict validation)
 * - Do NOT trust arbitrary/system CAs
 * - NEVER use rejectUnauthorized: false (insecure)
 *
 * @throws {Error} If HTTPS mode but certificate cannot be read
 * @returns {Object} HTTPS options with CA certificate, or {} for HTTP
 */
function getHttpsOptionsForLocalhost() {
  if (BACKEND_SCHEME !== 'https') {
    return {}; // HTTP dev mode, no certificate options needed
  }

  const { cert } = backendTlsPaths();

  // For HTTPS mode, certificate MUST exist and be readable.
  // There is no insecure fallback.
  if (!fs.existsSync(cert)) {
    throw new Error(
      `Backend certificate required but not found: ${cert}. ` +
      'Backend may not have started yet. Health check will retry.'
    );
  }

  let certData;
  try {
    certData = fs.readFileSync(cert, 'utf8');
  } catch (error) {
    throw new Error(
      `Cannot read backend certificate: ${error.message}. ` +
      'Check file permissions and backend status.'
    );
  }

  // Validate that we have actual certificate content
  if (!certData || !certData.includes('BEGIN CERTIFICATE')) {
    throw new Error(
      `Backend certificate file is empty or invalid: ${cert}`
    );
  }

  // Return proper HTTPS options with strict validation
  return {
    ca: [certData],               // ✅ Trust ONLY this specific certificate
    rejectUnauthorized: true,     // ✅ Validate strictly (never false)
  };
}

function sanitizeClipboardText(value) {
  const text = String(value ?? '');
  if (text.length > MAX_CLIPBOARD_TEXT_LENGTH) {
    throw new Error(`Clipboard text exceeds ${MAX_CLIPBOARD_TEXT_LENGTH} characters`);
  }
  if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(text)) {
    throw new Error('Clipboard text contains unsupported control characters');
  }
  return text;
}

function installApplicationMenu() {
  const viewSubmenu = [
    { role: 'reload' },
    { role: 'forceReload' },
    { role: 'resetZoom' },
    { role: 'zoomIn' },
    { role: 'zoomOut' },
    { role: 'togglefullscreen' },
  ];

  if (!app.isPackaged) {
    viewSubmenu.splice(2, 0, { role: 'toggleDevTools' });
  }

  const template = [
    {
      label: 'File',
      submenu: process.platform === 'darwin' ? [{ role: 'close' }] : [{ role: 'quit' }],
    },
    {
      label: 'View',
      submenu: viewSubmenu,
    },
    {
      label: 'Help',
      submenu: [
        {
          label: 'User Guidance',
          click: () => openUserGuidance(),
        },
      ],
    },
  ];

  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function registerIpcHandlers() {
  if (clipboardHandlerRegistered) return;
  clipboardHandlerRegistered = true;

  ipcMain.handle('clipboard-write', (_event, text) => {
    const safeText = sanitizeClipboardText(text);
    clipboard.writeText(safeText);
    return true;
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isPidAlive(pid) {
  if (!pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function isSafeExternalUrl(raw) {
  try {
    const url = new URL(raw);
    return url.protocol === 'https:' || url.protocol === 'mailto:';
  } catch {
    return false;
  }
}

function isLocalWizardUrl(raw) {
  try {
    const url = new URL(raw);
    const isHttp = url.protocol === 'http:' || url.protocol === 'https:';
    return isHttp && LOCAL_HOSTS.has(url.hostname);
  } catch {
    return false;
  }
}

function rmrf(targetPath) {
  try {
    if (targetPath && fs.existsSync(targetPath)) {
      fs.rmSync(targetPath, { recursive: true, force: true });
    }
  } catch {
    // Best effort cleanup only.
  }
}

function ensureTmpRoot() {
  if (tmpRoot) return tmpRoot;
  tmpRoot = path.join(app.getPath('userData'), APP_TMP_DIR_NAME);
  fs.mkdirSync(tmpRoot, { recursive: true, mode: 0o700 });
  return tmpRoot;
}

function cleanupTmpRoot() {
  if (!tmpRoot) return;
  rmrf(tmpRoot);
  tmpRoot = null;
}

function closeBackendLogStream() {
  if (!backendLogStream) return;
  try {
    backendLogStream.end();
  } catch {
    // Ignore log flush errors during shutdown.
  }
  backendLogStream = null;
}

function ensurePersistentLogDir() {
  const logDir = path.join(app.getPath('userData'), PERSISTENT_LOG_DIR_NAME);
  fs.mkdirSync(logDir, { recursive: true, mode: 0o700 });
  return logDir;
}

function openMainLogStream() {
  if (mainLogStream) return mainLogStream;
  const logFile = path.join(ensurePersistentLogDir(), 'electron-main.log');
  mainLogStream = fs.createWriteStream(logFile, { flags: 'a', mode: 0o600 });
  return mainLogStream;
}

function closeMainLogStream() {
  if (!mainLogStream) return;
  try {
    mainLogStream.end();
  } catch {
    // Ignore log flush errors during shutdown.
  }
  mainLogStream = null;
}

function appendMainLog(level, event, details = {}) {
  try {
    const stream = openMainLogStream();
    const payload = {
      timestamp: new Date().toISOString(),
      level,
      event,
      pid: process.pid,
      ...details,
    };
    stream.write(`${JSON.stringify(payload)}\n`);
  } catch {
    // Logging must never break the app lifecycle.
  }
}

function existsOrThrow(filePath, label) {
  if (!fs.existsSync(filePath)) {
    throw new Error(`${label} not found: ${filePath}`);
  }
  return filePath;
}

function killProcessTree(pid) {
  if (!pid) return;

  if (process.platform === 'win32') {
    try {
      spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { windowsHide: true });
    } catch {
      // Best effort only.
    }
    return;
  }

  try {
    process.kill(-pid, 'SIGKILL');
    return;
  } catch {
    // Fall back to the direct process if the group no longer exists.
  }

  try {
    process.kill(pid, 'SIGKILL');
  } catch {
    // Process is already gone.
  }
}

function clearBackendState() {
  backend = null;
  backendPort = null;
  guardianHeaderPort = null;
  backendImageName = null;
  closeBackendLogStream();
  resetBackendTokens();
}

function waitExit(proc, timeoutMs) {
  if (!proc) return Promise.resolve();

  return new Promise((resolve) => {
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      resolve();
    }, timeoutMs);

    proc.once('exit', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve();
    });
  });
}

async function resolveSystemProxyUrl(targetUrl) {
  try {
    const rule = await session.defaultSession.resolveProxy(String(targetUrl || ''));
    const parts = String(rule || '')
      .split(';')
      .map((part) => part.trim())
      .filter(Boolean);

    const proxyPart = parts.find((part) => /^(PROXY|HTTPS?|SOCKS)/i.test(part));
    if (!proxyPart) return { raw: rule, url: '' };

    const proxyMatch = /^([A-Z0-9]+)\s+(.+)$/i.exec(proxyPart);
    const type = (proxyMatch ? proxyMatch[1] : 'PROXY').toUpperCase();
    const hostPort = (proxyMatch ? proxyMatch[2] : proxyPart).trim();

    if (type.startsWith('SOCKS')) {
      return { raw: rule, url: `socks5://${hostPort}` };
    }

    return { raw: rule, url: `http://${hostPort}` };
  } catch {
    return { raw: '', url: '' };
  }
}

function installAuthHeaders(port) {
  if (!port || guardianHeaderPort === port) return;
  guardianHeaderPort = port;

  const filter = { urls: [`${BACKEND_SCHEME}://127.0.0.1:${port}/*`] };

  session.defaultSession.webRequest.onBeforeSendHeaders(filter, (details, callback) => {
    const headers = details.requestHeaders || {};
    const ts = Math.floor(Date.now() / 1000).toString();
    const nonce = crypto.randomBytes(12).toString('hex');

    try {
      const url = new URL(details.url);
      let pathname = url.pathname;
      try {
        pathname = decodeURIComponent(pathname);
      } catch {
        // Keep the raw path if decoding fails.
      }

      const payload = `${details.method}\n${pathname}${url.search}\n${ts}\n${nonce}\n${guardianToken}`;
      const signature = crypto.createHmac('sha256', hmacSecret).update(payload).digest('hex');

      headers['X-Wizard-Token'] = guardianToken;
      headers['X-Wizard-TS'] = ts;
      headers['X-Wizard-Nonce'] = nonce;
      headers['X-Wizard-Signature'] = signature;
      headers['X-Requested-With'] = 'who-wizard';
    } catch {
      headers['X-Wizard-Token'] = guardianToken;
    }

    callback({ requestHeaders: headers });
  });
}

const installGuardianHeader = installAuthHeaders;

function installContentSecurityPolicy(port) {
  if (!port || cspHeaderPort === port) return;
  cspHeaderPort = port;

  const filter = { urls: [`${BACKEND_SCHEME}://127.0.0.1:${port}/*`] };
  session.defaultSession.webRequest.onHeadersReceived(filter, (details, callback) => {
    const headers = details.responseHeaders || {};
    const hasCsp = Object.keys(headers).some((key) => key.toLowerCase() === 'content-security-policy');

    if (!hasCsp) {
      headers['Content-Security-Policy'] = [
        'default-src \'self\'; object-src \'none\'; base-uri \'self\'; frame-ancestors \'none\'; form-action \'self\'',
      ];
    }
    headers['X-Frame-Options'] = headers['X-Frame-Options'] || ['DENY'];
    headers['X-Content-Type-Options'] = headers['X-Content-Type-Options'] || ['nosniff'];

    callback({ responseHeaders: headers });
  });
}

function getIconPath() {
  if (app.isPackaged) return undefined;

  const baseDir = path.join(__dirname, 'resources');
  const iconDir = path.join(baseDir, 'icons');

  if (process.platform === 'win32') {
    for (const fileName of ['who-emblem.ico', 'who-wizard.ico']) {
      const iconPath = path.join(iconDir, fileName);
      if (fs.existsSync(iconPath)) return iconPath;
    }
  }

  for (const fileName of ['who-emblem.png', 'who-wizard.png']) {
    const iconPath = path.join(iconDir, fileName);
    if (fs.existsSync(iconPath)) return iconPath;
  }

  return undefined;
}

function buildStrictToolsEnv(resourcesBase) {
  const binRoot = path.join(resourcesBase, 'bin');
  const gitRoot = path.join(binRoot, 'git');
  const gpgRoot = path.join(binRoot, 'gnupg');
  const pythonHome = path.join(resourcesBase, 'python');

  const gitCmdDir = path.join(gitRoot, 'cmd');
  const gitBinDir = path.join(gitRoot, 'bin');
  const gitMingwDir = path.join(gitRoot, 'mingw64', 'bin');
  const gitUsrBinDir = path.join(gitRoot, 'usr', 'bin');
  const gpgBinDir = path.join(gpgRoot, 'bin');

  const gitExeWin = fs.existsSync(path.join(gitCmdDir, 'git.exe'))
    ? path.join(gitCmdDir, 'git.exe')
    : path.join(gitBinDir, 'git.exe');

  const pythonExe = process.platform === 'win32'
    ? path.join(pythonHome, 'python.exe')
    : path.join(pythonHome, 'bin', 'python3');

  const gpgExe = process.platform === 'win32'
    ? path.join(gpgBinDir, 'gpg.exe')
    : path.join(gpgBinDir, 'gpg');

  const gpgconfExe = process.platform === 'win32'
    ? path.join(gpgBinDir, 'gpgconf.exe')
    : path.join(gpgBinDir, 'gpgconf');

  if (process.platform === 'win32') {
    existsOrThrow(gitExeWin, 'Bundled Git (git.exe)');
    existsOrThrow(gpgExe, 'Bundled GnuPG (gpg.exe)');
    existsOrThrow(gpgconfExe, 'Bundled GnuPG (gpgconf.exe)');
    existsOrThrow(pythonExe, 'Bundled Python (python.exe)');
  }

  const appData = app.getPath('appData');
  const gpgHome = path.join(appData, 'wizard_gpg', 'gnupg');
  try {
    fs.mkdirSync(gpgHome, { recursive: true });
  } catch {
    // The backend will fail later with a clear error if this path cannot be created.
  }

  const systemRoot = process.env.SystemRoot || String.raw`C:\Windows`;
  const system32 = path.join(systemRoot, 'System32');
  const strictPath = [
    gitCmdDir,
    gitBinDir,
    gitMingwDir,
    gitUsrBinDir,
    gpgBinDir,
    pythonHome,
    system32,
    systemRoot,
  ]
    .filter(Boolean)
    .join(path.delimiter);

  return {
    gitRoot,
    gitCmdDir,
    gitBinDir,
    gitMingwDir,
    gitUsrBinDir,
    gpgRoot,
    gpgBinDir,
    pythonHome,
    pythonExe,
    gitExe: process.platform === 'win32' ? gitExeWin : path.join(gitBinDir, 'git'),
    gpgExe,
    gpgconfExe,
    gpgHome,
    strictPath,
  };
}

function getBackendCommand() {
  const resourcesBase = app.isPackaged ? process.resourcesPath : path.join(__dirname, 'resources');
  const tools = buildStrictToolsEnv(resourcesBase);

  const baseEnv = {
    ...process.env,
    WIZARD_TOOLS_STRICT: '1',
    WIZARD_TOOLS_ROOT: path.join(resourcesBase, 'bin'),
    PYTHONPATH: '',
    WIZARD_GIT_ROOT: tools.gitRoot,
    WIZARD_GIT_CMD_DIR: tools.gitCmdDir,
    WIZARD_GIT_BIN_DIR: tools.gitBinDir,
    WIZARD_GIT_MINGW_DIR: tools.gitMingwDir,
    WIZARD_GIT_USR_BIN_DIR: tools.gitUsrBinDir,
    WIZARD_GPG_ROOT: tools.gpgRoot,
    WIZARD_GPG_BIN: tools.gpgBinDir,
    GIT_BINARY: tools.gitExe,
    GPG_BINARY: tools.gpgExe,
    GPGCONF_BINARY: tools.gpgconfExe,
    WIZARD_PYTHON: tools.pythonExe,
    WIZARD_GIT_EXE: tools.gitExe,
    WIZARD_GPG_EXE: tools.gpgExe,
    GNUPGHOME: tools.gpgHome,
    PATH: tools.strictPath,
  };

  delete process.env.WIZARD_GUARDIAN_TOKEN;
  delete process.env.GUARDIAN_TOKEN;
  delete process.env.WIZARD_HMAC_SECRET;
  delete process.env.SHUTDOWN_TOKEN;
  delete process.env.WIZARD_SHUTDOWN_TOKEN;

  if (app.isPackaged) {
    const packagedExe = path.join(process.resourcesPath, 'backend', 'wizard-backend', 'wizard-backend.exe');
    if (fs.existsSync(packagedExe)) {
      return { cmd: packagedExe, args: [], env: baseEnv, runType: 'exe' };
    }

    const legacyExe = path.join(process.resourcesPath, 'bin', 'wizard-backend.exe');
    if (fs.existsSync(legacyExe)) {
      return { cmd: legacyExe, args: [], env: baseEnv, runType: 'exe' };
    }

    const packagedPy = path.join(process.resourcesPath, 'backend', 'wizard-backend', 'wizard-backend.py');
    const legacyPy = path.join(process.resourcesPath, 'bin', 'wizard-backend.py');

    if (fs.existsSync(packagedPy)) {
      existsOrThrow(tools.pythonExe, 'Packaged Python executable');
      return {
        cmd: tools.pythonExe,
        args: [packagedPy],
        env: { ...baseEnv, PYTHONHOME: tools.pythonHome },
        runType: 'py',
      };
    }

    if (fs.existsSync(legacyPy)) {
      existsOrThrow(tools.pythonExe, 'Packaged Python executable');
      return {
        cmd: tools.pythonExe,
        args: [legacyPy],
        env: { ...baseEnv, PYTHONHOME: tools.pythonHome },
        runType: 'py',
      };
    }

    throw new Error(
      'Packaged backend not found. Expected one of:\n' +
      `- ${packagedExe}\n` +
      `- ${legacyExe}\n` +
      `- ${packagedPy}\n` +
      `- ${legacyPy}`
    );
  }

  const devBackend = fs.existsSync(path.join(__dirname, 'backend', 'server.py'))
    ? path.join(__dirname, 'backend', 'server.py')
    : path.join(__dirname, 'wizard-backend', 'wizard-backend.py');

  existsOrThrow(devBackend, 'Dev backend entrypoint');
  existsOrThrow(tools.pythonExe, 'Dev Python executable (resources/python)');

  return {
    cmd: tools.pythonExe,
    args: [devBackend],
    env: { ...baseEnv, PYTHONHOME: tools.pythonHome },
    runType: 'py',
  };
}

function waitForHealth(port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const startedAt = Date.now();

    const attempt = () => {
      let httpsOptions;

      try {
        // This will throw if certificate is not ready (and we'll retry)
        httpsOptions = getHttpsOptionsForLocalhost();
      } catch (error) {
        // Certificate not ready yet, retry later
        appendMainLog('DEBUG', 'health_check_cert_not_ready', { error: error.message });
        return retry(); // Retry, don't fail immediately
      }

      const req = backendTransport().get(
        {
          hostname: '127.0.0.1',
          port,
          path: '/healthz',
          timeout: 3000,
          ...httpsOptions  // Include CA certificate and validation options (now always valid for HTTPS)
        },
        (res) => {
          res.resume();
          if (res.statusCode === 200) {
            resolve(true);
            return;
          }
          retry();
        }
      );

      req.on('error', (error) => {
        // Log certificate validation errors for debugging
        if (error.code === 'CERT_HAS_EXPIRED' ||
          error.code === 'ERR_TLS_CERT_ALTNAME_INVALID' ||
          error.code === 'ERR_TLS_CERT_SELF_SIGNED' ||
          error.code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE') {
          appendMainLog('DEBUG', 'health_check_cert_error', {
            code: error.code,
            message: error.message,
            attempt: Math.floor((Date.now() - startedAt) / 500)
          });
        }
        retry();
      });
      req.on('timeout', () => {
        req.destroy();
        retry();
      });
    };

    const retry = () => {
      if (Date.now() - startedAt > timeoutMs) {
        reject(new Error(
          'Backend health check timed out. ' +
          'Verify backend started successfully and check logs at ~/.who-wizard-data/backend.log'
        ));
        return;
      }
      setTimeout(attempt, 500);
    };

    attempt();
  });
}

function appendBackendLog(prefix, data) {
  if (!backendLogStream) return;
  try {
    const line = JSON.stringify({
      timestamp: new Date().toISOString(),
      source: prefix,
      message: String(data ?? ''),
    });
    backendLogStream.write(`${line}\n`);
  } catch {
    // Ignore logging errors while keeping the app running.
  }
}

async function startBackend() {
  if (backend && backendPort) return;

  const tmp = ensureTmpRoot();
  const logFile = path.join(ensurePersistentLogDir(), 'wizard-backend.log');
  backendLogStream = fs.createWriteStream(logFile, { flags: 'a', mode: 0o600 });
  appendMainLog('INFO', 'backend_start_requested', { logFile });

  backendPort = await getPort();
  const { cmd, args, env, runType } = getBackendCommand();
  backendImageName = runType === 'exe' ? path.basename(cmd) : null;
  const sysProxy = await resolveSystemProxyUrl('https://api.github.com/');

  if (runType === 'exe') {
    existsOrThrow(cmd, 'Backend EXE');
  }

  const bootstrapSecretsFile = writeBackendBootstrapSecrets(tmp);
  const tlsPaths = backendTlsPaths();
  const finalEnv = {
    ...env,
    HOST: '127.0.0.1',
    PORT: String(backendPort),
    WIZARD_PORT: String(backendPort),
    TMPDIR: tmp,
    TEMP: tmp,
    TMP: tmp,
    WIZARD_BOOTSTRAP_SECRETS_FILE: bootstrapSecretsFile,
    WIZARD_TLS: (IS_RELEASE_RUNTIME || BACKEND_SCHEME === 'https') ? '1' : '0',
    WIZARD_ENFORCE_TLS: IS_RELEASE_RUNTIME ? '1' : '0',
    WIZARD_TLS_CERT_FILE: tlsPaths.cert,
    WIZARD_TLS_KEY_FILE: tlsPaths.key,
  };

  finalEnv.WIZARD_SYSTEM_PROXY_RAW = String(sysProxy.raw || '');
  finalEnv.WIZARD_SYSTEM_PROXY_URL = String(sysProxy.url || '');

  const baseNoProxy = '127.0.0.1,localhost';
  const existingNoProxy = String(finalEnv.NO_PROXY || finalEnv.no_proxy || '');
  const mergedNoProxy = [baseNoProxy, existingNoProxy].filter(Boolean).join(',');
  finalEnv.NO_PROXY = mergedNoProxy;
  finalEnv.no_proxy = mergedNoProxy;

  if (sysProxy.url) {
    if (!finalEnv.HTTPS_PROXY && !finalEnv.https_proxy) finalEnv.HTTPS_PROXY = sysProxy.url;
    if (!finalEnv.HTTP_PROXY && !finalEnv.http_proxy) finalEnv.HTTP_PROXY = sysProxy.url;
    finalEnv.https_proxy = finalEnv.HTTPS_PROXY || finalEnv.https_proxy || '';
    finalEnv.http_proxy = finalEnv.HTTP_PROXY || finalEnv.http_proxy || '';
  }

  const spawnCwd = app.isPackaged ? path.dirname(cmd) : tmp;
  backend = spawn(cmd, args, {
    env: finalEnv,
    cwd: spawnCwd,
    windowsHide: true,
    detached: process.platform !== 'win32',
  });
  const procRef = backend;

  backend.stdout?.on('data', (data) => appendBackendLog('backend stdout', data));
  backend.stderr?.on('data', (data) => appendBackendLog('backend stderr', data));
  backend.on('exit', (code, signal) => {
    appendBackendLog('backend exit', `code=${code} signal=${signal}`);
    appendMainLog('INFO', 'backend_exited', { code, signal });
    if (backend === procRef) {
      clearBackendState();
    }
  });

  await waitForHealth(backendPort, 60_000);
  loadExpectedBackendFingerprint();
  appendMainLog('INFO', 'backend_healthy', { backendPort, tls: BACKEND_SCHEME === 'https' });
}

function requestShutdown(pathname, headers = {}) {
  return new Promise((resolve) => {
    let httpsOptions;

    try {
      httpsOptions = getHttpsOptionsForLocalhost();
    } catch (error) {
      // If cert not available, still try to shutdown (may have failed early)
      appendMainLog('WARN', 'shutdown_cert_not_ready', { error: error.message });
      // For HTTP mode or if cert truly unavailable, return empty options
      httpsOptions = {};
    }

    const req = backendTransport().request(
      {
        hostname: '127.0.0.1',
        port: backendPort,
        path: pathname,
        method: 'POST',
        timeout: 3000,
        headers,
        ...httpsOptions  // Include CA certificate and validation options (if available)
      },
      (res) => {
        res.resume();
        resolve(Boolean(res.statusCode && res.statusCode < 500));
      }
    );

    req.on('error', (error) => {
      appendMainLog('DEBUG', 'shutdown_error', { error: error.message });
      resolve(false);
    });
    req.on('timeout', () => {
      req.destroy();
      resolve(false);
    });

    req.end();
  });
}

async function stopBackend() {
  if (!backend && !backendPort) {
    closeBackendLogStream();
    return;
  }

  if (shutdownInFlight) return shutdownInFlight;

  shutdownInFlight = (async () => {
    const proc = backend;
    const pid = proc?.pid;
    const port = backendPort;

    appendMainLog('DEBUG', 'shutdown_start', { pid, port });

    if (port) {
      try {
        let ok = await requestShutdown('/__shutdown__', { 'X-Auth': shutdownToken });
        if (!ok) ok = await requestShutdown('/__control/shutdown', { 'X-Auth': shutdownToken });
        if (!ok) await requestShutdown('/shutdown', { 'X-Shutdown-Token': shutdownToken });
      } catch {
        // Fall back to process termination below.
      }
    }

    try {
      proc?.kill();
    } catch {
      // The process may already be gone.
    }

    await waitExit(proc, 2000);

    // Always attempt kill sequence regardless of isPidAlive check
    if (pid) {
      appendMainLog('DEBUG', 'attempting_kill_sequence', { pid });

      // First attempt: kill process tree
      try {
        spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { windowsHide: true });
        appendMainLog('DEBUG', 'taskkill_tree_executed', { pid });
      } catch (e) {
        appendMainLog('DEBUG', 'taskkill_tree_failed', { pid, error: String(e) });
      }
      await sleep(500);

      // Second attempt: kill by image name
      if (backendImageName) {
        try {
          spawnSync('taskkill', ['/IM', backendImageName, '/F'], { windowsHide: true });
          appendMainLog('DEBUG', 'taskkill_image_executed', { image: backendImageName });
        } catch (e) {
          appendMainLog('DEBUG', 'taskkill_image_failed', { error: String(e) });
        }
        await sleep(500);
      }

      // Third attempt: direct kill without /T
      try {
        spawnSync('taskkill', ['/PID', String(pid), '/F'], { windowsHide: true });
        appendMainLog('DEBUG', 'taskkill_direct_executed', { pid });
      } catch (e) {
        appendMainLog('DEBUG', 'taskkill_direct_failed', { error: String(e) });
      }
      await sleep(300);
    }

    const finalCheck = pid ? isPidAlive(pid) : false;
    appendMainLog('INFO', 'backend_stopped', { pid, port, stillAlive: finalCheck });
    clearBackendState();
  })();

  try {
    await shutdownInFlight;
  } finally {
    shutdownInFlight = null;
  }
}

async function shutdownApp() {
  if (isQuitting) return;
  isQuitting = true;

  try {
    await stopBackend();
  } finally {
    cleanupTmpRoot();
  }

  app.exit(0);
}

async function createWindow() {
  await startBackend();
  installGuardianHeader(backendPort);
  installContentSecurityPolicy(backendPort);

  const win = new BrowserWindow({
    width: 1280,
    height: 900,
    icon: getIconPath(),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      nodeIntegrationInSubFrames: false,
      sandbox: true,
      webviewTag: false,
      enableRemoteModule: false,
      safeDialogs: true,
      spellcheck: false,
      webSecurity: true,
      devTools: !app.isPackaged,
    },
  });

  mainWindow = win;
  appendMainLog('INFO', 'window_created', { backendPort });

  win.on('closed', () => {
    if (mainWindow === win) mainWindow = null;
  });

  win.on('close', (event) => {
    if (isQuitting) return;
    event.preventDefault();
    shutdownApp().catch(() => {
      app.quit();
    });
  });

  await win.loadURL(`${backendBaseUrl()}/`);
  appendMainLog('INFO', 'window_loaded', { backendPort });
  return win;
}

app.on('certificate-error', (event, _webContents, url, _error, certificate, callback) => {
  try {
    const parsed = new URL(url);
    if (parsed.protocol === 'https:' && isTrustedLoopbackCertificateHost(parsed.hostname)) {
      const actual = electronCertFingerprint256(certificate);
      const expected = expectedBackendCertFingerprint || loadExpectedBackendFingerprint();

      // Verify certificate properties for loopback
      const cert = certificate || {};
      const commonName = cert.subjectName?.includes('WHO Onboarding Wizard') ? 'valid' : 'invalid';

      if (expected && actual && expected === actual) {
        appendMainLog('INFO', 'backend_certificate_pinning_success', {
          fingerprint: actual,
          commonName,
          hostname: parsed.hostname
        });
        event.preventDefault();
        callback(true);
        return;
      }

      appendMainLog('WARN', 'backend_certificate_pinning_failure', {
        expected,
        actual,
        url,
        commonName,
        reason: expected ? 'fingerprint_mismatch' : 'no_expected_fingerprint'
      });
    }
  } catch (error) {
    appendMainLog('WARN', 'backend_certificate_error_handler_failed', { error: String(error) });
  }
  callback(false);
});

function wireWebContentGuards() {
  app.on('web-contents-created', (_event, contents) => {
    contents.on('will-attach-webview', (event) => {
      event.preventDefault();
    });

    contents.session.setPermissionRequestHandler((_wc, _permission, callback) => {
      callback(false);
    });

    contents.on('will-navigate', (event, url) => {
      if (!isLocalWizardUrl(url)) {
        event.preventDefault();
      }
    });

    contents.setWindowOpenHandler(({ url }) => {
      if (isLocalWizardUrl(url)) {
        return { action: 'allow' };
      }

      if (isSafeExternalUrl(url)) {
        shell.openExternal(url).catch(() => {
          // Ignore browser launch failures.
        });
      }

      return { action: 'deny' };
    });
  });
}

function wireAppLifecycle() {
  app.on('second-instance', () => {
    if (!mainWindow) return;
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
    appendMainLog('WARN', 'second_instance_blocked');
  });

  app.on('activate', async () => {
    if (BrowserWindow.getAllWindows().length !== 0) return;
    try {
      await createWindow();
    } catch {
      // The startup error dialog is handled in the main ready flow.
    }
  });

  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') {
      shutdownApp().catch(() => {
        app.quit();
      });
      return;
    }

    stopBackend().catch(() => { }).finally(() => {
      cleanupTmpRoot();
    });
  });

  app.on('before-quit', (event) => {
    if (isQuitting) return;
    event.preventDefault();
    shutdownApp().catch(() => {
      app.exit(1);
    });
  });

  app.on('will-quit', () => {
    appendMainLog('DEBUG', 'will_quit_called', { backendPid: backend?.pid });

    // Multiple aggressive kill attempts
    if (backend?.pid) {
      const pid = backend.pid;

      // Attempt 1: Kill by PID with tree
      try {
        spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { windowsHide: true });
        appendMainLog('DEBUG', 'will_quit_taskkill_tree', { pid });
      } catch {
        // Continue to next attempt
      }

      // Attempt 2: Kill by image name
      if (backendImageName) {
        try {
          spawnSync('taskkill', ['/IM', backendImageName, '/F'], { windowsHide: true });
          appendMainLog('DEBUG', 'will_quit_taskkill_image', { image: backendImageName });
        } catch {
          // Continue
        }
      }

      // Attempt 3: Direct kill (one more time)
      try {
        spawnSync('taskkill', ['/PID', String(pid), '/F'], { windowsHide: true });
        appendMainLog('DEBUG', 'will_quit_taskkill_direct', { pid });
      } catch {
        // Final attempt below
      }

      // Attempt 4: Node process.kill as fallback if on Unix
      if (process.platform !== 'win32') {
        try {
          process.kill(-pid, 'SIGKILL');
          appendMainLog('DEBUG', 'will_quit_sigkill', { pid });
        } catch {
          // Already dead
        }
      }
    }

    closeMainLogStream();
  });

  process.on('uncaughtException', (error) => {
    appendMainLog('ERROR', 'uncaught_exception', { error: String(error?.stack || error?.message || error) });
    dialog.showErrorBox(APP_TITLE, String(error?.stack || error?.message || error));
    shutdownApp().catch(() => {
      app.exit(1);
    });
  });

  process.on('SIGTERM', () => {
    shutdownApp().catch(() => {
      app.exit(0);
    });
  });

  process.on('SIGINT', () => {
    shutdownApp().catch(() => {
      app.exit(0);
    });
  });

  process.on('exit', () => {
    try {
      if (backend?.pid) {
        killProcessTree(backend.pid);
      }
    } catch {
      // Process is already closing.
    }
    closeBackendLogStream();
    closeMainLogStream();
  });
}

registerIpcHandlers();
wireWebContentGuards();
wireAppLifecycle();

// Add last-resort signal handlers to kill backend process
if (process.platform === 'win32') {
  process.on('exit', () => {
    appendMainLog('DEBUG', 'process_exit_event');
    if (backend?.pid) {
      try {
        spawnSync('taskkill', ['/PID', String(backend.pid), '/F'], { windowsHide: true });
      } catch { }
      try {
        spawnSync('taskkill', ['/IM', 'wizard-backend.exe', '/F'], { windowsHide: true });
      } catch { }
    }
  });
}

async function bootstrapApp() {
  await app.whenReady();
  openMainLogStream();
  session.defaultSession.setCertificateVerifyProc((request, callback) => {
    try {
      if (!request || !isTrustedLoopbackCertificateHost(request.hostname)) {
        callback(-3);
        return;
      }

      const expected = expectedBackendCertFingerprint || loadExpectedBackendFingerprint();
      const actual = electronCertFingerprint256(request.certificate);

      if (expected && actual && expected === actual) {
        callback(0);
        return;
      }

      appendMainLog('WARN', 'setCertificateVerifyProc_reject', {
        hostname: request.hostname,
        hasExpected: !!expected,
        actualFingerprintLen: actual.length,
      });
    } catch (error) {
      appendMainLog('WARN', 'setCertificateVerifyProc_exception', { error: String(error) });
    }
    callback(-3);
  });

  appendMainLog('INFO', 'app_ready');
  installApplicationMenu();

  session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => {
    callback(false);
  });

  try {
    await createWindow();
  } catch (error) {
    dialog.showErrorBox(
      APP_TITLE,
      `Failed to start application.\n\n${String(error?.stack || error?.message || error)}`
    );
    app.quit();
  }
}

if (process.env.NODE_ENV === 'test') {
  module.exports = {
    __test__: {
      isRunningFromUnpackedDist,
      backendBaseUrl,
      isTrustedLoopbackCertificateHost,
      electronCertFingerprint256,
      backendTransport,
      getHttpsOptionsForLocalhost,
      sanitizeClipboardText,
      isSafeExternalUrl,
      isLocalWizardUrl,
      resolveSystemProxyUrl,
      installAuthHeaders,
      installContentSecurityPolicy,
      installApplicationMenu,
      getIconPath,
      registerIpcHandlers,
      openUserGuidance,
      resetBackendTokens,
      bootstrapApp,
      createWindow,
      wireWebContentGuards,
      wireAppLifecycle,
      setBackendPort: (value) => {
        backendPort = value;
      },
      setMainWindow: (value) => {
        mainWindow = value;
      },
      resetTestState: () => {
        backend = null;
        backendPort = null;
        guardianHeaderPort = null;
        backendImageName = null;
        mainWindow = null;
        tmpRoot = null;
        isQuitting = false;
        shutdownInFlight = null;
        cspHeaderPort = null;
        expectedBackendCertFingerprint = null;
        resetBackendTokens();
      },
    },
  };
} else {
  bootstrapApp(); // NOSONAR - Electron main process is CommonJS here; top-level await would require an ESM migration.
}
