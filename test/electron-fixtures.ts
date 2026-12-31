import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { buildAsar } from './fixtures/asar.js';
import type { AsarEntries } from './fixtures/asar.js';

/**
 * Fixture secrets used by electron adapter tests. Tests assert that none of
 * these raw strings appear anywhere in serialized tool results.
 */
export const FIXTURE_SECRETS = {
  aws: 'AKIAFAKEFIXTURE12345',
  google: 'AIzaFAKEFIXTURE0123456789abcdefghijklmn',
  stripe: 'sk_live_FAKE0123456789abcdef',
  github: 'ghp_FAKEFIXTURE0123456789abcdefgh',
  slack: 'xoxb-1234567890-1234567890-FAKEfixture',
  jwt: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.FAKEsignatureFAKEsignature123456',
  genericValue: 'FAKEVALUE_1234567890',
  pemBody: 'MIIEowIBAAKCAQEAfakefakefakefakefakefakefakefakefake',
  nodeModules: 'ghp_NODEMODULESFAKE0123456789abcdef',
} as const;

/** Raw values that must never appear in serialized results. */
export const RAW_FIXTURE_SECRETS: readonly string[] = Object.values(FIXTURE_SECRETS);

export const FIXTURE_PEM_HEADER = '-----BEGIN RSA PRIVATE KEY-----';
export const FIXTURE_PEM_END = '-----END RSA PRIVATE KEY-----';

const VULNERABLE_MAIN_JS = [
  "const { app, BrowserWindow, shell, session, autoUpdater } = require('electron');",
  "const https = require('https');",
  '',
  'app.whenReady().then(() => {',
  '  const win = new BrowserWindow({',
  '    width: 1000,',
  '    webPreferences: {',
  '      nodeIntegration: true,',
  '      contextIsolation: false,',
  '      sandbox: false,',
  '      webSecurity: false,',
  '      allowRunningInsecureContent: true,',
  '      enableRemoteModule: true,',
  "      preload: './preload.js',",
  '    },',
  '  });',
  "  win.loadURL('http://insecure.example.com/login');",
  '',
  "  app.on('certificate-error', (event, _webContents, _url, _error, _certificate, callback) => {",
  '    event.preventDefault();',
  '    callback(true);',
  '  });',
  '  session.defaultSession.setCertificateVerifyProc((_request, callback) => callback(0));',
  '  const agent = new https.Agent({ rejectUnauthorized: false });',
  '',
  "  ipcMain.on('open-link', (_event, target) => {",
  '    shell.openExternal(target);',
  '  });',
  "  shell.openExternal('http://example.com/help');",
  '',
  "  autoUpdater.setFeedURL({ url: 'http://updates.example.com/feed' });",
  '  autoUpdater.allowDowngrade = true;',
  '  autoUpdater.checkForUpdates();',
  '});',
].join('\n');

const VULNERABLE_PRELOAD_JS = [
  "const { contextBridge, ipcRenderer } = require('electron');",
  "const shell = require('electron').shell;",
  "const fs = require('fs');",
  "const childProcess = require('child_process');",
  '',
  "contextBridge.exposeInMainWorld('api', {",
  '  ipcRenderer,',
  '  send: (channel, data) => ipcRenderer.send(channel, data),',
  '  invoke: (channel, ...args) => ipcRenderer.invoke(channel, ...args),',
  '  shell,',
  '  fs,',
  '  child_process: childProcess,',
  '});',
].join('\n');

const VULNERABLE_RENDERER_JS = [
  "const { contextBridge } = require('electron');",
  '',
  "const awsAccessKeyId = '" + FIXTURE_SECRETS.aws + "';",
  "const googleApiKey = '" + FIXTURE_SECRETS.google + "';",
  "const stripeKey = '" + FIXTURE_SECRETS.stripe + "';",
  "const githubToken = '" + FIXTURE_SECRETS.github + "';",
  "const slackToken = '" + FIXTURE_SECRETS.slack + "';",
  "const jwtToken = '" + FIXTURE_SECRETS.jwt + "';",
  "const apiKey = '" + FIXTURE_SECRETS.genericValue + "';",
  "const privateKey = '" +
    FIXTURE_PEM_HEADER +
    '\\n' +
    FIXTURE_SECRETS.pemBody +
    '\\n' +
    FIXTURE_PEM_END +
    "';",
  '',
  "window.addEventListener('DOMContentLoaded', () => {",
  "  document.getElementById('app').textContent = 'ready';",
  '});',
].join('\n');

const VULNERABLE_INDEX_HTML = [
  '<!doctype html>',
  '<html>',
  '  <head>',
  '    <meta charset="utf-8" />',
  '    <title>Vulnerable Electron App</title>',
  '  </head>',
  '  <body><div id="app"></div><script src="renderer.js"></script></body>',
  '</html>',
].join('\n');

const VULNERABLE_WEAK_HTML = [
  '<!doctype html>',
  '<html>',
  '  <head>',
  '    <meta http-equiv="Content-Security-Policy" content="default-src *; script-src \'self\' \'unsafe-inline\'" />',
  '    <title>Weak CSP</title>',
  '  </head>',
  '  <body><div id="weak"></div></body>',
  '</html>',
].join('\n');

const VULNERABLE_PACKAGE_JSON = [
  '{',
  '  "name": "vuln-electron-app",',
  '  "version": "1.0.0",',
  '  "main": "dist/main.js",',
  '  "dependencies": {',
  '    "electron": "^31.0.0",',
  '    "electron-updater": "^6.1.0"',
  '  }',
  '}',
].join('\n');

/** Unpacked electron-app fixture that triggers every electron detector category. */
export const VULNERABLE_FILES: Record<string, string> = {
  'package.json': VULNERABLE_PACKAGE_JSON,
  'index.html': VULNERABLE_INDEX_HTML,
  'weak.html': VULNERABLE_WEAK_HTML,
  'dist/main.js': VULNERABLE_MAIN_JS,
  'dist/preload.js': VULNERABLE_PRELOAD_JS,
  'dist/renderer.js': VULNERABLE_RENDERER_JS,
};

const CLEAN_MAIN_JS = [
  "const { app, BrowserWindow, shell, session, autoUpdater } = require('electron');",
  '',
  'app.whenReady().then(() => {',
  '  const win = new BrowserWindow({',
  '    width: 1000,',
  '    webPreferences: {',
  '      nodeIntegration: false,',
  '      contextIsolation: true,',
  '      sandbox: true,',
  '      webSecurity: true,',
  '      allowRunningInsecureContent: false,',
  '      enableRemoteModule: false,',
  "      preload: './preload.js',",
  '    },',
  '  });',
  "  win.webContents.on('will-navigate', (event, url) => {",
  "    if (!url.startsWith('https://')) event.preventDefault();",
  '  });',
  "  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));",
  '  session.defaultSession.setPermissionRequestHandler((_webContents, _permission, callback) => {',
  '    callback(false);',
  '  });',
  "  win.loadURL('https://app.example.com/');",
  "  shell.openExternal('https://example.com/docs');",
  '',
  "  autoUpdater.setFeedURL({ url: 'https://updates.example.com/feed' });",
  '  autoUpdater.allowDowngrade = false;',
  '  verifyUpdateSignature();',
  '  autoUpdater.checkForUpdates();',
  '});',
].join('\n');

const CLEAN_PRELOAD_JS = [
  "const { contextBridge, ipcRenderer } = require('electron');",
  '',
  "contextBridge.exposeInMainWorld('api', {",
  "  loadSettings: () => ipcRenderer.invoke('settings:load'),",
  "  saveSettings: (values) => ipcRenderer.invoke('settings:save', values),",
  '});',
].join('\n');

const CLEAN_INDEX_HTML = [
  '<!doctype html>',
  '<html>',
  '  <head>',
  '    <meta charset="utf-8" />',
  '    <meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'" />',
  '    <title>Clean Electron App</title>',
  '  </head>',
  '  <body><div id="app"></div><script src="renderer.js"></script></body>',
  '</html>',
].join('\n');

const CLEAN_PACKAGE_JSON = [
  '{',
  '  "name": "clean-electron-app",',
  '  "version": "1.0.0",',
  '  "main": "dist/main.js",',
  '  "dependencies": {',
  '    "electron": "^31.0.0",',
  '    "electron-updater": "^6.1.0"',
  '  }',
  '}',
].join('\n');

/** Hardened electron-app fixture that produces no risky electron observations. */
export const CLEAN_FILES: Record<string, string> = {
  'package.json': CLEAN_PACKAGE_JSON,
  'index.html': CLEAN_INDEX_HTML,
  'dist/main.js': CLEAN_MAIN_JS,
  'dist/preload.js': CLEAN_PRELOAD_JS,
};

export const NODE_MODULES_EVIL_FILES: Record<string, string> = {
  'node_modules/evil/index.js': [
    "const { BrowserWindow } = require('electron');",
    "const apiKey = '" + FIXTURE_SECRETS.nodeModules + "';",
    'const win = new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });',
    'const options = { rejectUnauthorized: false };',
  ].join('\n'),
};

export const GIT_HOOK_EVIL_FILES: Record<string, string> = {
  '.git/hooks/pre-commit.js': "const token = '" + FIXTURE_SECRETS.github + "';\n",
};

/** Minimal PNG-like binary asset (contains NUL bytes and a non-text extension). */
export const LOGO_PNG_BYTES = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
]);

/** ASAR entries for the vulnerable fixture (text files + binary asset + node_modules trap). */
export function vulnerableAsarEntries(): AsarEntries {
  return {
    ...VULNERABLE_FILES,
    'assets/logo.png': LOGO_PNG_BYTES,
    ...NODE_MODULES_EVIL_FILES,
  };
}

/** ASAR entries for the clean fixture. */
export function cleanAsarEntries(): AsarEntries {
  return { ...CLEAN_FILES };
}

const tempDirs: string[] = [];

/** Create a temp directory populated with fixture files; tracked for cleanup. */
export function createFixtureDir(files: Record<string, string | Buffer>): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'ward-electron-test-'));
  tempDirs.push(dir);
  for (const [relativePath, content] of Object.entries(files)) {
    const absolutePath = path.join(dir, relativePath);
    mkdirSync(path.dirname(absolutePath), { recursive: true });
    writeFileSync(absolutePath, content);
  }
  return dir;
}

/** Create a temp directory containing one ASAR archive built from entries. */
export function createAsarFixture(
  files: AsarEntries,
  fileName = 'app.asar',
): { dir: string; path: string; buffer: Buffer } {
  const buffer = buildAsar(files);
  const dir = mkdtempSync(path.join(tmpdir(), 'ward-electron-asar-'));
  tempDirs.push(dir);
  const archivePath = path.join(dir, fileName);
  writeFileSync(archivePath, buffer);
  return { dir, path: archivePath, buffer };
}

/** Remove every temp directory created by these fixture helpers. */
export function cleanupFixtureDirs(): void {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
}
