#!/usr/bin/env node
'use strict';

const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const PLATFORM_BINARIES = Object.freeze({
  'darwin-arm64': 'portctl-darwin-arm64',
  'darwin-x64': 'portctl-darwin-x86_64',
  'linux-x64': 'portctl-linux-x86_64',
  'win32-x64': 'portctl-windows-x86_64.exe',
});

const SUPPORTED_TARGETS = Object.freeze(Object.keys(PLATFORM_BINARIES));
const UNIX_FORWARDED_SIGNALS = Object.freeze(['SIGINT', 'SIGTERM', 'SIGHUP']);

function resolveBinaryName(platform = process.platform, arch = process.arch) {
  const key = `${platform}-${arch}`;
  if (!Object.prototype.hasOwnProperty.call(PLATFORM_BINARIES, key)) {
    const err = new Error(
      `Unsupported platform: ${key}. @githsoft/portctl bundles binaries for: ${SUPPORTED_TARGETS.join(', ')}.`
    );
    err.code = 'ERR_UNSUPPORTED_PLATFORM';
    throw err;
  }
  return PLATFORM_BINARIES[key];
}

function resolveBinaryPath(
  platform = process.platform,
  arch = process.arch,
  binaryDir = path.join(__dirname, '..', 'binaries')
) {
  return path.join(binaryDir, resolveBinaryName(platform, arch));
}

function sanitizeEnv(env) {
  const clean = {};
  if (!env || typeof env !== 'object') {
    return clean;
  }
  for (const [key, value] of Object.entries(env)) {
    if (typeof value === 'string') {
      clean[key] = value;
    }
  }
  return clean;
}

function getExitCodeForSignal(signal) {
  const sigNum = os.constants && os.constants.signals && os.constants.signals[signal];
  return typeof sigNum === 'number' ? 128 + sigNum : 1;
}

function launch(args = process.argv.slice(2), options = {}) {
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const env = options.env ?? process.env;
  const binaryDir = options.binaryDir ?? path.join(__dirname, '..', 'binaries');
  const existsSync = options.existsSync ?? fs.existsSync;
  const execve =
    options.execve !== undefined
      ? options.execve
      : typeof process.execve === 'function'
        ? process.execve.bind(process)
        : null;
  const spawn = options.spawn ?? childProcess.spawn;
  const stderr = options.stderr ?? process.stderr;
  const exit = options.exit ?? ((code) => process.exit(code));
  const proc = options.processObj ?? process;
  const killSelf =
    options.killSelf ??
    ((signal) => {
      proc.removeAllListeners(signal);
      proc.kill(proc.pid, signal);
    });

  let binaryPath;
  try {
    binaryPath = resolveBinaryPath(platform, arch, binaryDir);
  } catch (err) {
    stderr.write(`${err.message}\n`);
    exit(1);
    return 1;
  }

  if (!existsSync(binaryPath)) {
    stderr.write(
      `Bundled portctl binary not found at ${binaryPath} for ${platform}-${arch}.\n`
    );
    exit(1);
    return 1;
  }

  const cleanEnv = sanitizeEnv(env);

  if (platform !== 'win32' && typeof execve === 'function') {
    try {
      execve(binaryPath, ['portctl', ...args], cleanEnv);
      return 0;
    } catch (err) {
      stderr.write(`Failed to execute portctl (${binaryPath}): ${err.message}\n`);
      exit(1);
      return 1;
    }
  }

  let child;
  try {
    child = spawn(binaryPath, args, {
      argv0: 'portctl',
      stdio: 'inherit',
      env: cleanEnv,
      windowsHide: false,
    });
  } catch (err) {
    stderr.write(`Failed to spawn portctl (${binaryPath}): ${err.message}\n`);
    exit(1);
    return 1;
  }

  let settled = false;
  const handlers = [];

  function cleanup() {
    for (const [signal, handler] of handlers) {
      proc.removeListener(signal, handler);
    }
    handlers.length = 0;
  }

  if (platform === 'win32') {
    const onSigint = () => {};
    proc.on('SIGINT', onSigint);
    handlers.push(['SIGINT', onSigint]);
  } else {
    for (const signal of UNIX_FORWARDED_SIGNALS) {
      const handler = () => {
        if (child.exitCode === null && child.signalCode === null) {
          try {
            child.kill(signal);
          } catch (_) {
            // Child may have exited concurrently.
          }
        }
      };
      proc.on(signal, handler);
      handlers.push([signal, handler]);
    }
  }

  child.once('error', (err) => {
    if (settled) {
      return;
    }
    settled = true;
    cleanup();
    stderr.write(`Failed to spawn portctl (${binaryPath}): ${err.message}\n`);
    exit(1);
  });

  child.once('exit', (code, signal) => {
    if (settled) {
      return;
    }
    settled = true;
    cleanup();
    if (signal) {
      if (platform !== 'win32') {
        killSelf(signal);
      }
      exit(getExitCodeForSignal(signal));
      return;
    }
    exit(typeof code === 'number' ? code : 1);
  });

  return child;
}

module.exports = {
  PLATFORM_BINARIES,
  SUPPORTED_TARGETS,
  resolveBinaryName,
  resolveBinaryPath,
  sanitizeEnv,
  getExitCodeForSignal,
  launch,
};

if (require.main === module) {
  launch();
}
