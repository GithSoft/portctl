'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const {
  resolveBinaryName,
  resolveBinaryPath,
  sanitizeEnv,
  launch,
} = require('../bin/portctl.cjs');

function createBufferStream() {
  let text = '';
  return {
    write(chunk) {
      text += String(chunk);
    },
    get text() {
      return text;
    },
  };
}

test('resolveBinaryName maps all supported platform/arch pairs', () => {
  assert.equal(resolveBinaryName('darwin', 'arm64'), 'portctl-darwin-arm64');
  assert.equal(resolveBinaryName('darwin', 'x64'), 'portctl-darwin-x86_64');
  assert.equal(resolveBinaryName('linux', 'x64'), 'portctl-linux-x86_64');
  assert.equal(resolveBinaryName('win32', 'x64'), 'portctl-windows-x86_64.exe');
});

test('resolveBinaryName throws clear error for unsupported targets', () => {
  for (const [platform, arch] of [
    ['linux', 'arm64'],
    ['win32', 'arm64'],
    ['freebsd', 'x64'],
    ['darwin', 'ia32'],
  ]) {
    assert.throws(
      () => resolveBinaryName(platform, arch),
      (err) => {
        assert.equal(err.code, 'ERR_UNSUPPORTED_PLATFORM');
        assert.match(err.message, new RegExp(`${platform}-${arch}`));
        assert.match(err.message, /darwin-arm64/);
        assert.match(err.message, /win32-x64/);
        return true;
      }
    );
  }
});

test('resolveBinaryPath joins binaryDir and platform binary name', () => {
  const result = resolveBinaryPath('linux', 'x64', '/opt/portctl/binaries');
  assert.equal(result, path.join('/opt/portctl/binaries', 'portctl-linux-x86_64'));
});

test('sanitizeEnv drops undefined values and preserves strings', () => {
  assert.deepEqual(sanitizeEnv({ A: '1', B: undefined, C: '', D: 42 }), {
    A: '1',
    C: '',
  });
});

test('launch reports unsupported platform and exits 1 without invoking execve or spawn', () => {
  const stderr = createBufferStream();
  let exitCode = null;
  let called = false;

  launch(['--help'], {
    platform: 'linux',
    arch: 'arm64',
    stderr,
    exit: (code) => {
      exitCode = code;
    },
    execve: () => {
      called = true;
    },
    spawn: () => {
      called = true;
    },
  });

  assert.equal(called, false);
  assert.equal(exitCode, 1);
  assert.match(stderr.text, /Unsupported platform: linux-arm64/);
});

test('launch reports missing binary and exits 1', () => {
  const stderr = createBufferStream();
  let exitCode = null;
  let called = false;

  launch(['--version'], {
    platform: 'darwin',
    arch: 'arm64',
    binaryDir: '/missing/binaries',
    existsSync: () => false,
    stderr,
    exit: (code) => {
      exitCode = code;
    },
    execve: () => {
      called = true;
    },
    spawn: () => {
      called = true;
    },
  });

  assert.equal(called, false);
  assert.equal(exitCode, 1);
  assert.match(stderr.text, /Bundled portctl binary not found/);
  assert.match(stderr.text, /darwin-arm64/);
});

test('launch uses execve on Unix when available and passes sanitized env', () => {
  const stderr = createBufferStream();
  let execCall = null;
  let spawnCalled = false;

  const status = launch(['list', '--json'], {
    platform: 'linux',
    arch: 'x64',
    binaryDir: '/pkg/binaries',
    env: { PORTCTL_HOME: '/tmp/home', UNDEF_VAR: undefined },
    existsSync: () => true,
    stderr,
    exit: () => {
      assert.fail('exit should not be called when execve succeeds');
    },
    execve: (file, args, env) => {
      execCall = { file, args, env };
    },
    spawn: () => {
      spawnCalled = true;
    },
  });

  assert.equal(status, 0);
  assert.equal(spawnCalled, false);
  assert.equal(stderr.text, '');
  const expectedPath = path.join('/pkg/binaries', 'portctl-linux-x86_64');
  assert.deepEqual(execCall, {
    file: expectedPath,
    args: ['portctl', 'list', '--json'],
    env: { PORTCTL_HOME: '/tmp/home' },
  });
});

test('launch reports execve failure and exits 1', () => {
  const stderr = createBufferStream();
  let exitCode = null;

  launch(['doctor'], {
    platform: 'darwin',
    arch: 'x64',
    binaryDir: '/pkg/binaries',
    existsSync: () => true,
    stderr,
    exit: (code) => {
      exitCode = code;
    },
    execve: () => {
      throw new Error('EACCES: permission denied');
    },
  });

  assert.equal(exitCode, 1);
  assert.match(stderr.text, /Failed to execute portctl/);
  assert.match(stderr.text, /EACCES/);
});

test('launch uses direct spawn on Windows even if execve is present', () => {
  const child = new EventEmitter();
  child.exitCode = null;
  child.signalCode = null;
  const fakeProc = new EventEmitter();
  const stderr = createBufferStream();
  let spawnCall = null;
  let exitCode = null;
  let execveCalled = false;

  launch(['get', 'api'], {
    platform: 'win32',
    arch: 'x64',
    binaryDir: '/pkg/binaries',
    env: { FOO: 'bar', SKIP: undefined },
    existsSync: () => true,
    stderr,
    processObj: fakeProc,
    exit: (code) => {
      exitCode = code;
    },
    execve: () => {
      execveCalled = true;
    },
    spawn: (file, args, opts) => {
      spawnCall = { file, args, opts };
      return child;
    },
  });

  assert.equal(execveCalled, false);
  assert.deepEqual(spawnCall, {
    file: path.join('/pkg/binaries', 'portctl-windows-x86_64.exe'),
    args: ['get', 'api'],
    opts: { argv0: 'portctl', stdio: 'inherit', env: { FOO: 'bar' }, windowsHide: false },
  });

  assert.equal(fakeProc.listenerCount('SIGINT'), 1);
  child.emit('exit', 7, null);
  assert.equal(exitCode, 7);
  assert.equal(fakeProc.listenerCount('SIGINT'), 0);
});

test('launch Unix spawn fallback forwards signals and handles spawn error', () => {
  const child = new EventEmitter();
  child.exitCode = null;
  child.signalCode = null;
  const forwarded = [];
  child.kill = (sig) => forwarded.push(sig);
  const fakeProc = new EventEmitter();
  const stderr = createBufferStream();
  let killedSelf = null;
  let exitCode = null;

  let spawnOpts = null;

  launch(['run', '--', 'app'], {
    platform: 'linux',
    arch: 'x64',
    binaryDir: '/pkg/binaries',
    existsSync: () => true,
    execve: null,
    stderr,
    processObj: fakeProc,
    killSelf: (sig) => {
      killedSelf = sig;
    },
    exit: (code) => {
      exitCode = code;
    },
    spawn: (_file, _args, opts) => {
      spawnOpts = opts;
      return child;
    },
  });

  assert.equal(spawnOpts.argv0, 'portctl');

  fakeProc.emit('SIGTERM');
  assert.deepEqual(forwarded, ['SIGTERM']);

  child.emit('exit', null, 'SIGTERM');
  assert.equal(killedSelf, 'SIGTERM');
  assert.equal(exitCode, 128 + os.constants.signals.SIGTERM);
  assert.equal(fakeProc.listenerCount('SIGTERM'), 0);
  assert.equal(fakeProc.listenerCount('SIGINT'), 0);
  assert.equal(fakeProc.listenerCount('SIGHUP'), 0);

  const errChild = new EventEmitter();
  errChild.exitCode = null;
  errChild.signalCode = null;
  const errProc = new EventEmitter();
  const errStderr = createBufferStream();
  let errExit = null;

  launch(['status'], {
    platform: 'darwin',
    arch: 'arm64',
    binaryDir: '/pkg/binaries',
    existsSync: () => true,
    execve: null,
    stderr: errStderr,
    processObj: errProc,
    exit: (code) => {
      errExit = code;
    },
    spawn: () => errChild,
  });

  errChild.emit('error', new Error('ENOENT'));
  errChild.emit('exit', 0, null);
  assert.equal(errExit, 1);
  assert.match(errStderr.text, /Failed to spawn portctl/);
  assert.equal(errProc.listenerCount('SIGTERM'), 0);
});

if (process.platform !== 'win32' && typeof process.execve === 'function') {
  test('real launcher preserves args, env, stdout, stderr, and exit code via execve', (t) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'portctl-npm-test-'));
    t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    const binDir = path.join(tmpDir, 'binaries');
    fs.mkdirSync(binDir);
    const binName = resolveBinaryName(process.platform, process.arch);
    const fakeBin = path.join(binDir, binName);
    fs.writeFileSync(
      fakeBin,
      '#!/bin/sh\nprintf "out:%s:%s\\n" "$TEST_ENV" "$*"\nprintf "err:ok\\n" >&2\nexit 23\n',
      { mode: 0o755 }
    );

    const script = [
      `const { launch } = require(${JSON.stringify(path.resolve(__dirname, '../bin/portctl.cjs'))});`,
      `launch(['alpha', 'beta'], { binaryDir: ${JSON.stringify(binDir)} });`,
    ].join('\n');

    const res = spawnSync(process.execPath, ['-e', script], {
      env: { ...process.env, TEST_ENV: 'hello' },
      encoding: 'utf8',
    });

    assert.equal(res.status, 23);
    assert.equal(res.stdout, 'out:hello:alpha beta\n');
    assert.equal(res.stderr, 'err:ok\n');
  });
}
