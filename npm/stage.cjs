#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const REQUIRED_BINARIES = Object.freeze([
  { name: 'portctl-darwin-arm64', mode: 0o755 },
  { name: 'portctl-darwin-x86_64', mode: 0o755 },
  { name: 'portctl-linux-x86_64', mode: 0o755 },
  { name: 'portctl-windows-x86_64.exe', mode: 0o644 },
]);

function parseCargoVersion(cargoToml) {
  let inPackage = false;
  for (const rawLine of cargoToml.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const sectionMatch = line.match(/^\[([^\]]+)\]$/);
    if (sectionMatch) {
      inPackage = sectionMatch[1].trim() === 'package';
      continue;
    }
    if (!inPackage) {
      continue;
    }
    const versionMatch = line.match(/^version\s*=\s*"([^"]+)"(?:\s*#.*)?$/);
    if (versionMatch) {
      return versionMatch[1];
    }
  }
  throw new Error('Could not find [package] version in Cargo.toml.');
}

function assertNonEmptyFile(filePath, label) {
  let stat;
  try {
    stat = fs.statSync(filePath);
  } catch (err) {
    throw new Error(`Missing ${label}: ${filePath}`);
  }
  if (!stat.isFile()) {
    throw new Error(`Expected ${label} to be a regular file: ${filePath}`);
  }
  if (stat.size === 0) {
    throw new Error(`Expected ${label} to be non-empty: ${filePath}`);
  }
  return stat;
}

function copyFileWithMode(src, dest, mode) {
  fs.copyFileSync(src, dest);
  fs.chmodSync(dest, mode);
}

function stagePackage({ repoRoot, distDir, tag, outDir }) {
  if (!distDir) {
    throw new Error('Usage: node npm/stage.cjs <dist-dir> [v<version>]');
  }

  let distStat;
  try {
    distStat = fs.statSync(distDir);
  } catch (err) {
    throw new Error(`Distribution directory not found: ${distDir}`);
  }
  if (!distStat.isDirectory()) {
    throw new Error(`Distribution path is not a directory: ${distDir}`);
  }

  const cargoPath = path.join(repoRoot, 'Cargo.toml');
  const pkgPath = path.join(repoRoot, 'npm', 'package.json');
  const readmePath = path.join(repoRoot, 'npm', 'README.md');
  const launcherPath = path.join(repoRoot, 'npm', 'bin', 'portctl.cjs');
  const licensePath = path.join(repoRoot, 'LICENSE');

  assertNonEmptyFile(cargoPath, 'Cargo.toml');
  assertNonEmptyFile(pkgPath, 'npm/package.json');
  assertNonEmptyFile(readmePath, 'npm/README.md');
  assertNonEmptyFile(launcherPath, 'npm/bin/portctl.cjs');
  assertNonEmptyFile(licensePath, 'LICENSE');

  const cargoVersion = parseCargoVersion(fs.readFileSync(cargoPath, 'utf8'));
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));

  if (pkg.version !== cargoVersion) {
    throw new Error(
      `Version mismatch: npm/package.json is ${pkg.version}, Cargo.toml is ${cargoVersion}.`
    );
  }

  if (tag !== undefined && tag !== '') {
    const expectedTag = `v${cargoVersion}`;
    if (tag !== expectedTag) {
      throw new Error(`Tag mismatch: expected ${expectedTag}, got ${tag}.`);
    }
  }

  const binarySources = REQUIRED_BINARIES.map((entry) => {
    const src = path.join(distDir, entry.name);
    assertNonEmptyFile(src, `binary ${entry.name}`);
    return { ...entry, src };
  });

  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(outDir, 'bin'), { recursive: true });
  fs.mkdirSync(path.join(outDir, 'binaries'), { recursive: true });

  copyFileWithMode(pkgPath, path.join(outDir, 'package.json'), 0o644);
  copyFileWithMode(readmePath, path.join(outDir, 'README.md'), 0o644);
  copyFileWithMode(licensePath, path.join(outDir, 'LICENSE'), 0o644);
  copyFileWithMode(launcherPath, path.join(outDir, 'bin', 'portctl.cjs'), 0o755);

  for (const entry of binarySources) {
    copyFileWithMode(entry.src, path.join(outDir, 'binaries', entry.name), entry.mode);
  }

  return {
    outDir,
    name: pkg.name,
    version: cargoVersion,
    binaries: binarySources.map((entry) => entry.name),
  };
}

function main(argv = process.argv.slice(2)) {
  if (argv.length < 1 || argv.length > 2) {
    throw new Error('Usage: node npm/stage.cjs <dist-dir> [v<version>]');
  }
  const repoRoot = path.resolve(__dirname, '..');
  const distDir = path.resolve(process.cwd(), argv[0]);
  const tag = argv[1];
  const outDir = path.join(repoRoot, 'target', 'npm-package');

  const result = stagePackage({ repoRoot, distDir, tag, outDir });
  console.log(
    `Staged ${result.name}@${result.version} into ${path.relative(repoRoot, result.outDir)} (${result.binaries.length} binaries).`
  );
}

module.exports = {
  REQUIRED_BINARIES,
  parseCargoVersion,
  assertNonEmptyFile,
  stagePackage,
};

if (require.main === module) {
  try {
    main();
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }
}
