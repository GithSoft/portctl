import { readFileSync, realpathSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const WEBSITE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export const DOC_MAPPINGS = [
  {
    source: '../docs/ROADMAP.md',
    target: './src/content/docs/reference/roadmap.md',
  },
  {
    source: '../docs/cloudflare-tunnel.md',
    target: './src/content/docs/guides/cloudflare-tunnel.md',
  },
];

function normalizeNewlines(text) {
  return text.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
}

export function extractFrontmatter(markdown, fileLabel = 'target') {
  const normalized = normalizeNewlines(markdown);
  const match = normalized.match(/^---\n[\s\S]*?\n---(?=\n|$)/);
  if (!match) {
    throw new Error(`Missing YAML frontmatter in ${fileLabel}`);
  }
  return match[0];
}

export function stripLeadingH1(markdown) {
  const normalized = normalizeNewlines(markdown);
  const withoutH1 = normalized
    .replace(/^(?:\n*)#[\t ]+[^\n]*(?:\n+|$)/, '')
    .replace(/^\n+/, '');
  if (withoutH1.length > 0 && !withoutH1.endsWith('\n')) {
    return `${withoutH1}\n`;
  }
  return withoutH1;
}

export function syncDocFile(sourcePath, targetPath) {
  const sourceRaw = readFileSync(sourcePath, 'utf8');
  const targetRaw = readFileSync(targetPath, 'utf8');

  const frontmatter = extractFrontmatter(targetRaw, targetPath);
  const body = stripLeadingH1(sourceRaw);
  const nextContent = body ? `${frontmatter}\n\n${body}` : `${frontmatter}\n`;

  if (targetRaw === nextContent) {
    return false;
  }

  writeFileSync(targetPath, nextContent, 'utf8');
  return true;
}

export function syncAllDocs(baseDir = WEBSITE_DIR, mappings = DOC_MAPPINGS) {
  for (const { source, target } of mappings) {
    const sourcePath = path.resolve(baseDir, source);
    const targetPath = path.resolve(baseDir, target);
    syncDocFile(sourcePath, targetPath);
  }
}

const isDirectRun =
  Boolean(process.argv[1]) &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));

if (isDirectRun) {
  syncAllDocs();
}
