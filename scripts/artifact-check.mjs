import { readdir } from 'node:fs/promises';
import { join } from 'node:path';

async function collectFiles(dir, prefix = '') {
  const entries = await readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      files.push(...(await collectFiles(join(dir, entry.name), rel)));
    } else {
      files.push(rel);
    }
  }
  return files;
}

const expected = new Set([
  'manifest.json',
  'popup.html',
  'popup.js',
  'styles.css',
  'fonts/space-grotesk-400.woff2',
  'fonts/space-grotesk-500.woff2',
  'fonts/space-grotesk-600.woff2',
  'fonts/space-grotesk-700.woff2',
  'fonts/jetbrains-mono-500.woff2',
  'fonts/jetbrains-mono-600.woff2',
  'fonts/jetbrains-mono-700.woff2',
  'icons/icon-16.png',
  'icons/icon-32.png',
  'icons/icon-48.png',
  'icons/icon-128.png'
]);

const actual = new Set(await collectFiles('dist'));
if (actual.size !== expected.size || [...expected].some((name) => !actual.has(name))) {
  throw new Error(`unexpected dist files: ${[...actual].sort().join(', ')}`);
}
console.log('artifact check ok: dist contains only runtime files');
