import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';

const manifest = JSON.parse(await readFile('dist/manifest.json', 'utf8'));
const permissions = manifest.permissions ?? [];
if (permissions.some((p) => ['tabs', 'history', 'cookies', 'scripting', 'webRequest', 'unlimitedStorage'].includes(p))) throw new Error('broad permission');
if (manifest.host_permissions?.length) throw new Error('host permission present');
const files = await readdir('dist');
for (const file of files) {
  if (!/\.(js|html|css)$/.test(file)) continue;
  const text = await readFile(join('dist', file), 'utf8');
  for (const pattern of [/https?:\/\//i, /\b(fetch|XMLHttpRequest|WebSocket|sendBeacon)\b/, /\beval\s*\(/, /new Function\s*\(/, /console\.log\s*\(/]) {
    if (pattern.test(text)) throw new Error(`${file}: prohibited pattern ${pattern}`);
  }
}
console.log('security check ok: local-only bundle, minimal permissions');
