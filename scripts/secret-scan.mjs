import { readFile, readdir } from 'node:fs/promises';
const files = [];
async function walk(dir) { for (const name of await readdir(dir, { withFileTypes: true })) { if (['node_modules', 'dist', '.git'].includes(name.name)) continue; const path = `${dir}/${name.name}`; if (name.isDirectory()) await walk(path); else files.push(path); } }
await walk('.');
const patterns = [/AKIA[0-9A-Z]{16}/, /-----BEGIN (?:RSA|OPENSSH|EC) PRIVATE KEY-----/, /(?:secret|password)\s*[:=]\s*['"][^'"]{16,}/i];
for (const file of files) { const value = await readFile(file, 'utf8'); for (const pattern of patterns) if (pattern.test(value) && !file.includes('tests/')) throw new Error(`possible secret in ${file}`); }
console.log(`secret scan ok: ${files.length} files`);
