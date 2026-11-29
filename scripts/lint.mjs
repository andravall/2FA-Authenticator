import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';

const files = (await readdir('src')).filter((file) => /\.(ts|css|html|json)$/.test(file));
const forbidden = [/\beval\s*\(/, /new Function\s*\(/, /innerHTML\s*=/, /console\.log\s*\(/];
const errors = [];
for (const file of files) {
  const text = await readFile(join('src', file), 'utf8');
  for (const pattern of forbidden) if (pattern.test(text)) errors.push(`${file}: forbidden ${pattern}`);
}
if (errors.length) { console.error(errors.join('\n')); process.exit(1); }
console.log(`lint ok: ${files.length} files`);
