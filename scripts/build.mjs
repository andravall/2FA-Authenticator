import { build } from 'esbuild';
import { cp, mkdir, rm } from 'node:fs/promises';

await rm('dist', { recursive: true, force: true });
await mkdir('dist', { recursive: true });
await build({
  entryPoints: ['src/app.ts'],
  bundle: true,
  format: 'iife',
  platform: 'browser',
  target: ['chrome109'],
  outfile: 'dist/popup.js',
  minify: process.env.NODE_ENV === 'production',
  sourcemap: process.env.NODE_ENV === 'production' ? false : 'inline',
  legalComments: 'none'
});
await Promise.all([
  cp('src/popup.html', 'dist/popup.html'),
  cp('src/styles.css', 'dist/styles.css'),
  cp('src/manifest.json', 'dist/manifest.json'),
  cp('src/fonts', 'dist/fonts', { recursive: true }),
  cp('src/icons', 'dist/icons', { recursive: true })
]);
