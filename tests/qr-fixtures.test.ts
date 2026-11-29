import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import qr from 'qrcode-generator';
import jsQRModule from 'jsqr';
import { parseMigrationUri } from '../src/migration.js';
import { parseOtpAuth } from '../src/otpauth.js';

const fixtures = JSON.parse(readFileSync('tests/fixtures/qr/fixtures.json', 'utf8')) as Array<{ id: string; payload: string }>;
const jsQR = jsQRModule as unknown as (data: Uint8ClampedArray, width: number, height: number, options?: { inversionAttempts?: 'dontInvert' | 'onlyInvert' | 'attemptBoth' | 'invertFirst' }) => { data: string } | null;
function pixels(payload: string): { data: Uint8ClampedArray; width: number; height: number } { const code = qr(0, 'M'); code.addData(payload); code.make(); const modules = code.getModuleCount(); const quiet = 4; const size = modules + quiet * 2; const data = new Uint8ClampedArray(size * size * 4); data.fill(255); for (let y = 0; y < modules; y++) for (let x = 0; x < modules; x++) { const value = code.isDark(y, x) ? 0 : 255; const offset = ((y + quiet) * size + x + quiet) * 4; data[offset] = value; data[offset + 1] = value; data[offset + 2] = value; data[offset + 3] = 255; } return { data, width: size, height: size }; }
test('jsQR decodes every synthetic fixture payload from RGBA pixels', () => { for (const fixture of fixtures) { const image = pixels(fixture.payload); const result = jsQR(image.data, image.width, image.height, { inversionAttempts: 'attemptBoth' }); assert.equal(result?.data, fixture.payload, fixture.id); } });
test('synthetic QR payloads reach strict parsers', () => { for (const fixture of fixtures.slice(0, 10)) { if (fixture.payload.startsWith('otpauth-migration://')) assert.ok(parseMigrationUri(fixture.payload).length > 0, fixture.id); else assert.ok(parseOtpAuth(fixture.payload), fixture.id); } for (const fixture of fixtures.slice(10)) { assert.throws(() => parseOtpAuth(fixture.payload), fixture.id); } });
