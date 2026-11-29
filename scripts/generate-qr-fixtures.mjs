import qr from 'qrcode-generator';
import { mkdir, writeFile, rm } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';

const dir = 'tests/fixtures/qr'; await mkdir(dir, { recursive: true });
const b32 = (bytes) => { const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let buffer = 0; let bits = 0; let out = ''; for (const byte of bytes) { buffer = (buffer << 8) | byte; bits += 8; while (bits >= 5) { bits -= 5; out += chars[(buffer >>> bits) & 31]; } } if (bits) out += chars[(buffer << (5 - bits)) & 31]; return out; };
const secret = (text) => b32(new TextEncoder().encode(text));
const uri = (type, issuer, account, sec, algorithm = 'SHA1', digits = 6, extra = '') => `otpauth://${type}/${encodeURIComponent(`${issuer}:${account}`)}?secret=${sec}&issuer=${encodeURIComponent(issuer)}&algorithm=${algorithm}&digits=${digits}${extra}`;
const v = (value) => { const bytes = []; let n = value; do { let byte = n & 127; n >>>= 7; if (n) byte |= 128; bytes.push(byte); } while (n); return bytes; };
const field = (number, wire, data) => [number << 3 | wire, ...(wire === 2 ? [...v(data.length), ...data] : v(data))];
const utf8 = (value) => [...new TextEncoder().encode(value)];
const account = ({ issuer, name, secretBytes, algorithm = 1, digits = 1, type = 2, counter = 0 }) => [...field(1, 2, secretBytes), ...field(2, 2, utf8(name)), ...field(3, 2, utf8(issuer)), ...field(4, 0, algorithm), ...field(5, 0, digits), ...field(6, 0, type), ...(type === 1 ? field(7, 0, counter) : [])];
const bytes = (text) => [...new TextEncoder().encode(text)];
const b64url = (value) => Buffer.from(value).toString('base64url');
const migration = (accounts, index = 0, batchSize = 1, batchId = 77) => `otpauth-migration://offline/?data=${b64url([...accounts.flatMap((item) => field(1, 2, item)), ...field(2, 0, 1), ...field(3, 0, batchSize), ...field(4, 0, index), ...field(5, 0, batchId)])}`;
const s1 = bytes('synthetic-authenticator-secret-01'); const s2 = bytes('synthetic-authenticator-secret-02'); const s3 = bytes('synthetic-authenticator-secret-03');
const records = [
  ['01-totp-sha1', uri('totp', 'Synthetic', 'sha1@example.test', secret(s1))],
  ['02-totp-sha256', uri('totp', 'Synthetic', 'sha256@example.test', secret(s2), 'SHA256')],
  ['03-totp-sha512', uri('totp', 'Synthetic', 'sha512@example.test', secret(s3), 'SHA512')],
  ['04-totp-8-digits', uri('totp', 'Synthetic', 'eight@example.test', secret(s1), 'SHA1', 8)],
  ['05-hotp', uri('hotp', 'Synthetic', 'hotp@example.test', secret(s2), 'SHA1', 6, '&counter=4')],
];
const m1 = account({ issuer: 'Synthetic', name: 'migration-one@example.test', secretBytes: s1 }); const m2 = account({ issuer: 'Synthetic', name: 'migration-two@example.test', secretBytes: s2, algorithm: 2, digits: 2 });
records.push(['06-google-migration-single', migration([m1])], ['07-google-migration-multiple', migration([m1, m2])], ['08-google-migration-batch-1', migration([m1], 0, 2, 88)], ['09-google-migration-batch-2', migration([m2], 1, 2, 88)]);
records.push(['10-duplicate-account', records[0][1]], ['11-invalid-otpauth', 'otpauth://totp/Synthetic:invalid?secret=NOT-BASE32&issuer=Synthetic'], ['12-malformed-migration', 'otpauth-migration://offline/?data=@@@not-base64@@@'], ['13-non-otp-qr', 'not-otp-payload']);
const metadata = [];
for (const [name, payload] of records) { const code = qr(0, 'M'); code.addData(payload); code.make(); const gif = join(dir, `${name}.gif`); const png = join(dir, `${name}.png`); await writeFile(gif, Buffer.from(code.createDataURL(8, 4).split(',')[1], 'base64')); execFileSync('sips', ['-s', 'format', 'png', gif, '--out', png], { stdio: 'ignore' }); await rm(gif); metadata.push({ id: name, file: `${name}.png`, payload }); }
await writeFile(join(dir, 'fixtures.json'), `${JSON.stringify(metadata, null, 2)}\n`);
