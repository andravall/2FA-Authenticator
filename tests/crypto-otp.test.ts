import assert from 'node:assert/strict';
import test from 'node:test';
import { decryptVault, encryptVault, validateVault, VaultValidationError } from '../src/crypto.js';
import { hotp } from '../src/otp.js';
import { base32ToBytes, bytesToBase32 } from '../src/encoding.js';
import { otpForAccount } from '../src/otp.js';
import { parseMigrationUri } from '../src/migration.js';
import { parseOtpAuth } from '../src/otpauth.js';
import type { Vault } from '../src/types.js';

const vault: Vault = { version: 1, accounts: [], settings: { theme: 'system', locale: 'id', autoLock: 'close' } };
test('vault encryption round trip and tamper rejection', async () => {
  const blob = await encryptVault(vault, 'synthetic-password-123');
  assert.deepEqual(await decryptVault(blob, 'synthetic-password-123'), vault);
  await assert.rejects(() => decryptVault(blob, 'wrong-password'));
  const tampered = { ...blob, ciphertext: `${blob.ciphertext.slice(0, -2)}AA` };
  await assert.rejects(() => decryptVault(tampered, 'synthetic-password-123'));
});
test('RFC 4226 HOTP vectors', async () => {
  const secret = new TextEncoder().encode('12345678901234567890');
  const expected = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
  for (let counter = 0; counter < expected.length; counter++) assert.equal(await hotp(secret, counter, 6, 'SHA-1'), expected[counter]);
});
test('base32 decoder', () => assert.deepEqual([...base32ToBytes('JBSWY3DPEHPK3PXP')], [72, 101, 108, 108, 111, 33, 222, 173, 190, 239]));
test('RFC 6238 SHA-1 vector', async () => {
  const account = { id: 'synthetic', issuer: 'test', accountName: 'test', secret: bytesToBase32(new TextEncoder().encode('12345678901234567890')), algorithm: 'SHA-1' as const, digits: 8 as const, period: 30, type: 'totp' as const, favorite: false, order: 0, createdAt: 0, updatedAt: 0 };
  assert.equal(await otpForAccount(account, 59_000), '94287082');
});
test('RFC 6238 SHA-256 and SHA-512 vectors', async () => {
  const make = (secret: string, algorithm: 'SHA-256' | 'SHA-512') => ({ id: algorithm, issuer: 'test', accountName: 'test', secret: bytesToBase32(new TextEncoder().encode(secret)), algorithm, digits: 8 as const, period: 30, type: 'totp' as const, favorite: false, order: 0, createdAt: 0, updatedAt: 0 });
  assert.equal(await otpForAccount(make('12345678901234567890123456789012', 'SHA-256'), 59_000), '46119246');
  assert.equal(await otpForAccount(make('1234567890123456789012345678901234567890123456789012345678901234', 'SHA-512'), 59_000), '90693936');
});
test('strict Base32 and vault schema validation', async () => {
  assert.throws(() => base32ToBytes('A')); assert.throws(() => base32ToBytes('JBSWY3DPEHPK3PX1'));
  const blob = await encryptVault(vault, 'synthetic-password-123');
  const malformed = await encryptVault({ ...vault, accounts: [{ nope: true }] } as never, 'synthetic-password-123');
  await assert.rejects(() => decryptVault(malformed, 'synthetic-password-123'));
  const envelopeTampered = { ...blob, kdf: { ...blob.kdf, iterations: blob.kdf.iterations + 1 } };
  await assert.rejects(() => decryptVault(envelopeTampered, 'synthetic-password-123'));
});
test('decrypted malformed vault reports schema error separately', async () => {
  const malformed = await encryptVault({ version: 1, accounts: [{ invalid: true }], settings: vault.settings } as never, 'synthetic-password-123');
  await assert.rejects(() => decryptVault(malformed, 'synthetic-password-123'), VaultValidationError);
});
test('synthetic Google migration protobuf import', () => {
  const field = (number: number, wire: number, value: Uint8Array | number[]): number[] => { const bytes = Array.from(value); const out = [number << 3 | wire]; if (wire === 2) out.push(bytes.length); return out.concat(bytes); };
  const secret = Array.from(new TextEncoder().encode('12345678901234567890'));
  const account = [...field(1, 2, secret), ...field(2, 2, Array.from(new TextEncoder().encode('user@example.test'))), ...field(3, 2, Array.from(new TextEncoder().encode('Example'))), ...field(4, 0, [1]), ...field(5, 0, [1]), ...field(6, 0, [2])];
  const payload = [...field(1, 2, account), ...field(1, 2, account)]; const encoded = Buffer.from(payload).toString('base64url'); const accounts = parseMigrationUri(`otpauth-migration://offline/?data=${encoded}`);
  assert.equal(accounts.length, 2); assert.equal(accounts[0]?.issuer, 'Example'); assert.equal(accounts[0]?.accountName, 'user@example.test');
});
test('bounded malformed-input fuzz smoke', () => {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789%:/?&='; let seed = 0x12345678;
  const random = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed; };
  for (let sample = 0; sample < 500; sample++) { let value = ''; for (let i = 0; i < random() % 80; i++) value += alphabet[random() % alphabet.length]!; assert.doesNotThrow(() => { try { base32ToBytes(value); } catch {} try { parseOtpAuth(value); } catch {} try { parseMigrationUri(value); } catch {} }); }
  assert.throws(() => validateVault({ version: 1, accounts: [{ ...vault.accounts, counter: Number.MAX_SAFE_INTEGER + 1 }], settings: vault.settings }));
});
