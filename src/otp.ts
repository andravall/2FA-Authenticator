import type { Account, Algorithm } from './types.js';
import { base32ToBytes } from './encoding.js';

function algorithmName(algorithm: Algorithm): HmacImportParams['hash'] {
  return algorithm;
}

function counterBytes(counter: number | bigint): Uint8Array {
  let value = BigInt(counter);
  if (value < 0n || value > 0xffffffffffffffffn) throw new Error('Invalid counter');
  const bytes = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    bytes[i] = Number(value & 0xffn);
    value >>= 8n;
  }
  return bytes;
}

export async function hotp(
  secret: Uint8Array,
  counter: number | bigint,
  digits: 6 | 8,
  algorithm: Algorithm
): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    secret as BufferSource,
    { name: 'HMAC', hash: algorithmName(algorithm) },
    false,
    ['sign']
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, counterBytes(counter) as BufferSource));
  const offset = mac[mac.length - 1]! & 0x0f;
  const binary =
    ((mac[offset]! & 0x7f) << 24) |
    (mac[offset + 1]! << 16) |
    (mac[offset + 2]! << 8) |
    mac[offset + 3]!;
  return String(binary % 10 ** digits).padStart(digits, '0');
}

export async function otpForAccount(account: Account, timestampMs = Date.now()): Promise<string> {
  const secret = base32ToBytes(account.secret);
  const counter =
    account.type === 'hotp'
      ? (account.counter ?? 0)
      : Math.floor(timestampMs / 1000 / account.period);
  return hotp(secret, counter, account.digits, account.algorithm);
}

export async function nextOtpForAccount(account: Account, timestampMs = Date.now()): Promise<string> {
  const secret = base32ToBytes(account.secret);
  const counter =
    account.type === 'hotp'
      ? (account.counter ?? 0) + 1
      : Math.floor(timestampMs / 1000 / account.period) + 1;
  return hotp(secret, counter, account.digits, account.algorithm);
}

export function secondsRemaining(account: Account, timestampMs = Date.now()): number {
  if (account.type === 'hotp') return 0;
  const period = Math.max(1, account.period);
  return period - (Math.floor(timestampMs / 1000) % period);
}

export function formatOtpDigits(code: string, grouped: boolean): string {
  if (!grouped) return code;
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}
