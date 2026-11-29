import type { Account, Algorithm, OtpType } from './types.js';
import { base32ToBytes, bytesToBase32, normalizeBase32Input } from './encoding.js';

function stringParam(params: URLSearchParams, key: string, fallback = ''): string {
  const value = params.get(key);
  return value === null ? fallback : value;
}

export interface ManualAccountInput {
  issuer: string;
  accountName: string;
  secret: string;
  type: OtpType;
  algorithm: Algorithm;
  digits: 6 | 8;
  period: number;
  counter?: number;
}

export function createManualAccount(input: ManualAccountInput, now = Date.now()): Account {
  const issuer = input.issuer.trim().slice(0, 200);
  const accountName = input.accountName.trim().slice(0, 300);
  if (!issuer || !accountName) {
    throw new Error('Issuer and account are required');
  }
  const secretBytes = base32ToBytes(normalizeBase32Input(input.secret));
  if (secretBytes.length < 5 || secretBytes.length > 128) {
    throw new Error('Secret length unsupported');
  }
  if (!['SHA-1', 'SHA-256', 'SHA-512'].includes(input.algorithm)) {
    throw new Error('Unsupported algorithm');
  }
  if (input.digits !== 6 && input.digits !== 8) {
    throw new Error('Unsupported digits');
  }
  if (!Number.isSafeInteger(input.period) || input.period < 1 || input.period > 3600) {
    throw new Error('Invalid period');
  }
  const counter = input.type === 'hotp' ? (input.counter ?? 0) : undefined;
  if (input.type === 'hotp' && (counter === undefined || !Number.isSafeInteger(counter) || counter < 0)) {
    throw new Error('Invalid HOTP counter');
  }
  return {
    id: crypto.randomUUID(),
    issuer,
    accountName,
    secret: bytesToBase32(secretBytes),
    algorithm: input.algorithm,
    digits: input.digits,
    period: input.period,
    type: input.type,
    counter,
    favorite: false,
    order: now,
    createdAt: now,
    updatedAt: now
  };
}

export function parseOtpAuth(input: string, now = Date.now()): Account {
  let url: URL;
  try {
    url = new URL(input.trim());
  } catch {
    throw new Error('Invalid otpauth URI');
  }
  const type = url.protocol === 'otpauth:' ? url.hostname : '';
  if (type !== 'totp' && type !== 'hotp') throw new Error('Unsupported OTP type');
  const secret = normalizeBase32Input(stringParam(url.searchParams, 'secret'));
  const secretBytes = base32ToBytes(secret);
  if (secretBytes.length < 5 || secretBytes.length > 128) throw new Error('Secret length unsupported');

  const algorithmValue = stringParam(url.searchParams, 'algorithm', 'SHA1').toUpperCase();
  const algorithm =
    algorithmValue === 'SHA1' || algorithmValue === 'SHA-1'
      ? 'SHA-1'
      : algorithmValue === 'SHA256' || algorithmValue === 'SHA-256'
        ? 'SHA-256'
        : algorithmValue === 'SHA512' || algorithmValue === 'SHA-512'
          ? 'SHA-512'
          : algorithmValue;
  if (!['SHA-1', 'SHA-256', 'SHA-512'].includes(algorithm)) throw new Error('Unsupported algorithm');

  const digitsValue = Number(stringParam(url.searchParams, 'digits', '6'));
  if (digitsValue !== 6 && digitsValue !== 8) throw new Error('Unsupported digits');

  const counter = type === 'hotp' ? Number(stringParam(url.searchParams, 'counter', '0')) : undefined;
  if (type === 'hotp' && (counter === undefined || !Number.isSafeInteger(counter) || counter < 0)) {
    throw new Error('Invalid HOTP counter');
  }

  let label: string;
  try {
    label = decodeURIComponent(url.pathname.slice(1));
  } catch {
    throw new Error('Invalid account label');
  }
  const split = label.indexOf(':');
  const labelIssuer = split >= 0 ? label.slice(0, split).trim() : '';
  const queryIssuer = stringParam(url.searchParams, 'issuer', labelIssuer).trim();
  if (labelIssuer && queryIssuer && labelIssuer !== queryIssuer) throw new Error('Issuer mismatch');
  const issuer = queryIssuer;
  const accountName = (split >= 0 ? label.slice(split + 1) : label).trim();
  if (issuer.length > 200 || accountName.length > 300) throw new Error('Account metadata too long');

  const period = Number(stringParam(url.searchParams, 'period', '30'));
  if (!Number.isSafeInteger(period) || period < 1 || period > 3600) throw new Error('Invalid period');

  return {
    id: crypto.randomUUID(),
    issuer,
    accountName,
    secret: bytesToBase32(secretBytes),
    algorithm: algorithm as Algorithm,
    digits: digitsValue as 6 | 8,
    period,
    type: type as OtpType,
    counter,
    favorite: false,
    order: now,
    createdAt: now,
    updatedAt: now
  };
}

export function buildOtpAuthUri(account: Account): string {
  const cleanName = account.accountName.trim();
  const cleanIssuer = account.issuer.trim();
  const label = cleanIssuer ? `${cleanIssuer}:${cleanName}` : cleanName;
  const params = new URLSearchParams();
  params.set('secret', account.secret);
  if (cleanIssuer) params.set('issuer', cleanIssuer);
  params.set('algorithm', account.algorithm.replace('-', ''));
  params.set('digits', String(account.digits));
  if (account.type === 'hotp') {
    params.set('counter', String(account.counter ?? 0));
  } else if (account.period !== 30) {
    params.set('period', String(account.period));
  }
  return `otpauth://${account.type}/${encodeURIComponent(label)}?${params.toString()}`;
}
