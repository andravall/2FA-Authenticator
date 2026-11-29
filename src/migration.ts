import { base32ToBytes, base64UrlToBytes, bytesToBase32, bytesToBase64Url } from './encoding.js';
import type { Account, MigrationBatchMeta, MigrationParseResult } from './types.js';
import { parseOtpAuth } from './otpauth.js';

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

// Supports up to 10-byte protobuf varints (required for negative int32 batch_id in Google Authenticator mobile).
function varint(bytes: Uint8Array, state: { i: number }): number {
  let value = 0n;
  let shift = 0n;
  for (let count = 0; count < 10 && state.i < bytes.length; count++) {
    const byte = BigInt(bytes[state.i++]!);
    value |= (byte & 0x7fn) << shift;
    if ((byte & 0x80n) === 0n) {
      const signed64 = BigInt.asIntN(64, value);
      if (signed64 > BigInt(Number.MAX_SAFE_INTEGER) || signed64 < BigInt(Number.MIN_SAFE_INTEGER)) {
        return Number(BigInt.asIntN(32, value));
      }
      return Number(signed64);
    }
    shift += 7n;
  }
  throw new Error('Malformed migration protobuf');
}

function encodeVarint(value: number): number[] {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error('Invalid migration integer');
  const out: number[] = [];
  let v = value;
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v = Math.floor(v / 128);
  }
  out.push(v);
  return out;
}

function encodeBytesField(field: number, payload: Uint8Array | number[]): number[] {
  const arr = Array.from(payload);
  return [...encodeVarint((field << 3) | 2), ...encodeVarint(arr.length), ...arr];
}

function encodeVarintField(field: number, value: number): number[] {
  return [...encodeVarint((field << 3) | 0), ...encodeVarint(value)];
}

function readString(bytes: Uint8Array, state: { i: number }): string {
  const length = varint(bytes, state);
  if (length < 0 || length > 1_000_000 || state.i + length > bytes.length) {
    throw new Error('Malformed migration payload');
  }
  const text = utf8Decoder.decode(bytes.slice(state.i, state.i + length));
  state.i += length;
  return text;
}

function skip(bytes: Uint8Array, state: { i: number }, wire: number): void {
  if (wire === 0) {
    varint(bytes, state);
    return;
  }
  if (wire === 2) {
    const length = varint(bytes, state);
    if (length < 0 || length > 1_000_000 || state.i + length > bytes.length) {
      throw new Error('Malformed migration protobuf');
    }
    state.i += length;
    return;
  }
  if (wire === 5) {
    if (state.i + 4 > bytes.length) throw new Error('Malformed migration protobuf');
    state.i += 4;
    return;
  }
  if (wire === 1) {
    if (state.i + 8 > bytes.length) throw new Error('Malformed migration protobuf');
    state.i += 8;
    return;
  }
  throw new Error('Unsupported migration wire type');
}

function parseAccount(bytes: Uint8Array, now: number): Account {
  const state = { i: 0 };
  let secret: Uint8Array | undefined;
  let name = '';
  let issuer = '';
  let algorithm = 'SHA-1';
  let digits = 6;
  let type = 'totp';
  let counter = 0;

  while (state.i < bytes.length) {
    const tag = varint(bytes, state) >>> 0;
    const field = tag >>> 3;
    const wire = tag & 7;

    if (field === 1 && wire === 2) {
      const length = varint(bytes, state);
      if (length < 0 || length > 256 || state.i + length > bytes.length) {
        throw new Error('Malformed migration secret');
      }
      secret = bytes.slice(state.i, state.i + length);
      state.i += length;
    } else if (field === 2 && wire === 2) {
      name = readString(bytes, state);
    } else if (field === 3 && wire === 2) {
      issuer = readString(bytes, state);
    } else if (field === 4 && wire === 0) {
      const value = varint(bytes, state);
      if (value === 0 || value === 1) algorithm = 'SHA-1';
      else if (value === 2) algorithm = 'SHA-256';
      else if (value === 3) algorithm = 'SHA-512';
      else throw new Error('Unsupported migration algorithm');
    } else if (field === 5 && wire === 0) {
      const value = varint(bytes, state);
      if (value === 0 || value === 1) digits = 6;
      else if (value === 2) digits = 8;
      else throw new Error('Unsupported migration digits');
    } else if (field === 6 && wire === 0) {
      const value = varint(bytes, state);
      if (value === 1) type = 'hotp';
      else if (value === 0 || value === 2) type = 'totp';
      else throw new Error('Unsupported migration type');
    } else if (field === 7 && wire === 0) {
      counter = Math.max(0, varint(bytes, state));
    } else {
      skip(bytes, state, wire);
    }
  }

  if (!secret?.length) throw new Error('Migration account has no secret');

  let cleanIssuer = issuer.trim();
  let cleanName = name.trim();
  if (!cleanIssuer && cleanName.includes(':')) {
    const colon = cleanName.indexOf(':');
    cleanIssuer = cleanName.slice(0, colon).trim();
    cleanName = cleanName.slice(colon + 1).trim();
  } else if (cleanIssuer && cleanName.toLowerCase().startsWith(`${cleanIssuer.toLowerCase()}:`)) {
    cleanName = cleanName.slice(cleanIssuer.length + 1).trim();
  }

  const label = cleanIssuer ? `${cleanIssuer}:${cleanName || cleanIssuer}` : cleanName || 'Account';
  const params = new URLSearchParams();
  params.set('secret', bytesToBase32(secret));
  if (cleanIssuer) params.set('issuer', cleanIssuer);
  params.set('algorithm', algorithm.replace('-', ''));
  params.set('digits', String(digits));
  if (type === 'hotp') params.set('counter', String(counter));
  return parseOtpAuth(`otpauth://${type}/${encodeURIComponent(label)}?${params.toString()}`, now);
}

export function parseMigrationPayload(input: string, now = Date.now()): MigrationParseResult {
  let url: URL;
  try {
    url = new URL(input.trim());
  } catch {
    throw new Error('Invalid migration URI');
  }
  if (url.protocol !== 'otpauth-migration:' || url.hostname !== 'offline') {
    throw new Error('Invalid migration URI');
  }
  const encoded = url.searchParams.get('data');
  if (!encoded || encoded.length > 2_000_000) {
    throw new Error('Migration payload too large or malformed');
  }

  let raw: Uint8Array;
  try {
    raw = base64UrlToBytes(encoded);
  } catch {
    throw new Error('Migration payload too large or malformed');
  }

  const accounts: Account[] = [];
  const meta: MigrationBatchMeta = { version: 1, batchSize: 1, batchIndex: 0, batchId: 0 };
  const state = { i: 0 };

  while (state.i < raw.length) {
    const tag = varint(raw, state) >>> 0;
    const field = tag >>> 3;
    const wire = tag & 7;
    if (field === 1 && wire === 2) {
      const length = varint(raw, state);
      if (length < 0 || length > 1_000_000 || state.i + length > raw.length) {
        throw new Error('Malformed migration payload');
      }
      if (accounts.length >= 1000) throw new Error('Too many migration accounts');
      accounts.push(parseAccount(raw.slice(state.i, state.i + length), now));
      state.i += length;
    } else if (field === 2 && wire === 0) {
      meta.version = varint(raw, state);
    } else if (field === 3 && wire === 0) {
      meta.batchSize = Math.max(1, varint(raw, state));
    } else if (field === 4 && wire === 0) {
      meta.batchIndex = Math.max(0, varint(raw, state));
    } else if (field === 5 && wire === 0) {
      meta.batchId = varint(raw, state);
    } else {
      skip(raw, state, wire);
    }
  }

  if (!accounts.length) throw new Error('Migration has no accounts');
  return { accounts, meta };
}

export function parseMigrationUri(input: string, now = Date.now()): Account[] {
  return parseMigrationPayload(input, now).accounts;
}

function encodeAccountParameters(account: Account): number[] {
  const secretBytes = base32ToBytes(account.secret);
  const name = account.accountName || account.issuer || 'Account';
  const algorithmEnum = account.algorithm === 'SHA-256' ? 2 : account.algorithm === 'SHA-512' ? 3 : 1;
  const digitsEnum = account.digits === 8 ? 2 : 1;
  const typeEnum = account.type === 'hotp' ? 1 : 2;

  const out: number[] = [
    ...encodeBytesField(1, secretBytes),
    ...encodeBytesField(2, utf8Encoder.encode(name)),
    ...(account.issuer ? encodeBytesField(3, utf8Encoder.encode(account.issuer)) : []),
    ...encodeVarintField(4, algorithmEnum),
    ...encodeVarintField(5, digitsEnum),
    ...encodeVarintField(6, typeEnum)
  ];
  if (account.type === 'hotp') {
    out.push(...encodeVarintField(7, account.counter ?? 0));
  }
  return out;
}

export function buildMigrationUris(accounts: Account[], maxPerBatch = 10): string[] {
  if (!accounts.length) throw new Error('No accounts to export');
  const cappedBatch = Math.max(1, Math.min(20, maxPerBatch));
  const chunks: number[][][] = [];
  let current: number[][] = [];
  let currentBytes = 0;

  for (const account of accounts) {
    const encodedAccount = encodeBytesField(1, encodeAccountParameters(account));
    if (current.length > 0 && (current.length >= cappedBatch || currentBytes + encodedAccount.length > 1200)) {
      chunks.push(current);
      current = [];
      currentBytes = 0;
    }
    current.push(encodedAccount);
    currentBytes += encodedAccount.length;
  }
  if (current.length) chunks.push(current);

  const rand = new Uint32Array(1);
  crypto.getRandomValues(rand);
  const batchId = (rand[0]! & 0x7fffffff) || 1;
  const batchSize = chunks.length;

  return chunks.map((chunk, batchIndex) => {
    const payload: number[] = [];
    for (const item of chunk) payload.push(...item);
    payload.push(...encodeVarintField(2, 1));
    payload.push(...encodeVarintField(3, batchSize));
    payload.push(...encodeVarintField(4, batchIndex));
    payload.push(...encodeVarintField(5, batchId));
    return `otpauth-migration://offline/?data=${bytesToBase64Url(new Uint8Array(payload))}`;
  });
}
