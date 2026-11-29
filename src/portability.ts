import type { Account, Algorithm, OtpType, ParsedImportBundle } from './types.js';
import { createManualAccount, buildOtpAuthUri, parseOtpAuth } from './otpauth.js';
import { parseMigrationPayload } from './migration.js';

const MAX_IMPORT_TEXT_BYTES = 10_000_000;
const MAX_IMPORT_ACCOUNTS = 1000;

function normalizeAlgorithm(raw: unknown): Algorithm {
  const value = String(raw ?? 'SHA1').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (value === 'SHA256') return 'SHA-256';
  if (value === 'SHA512') return 'SHA-512';
  if (value === 'SHA1' || value === '') return 'SHA-1';
  throw new Error('Unsupported algorithm');
}

function normalizeDigits(raw: unknown): 6 | 8 {
  const num = Number(raw ?? 6);
  if (num === 6 || num === 8) return num;
  throw new Error('Unsupported digits');
}

function normalizePeriod(raw: unknown): number {
  const num = Number(raw ?? 30);
  if (!Number.isSafeInteger(num) || num < 1 || num > 3600) return 30;
  return num;
}

function normalizeType(raw: unknown): OtpType {
  const value = String(raw ?? 'totp').toLowerCase();
  if (value === 'hotp') return 'hotp';
  if (value === 'totp' || value === '') return 'totp';
  throw new Error('Unsupported OTP type');
}

export function isEncryptedBackupObject(parsed: unknown): boolean {
  if (!parsed || typeof parsed !== 'object') return false;
  const obj = parsed as Record<string, unknown>;
  return (
    obj.format === 'private-authenticator-v1' &&
    typeof obj.ciphertext === 'string' &&
    typeof obj.salt === 'string' &&
    typeof obj.iv === 'string'
  );
}

function tryPushAccount(
  accounts: Account[],
  createFn: () => Account,
  counters: { skipped: number }
): void {
  if (accounts.length >= MAX_IMPORT_ACCOUNTS) throw new Error('IMPORT_TOO_MANY');
  try {
    accounts.push(createFn());
  } catch {
    counters.skipped++;
  }
}

function parseJsonImport(parsed: unknown, now: number): ParsedImportBundle {
  if (!parsed || typeof parsed !== 'object') throw new Error('IMPORT_INVALID_FORMAT');
  const counters = { skipped: 0 };
  const accounts: Account[] = [];

  if (Array.isArray(parsed)) {
    for (const item of parsed.slice(0, MAX_IMPORT_ACCOUNTS + 200)) {
      if (!item || typeof item !== 'object') {
        counters.skipped++;
        continue;
      }
      const row = item as Record<string, unknown>;
      if (typeof row.uri === 'string' && row.uri.startsWith('otpauth://')) {
        tryPushAccount(accounts, () => parseOtpAuth(row.uri as string, now), counters);
      } else if (typeof row.secret === 'string') {
        tryPushAccount(
          accounts,
          () =>
            createManualAccount(
              {
                issuer: String(row.issuer ?? row.service ?? ''),
                accountName: String(row.accountName ?? row.name ?? row.label ?? row.account ?? ''),
                secret: String(row.secret),
                type: normalizeType(row.type),
                algorithm: normalizeAlgorithm(row.algorithm),
                digits: normalizeDigits(row.digits),
                period: normalizePeriod(row.period),
                counter: typeof row.counter === 'number' ? row.counter : 0
              },
              now
            ),
          counters
        );
      } else {
        counters.skipped++;
      }
    }
    if (!accounts.length) throw new Error('IMPORT_EMPTY');
    return { format: 'universal-json', accounts, skipped: counters.skipped };
  }

  const obj = parsed as Record<string, unknown>;

  // Aegis JSON format
  if (obj.db !== undefined) {
    if (typeof obj.db === 'string') {
      throw new Error('AEGIS_ENCRYPTED_UNSUPPORTED');
    }
    if (obj.db && typeof obj.db === 'object' && Array.isArray((obj.db as Record<string, unknown>).entries)) {
      const entries = (obj.db as { entries: unknown[] }).entries;
      for (const rawEntry of entries.slice(0, MAX_IMPORT_ACCOUNTS + 200)) {
        if (!rawEntry || typeof rawEntry !== 'object') {
          counters.skipped++;
          continue;
        }
        const entry = rawEntry as Record<string, unknown>;
        const info = (entry.info && typeof entry.info === 'object' ? entry.info : {}) as Record<string, unknown>;
        const typeStr = String(entry.type ?? 'totp').toLowerCase();
        if (typeStr !== 'totp' && typeStr !== 'hotp') {
          counters.skipped++;
          continue;
        }
        tryPushAccount(
          accounts,
          () =>
            createManualAccount(
              {
                issuer: String(entry.issuer ?? ''),
                accountName: String(entry.name ?? ''),
                secret: String(info.secret ?? ''),
                type: typeStr as OtpType,
                algorithm: normalizeAlgorithm(info.algo),
                digits: normalizeDigits(info.digits),
                period: normalizePeriod(info.period),
                counter: typeof info.counter === 'number' ? info.counter : 0
              },
              now
            ),
          counters
        );
      }
      if (!accounts.length) throw new Error('IMPORT_EMPTY');
      return { format: 'aegis-json', accounts, skipped: counters.skipped };
    }
  }

  // 2FAS JSON format
  if (Array.isArray(obj.services)) {
    if (typeof obj.servicesEncrypted === 'string' && obj.servicesEncrypted.length > 0 && !obj.services.length) {
      throw new Error('TWOFAS_ENCRYPTED_UNSUPPORTED');
    }
    for (const rawService of obj.services.slice(0, MAX_IMPORT_ACCOUNTS + 200)) {
      if (!rawService || typeof rawService !== 'object') {
        counters.skipped++;
        continue;
      }
      const service = rawService as Record<string, unknown>;
      const otp = (service.otp && typeof service.otp === 'object' ? service.otp : {}) as Record<string, unknown>;
      const rawLink = typeof otp.link === 'string' ? otp.link : '';
      if (rawLink.startsWith('otpauth://')) {
        tryPushAccount(accounts, () => parseOtpAuth(rawLink, now), counters);
        continue;
      }
      const tokenType = String(otp.tokenType ?? 'TOTP').toLowerCase();
      if (tokenType !== 'totp' && tokenType !== 'hotp') {
        counters.skipped++;
        continue;
      }
      tryPushAccount(
        accounts,
        () =>
          createManualAccount(
            {
              issuer: String(otp.issuer ?? service.name ?? ''),
              accountName: String(otp.account ?? otp.label ?? service.name ?? ''),
              secret: String(service.secret ?? ''),
              type: tokenType as OtpType,
              algorithm: normalizeAlgorithm(otp.algorithm),
              digits: normalizeDigits(otp.digits),
              period: normalizePeriod(otp.period),
              counter: typeof otp.counter === 'number' ? otp.counter : 0
            },
            now
          ),
        counters
      );
    }
    if (!accounts.length) throw new Error('IMPORT_EMPTY');
    return { format: '2fas-json', accounts, skipped: counters.skipped };
  }

  // Bitwarden / Vaultwarden JSON export
  if (Array.isArray(obj.items)) {
    if (obj.encrypted === true) throw new Error('BITWARDEN_ENCRYPTED_UNSUPPORTED');
    for (const rawItem of obj.items.slice(0, MAX_IMPORT_ACCOUNTS + 500)) {
      if (!rawItem || typeof rawItem !== 'object') continue;
      const item = rawItem as Record<string, unknown>;
      const login = (item.login && typeof item.login === 'object' ? item.login : null) as Record<string, unknown> | null;
      const totp = login && typeof login.totp === 'string' ? login.totp.trim() : '';
      if (!totp) continue;
      if (totp.startsWith('otpauth://')) {
        tryPushAccount(accounts, () => parseOtpAuth(totp, now), counters);
      } else {
        tryPushAccount(
          accounts,
          () =>
            createManualAccount(
              {
                issuer: String(item.name ?? ''),
                accountName: String(login?.username ?? item.name ?? ''),
                secret: totp,
                type: 'totp',
                algorithm: 'SHA-1',
                digits: 6,
                period: 30
              },
              now
            ),
          counters
        );
      }
    }
    if (!accounts.length) throw new Error('IMPORT_EMPTY');
    return { format: 'bitwarden-json', accounts, skipped: counters.skipped };
  }

  // Generic / Universal JSON { accounts: [...] }
  if (Array.isArray(obj.accounts)) {
    const inner = parseJsonImport(obj.accounts, now);
    return { ...inner, format: 'universal-json' };
  }

  throw new Error('IMPORT_INVALID_FORMAT');
}

export function parseAnyImportText(rawInput: string, now = Date.now()): ParsedImportBundle {
  if (rawInput.length > MAX_IMPORT_TEXT_BYTES) throw new Error('IMPORT_FILE_TOO_LARGE');
  const trimmed = rawInput.trim();
  if (!trimmed) throw new Error('IMPORT_EMPTY');

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error('IMPORT_INVALID_JSON');
    }
    if (isEncryptedBackupObject(parsed)) {
      throw new Error('ENCRYPTED_BACKUP_DETECTED');
    }
    return parseJsonImport(parsed, now);
  }

  const lines = trimmed
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));

  if (!lines.length) throw new Error('IMPORT_EMPTY');

  const accounts: Account[] = [];
  let skipped = 0;
  let sawMigration = false;
  let sawOtpAuth = false;
  let lastMigrationMeta: ParsedImportBundle['migrationMeta'];

  for (const line of lines) {
    if (line.startsWith('otpauth-migration://')) {
      sawMigration = true;
      const res = parseMigrationPayload(line, now);
      lastMigrationMeta = res.meta;
      for (const acc of res.accounts) {
        if (accounts.length >= MAX_IMPORT_ACCOUNTS) throw new Error('IMPORT_TOO_MANY');
        accounts.push(acc);
      }
    } else if (line.startsWith('otpauth://')) {
      sawOtpAuth = true;
      if (accounts.length >= MAX_IMPORT_ACCOUNTS) throw new Error('IMPORT_TOO_MANY');
      try {
        accounts.push(parseOtpAuth(line, now));
      } catch {
        skipped++;
      }
    } else if (lines.length === 1) {
      throw new Error('IMPORT_INVALID_URI');
    } else {
      skipped++;
    }
  }

  if (!accounts.length) throw new Error('IMPORT_EMPTY');

  return {
    format: sawMigration && !sawOtpAuth ? 'google-migration' : 'otpauth',
    accounts,
    skipped,
    ...(sawMigration && !sawOtpAuth && lastMigrationMeta ? { migrationMeta: lastMigrationMeta } : {})
  };
}

export function exportOtpAuthText(accounts: Account[]): string {
  return accounts.map((account) => buildOtpAuthUri(account)).join('\n');
}

export function exportUniversalJson(accounts: Account[]): string {
  return JSON.stringify(
    {
      format: 'universal-otp-v1',
      exportedAt: new Date().toISOString(),
      count: accounts.length,
      accounts: accounts.map((acc) => ({
        issuer: acc.issuer,
        accountName: acc.accountName,
        secret: acc.secret,
        type: acc.type,
        algorithm: acc.algorithm,
        digits: acc.digits,
        period: acc.period,
        ...(acc.type === 'hotp' ? { counter: acc.counter ?? 0 } : {})
      }))
    },
    null,
    2
  );
}

export function exportAegisJson(accounts: Account[]): string {
  return JSON.stringify(
    {
      version: 1,
      header: {
        slots: null,
        params: null
      },
      db: {
        version: 2,
        entries: accounts.map((acc) => ({
          type: acc.type,
          uuid: acc.id,
          name: acc.accountName,
          issuer: acc.issuer,
          note: '',
          favorite: acc.favorite,
          icon: null,
          info: {
            secret: acc.secret,
            algo: acc.algorithm.replace('-', ''),
            digits: acc.digits,
            ...(acc.type === 'totp' ? { period: acc.period } : { counter: acc.counter ?? 0 })
          }
        }))
      }
    },
    null,
    2
  );
}
