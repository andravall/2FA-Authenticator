import type { Account, DraftState, EncryptedDraft, EncryptedVault, KdfParams, ResolvedSettings, Settings, Vault } from './types.js';
import { base32ToBytes, base64ToBytes, bytesToBase64 } from './encoding.js';

export const DEFAULT_KDF: KdfParams = { name: 'PBKDF2', hash: 'SHA-256', iterations: 600_000 };
export const QUICK_KDF: KdfParams = { name: 'PBKDF2', hash: 'SHA-256', iterations: 100_000 };

const MIN_ITERATIONS = 100_000;
const MAX_ITERATIONS = 2_000_000;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export class VaultValidationError extends Error {}

export const DEFAULT_RESOLVED_SETTINGS: ResolvedSettings = {
  theme: 'system',
  locale: 'id',
  autoLock: 'close',
  showTimer: true,
  hideCodes: false,
  showNextCode: true,
  groupedCodes: true,
  compactMode: false,
  tapToCopy: true,
  defaultSort: 'custom'
};

export function resolveSettings(settings?: Partial<Settings>): ResolvedSettings {
  return {
    theme: settings?.theme ?? DEFAULT_RESOLVED_SETTINGS.theme,
    locale: settings?.locale ?? DEFAULT_RESOLVED_SETTINGS.locale,
    autoLock: settings?.autoLock ?? DEFAULT_RESOLVED_SETTINGS.autoLock,
    showTimer: settings?.showTimer ?? DEFAULT_RESOLVED_SETTINGS.showTimer,
    hideCodes: settings?.hideCodes ?? DEFAULT_RESOLVED_SETTINGS.hideCodes,
    showNextCode: settings?.showNextCode ?? DEFAULT_RESOLVED_SETTINGS.showNextCode,
    groupedCodes: settings?.groupedCodes ?? DEFAULT_RESOLVED_SETTINGS.groupedCodes,
    compactMode: settings?.compactMode ?? DEFAULT_RESOLVED_SETTINGS.compactMode,
    tapToCopy: settings?.tapToCopy ?? DEFAULT_RESOLVED_SETTINGS.tapToCopy,
    defaultSort: settings?.defaultSort ?? DEFAULT_RESOLVED_SETTINGS.defaultSort
  };
}

export function generateQuickKey(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const encoded = bytesToBase64(bytes);
  bytes.fill(0);
  return encoded;
}

function assertKdf(kdf: KdfParams): void {
  if (
    kdf.name !== 'PBKDF2' ||
    kdf.hash !== 'SHA-256' ||
    !Number.isSafeInteger(kdf.iterations) ||
    kdf.iterations < MIN_ITERATIONS ||
    kdf.iterations > MAX_ITERATIONS
  ) {
    throw new Error('Unsupported or unsafe KDF parameters');
  }
}

function aadFor(blob: Pick<EncryptedVault, 'format' | 'version' | 'kdf' | 'salt' | 'iv'>): Uint8Array {
  return encoder.encode(
    JSON.stringify({
      format: blob.format,
      version: blob.version,
      kdf: {
        name: blob.kdf.name,
        hash: blob.kdf.hash,
        iterations: blob.kdf.iterations
      },
      salt: blob.salt,
      iv: blob.iv
    })
  );
}

async function deriveKey(password: string, salt: Uint8Array, kdf: KdfParams): Promise<CryptoKey> {
  assertKdf(kdf);
  const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt as BufferSource, iterations: kdf.iterations, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encryptVault(
  vault: Vault,
  password: string,
  kdf: KdfParams = DEFAULT_KDF
): Promise<EncryptedVault> {
  if (!password) throw new Error('Password required');
  assertKdf(kdf);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt, kdf);
  const plaintext = encoder.encode(JSON.stringify(vault));
  const envelope = {
    format: 'private-authenticator-v1' as const,
    version: 2 as const,
    kdf,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv)
  };
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aadFor(envelope) as BufferSource },
      key,
      plaintext
    )
  );
  plaintext.fill(0);
  return { ...envelope, ciphertext: bytesToBase64(ciphertext) };
}

export async function decryptVault(blob: unknown, password: string): Promise<Vault> {
  if (!blob || typeof blob !== 'object') throw new Error('Invalid encrypted vault');
  const value = blob as Partial<EncryptedVault>;
  if (
    value.format !== 'private-authenticator-v1' ||
    (value.version !== 1 && value.version !== 2) ||
    !value.kdf ||
    !value.salt ||
    !value.iv ||
    !value.ciphertext
  ) {
    throw new Error('Unsupported vault format');
  }
  assertKdf(value.kdf);
  const salt = base64ToBytes(value.salt);
  const iv = base64ToBytes(value.iv);
  const ciphertext = base64ToBytes(value.ciphertext);
  if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 16 || ciphertext.length > 8_000_000) {
    throw new Error('Invalid encrypted vault sizes');
  }
  const key = await deriveKey(password, salt, value.kdf);
  try {
    const plaintext = new Uint8Array(
      await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: iv as BufferSource,
          ...(value.version === 2 ? { additionalData: aadFor(value as EncryptedVault) } : {})
        },
        key,
        ciphertext as BufferSource
      )
    );
    try {
      let parsed: unknown;
      try {
        parsed = JSON.parse(decoder.decode(plaintext));
      } catch {
        throw new Error('Invalid vault plaintext');
      }
      try {
        return validateVault(parsed);
      } catch {
        throw new VaultValidationError('Vault data is invalid or incompatible');
      }
    } finally {
      plaintext.fill(0);
    }
  } catch (error) {
    if (error instanceof VaultValidationError) throw error;
    throw new Error('Incorrect password or corrupted vault');
  }
}

function assertOptionalBool(value: unknown, label: string): void {
  if (value !== undefined && typeof value !== 'boolean') {
    throw new Error(`Invalid ${label}`);
  }
}

export function validateVault(value: unknown): Vault {
  if (!value || typeof value !== 'object') throw new Error('Invalid vault data');
  const vault = value as Partial<Vault>;
  if (vault.version !== 1 || !Array.isArray(vault.accounts) || !vault.settings || vault.accounts.length > 10_000) {
    throw new Error('Invalid vault schema');
  }
  const settings = vault.settings as Partial<Settings>;
  if (
    !['system', 'light', 'dark'].includes(settings.theme ?? '') ||
    !['id', 'en', 'es', 'fr', 'de', 'pt', 'ja', 'ko', 'zh', 'ar'].includes(settings.locale ?? '') ||
    !['close', 'browser-close', 1, 5, 10, 15, 30].includes(settings.autoLock as never)
  ) {
    throw new Error('Invalid vault settings');
  }
  assertOptionalBool(settings.showTimer, 'showTimer');
  assertOptionalBool(settings.hideCodes, 'hideCodes');
  assertOptionalBool(settings.showNextCode, 'showNextCode');
  assertOptionalBool(settings.groupedCodes, 'groupedCodes');
  assertOptionalBool(settings.compactMode, 'compactMode');
  assertOptionalBool(settings.tapToCopy, 'tapToCopy');
  if (settings.defaultSort !== undefined && !['custom', 'alpha', 'created'].includes(settings.defaultSort)) {
    throw new Error('Invalid defaultSort');
  }

  const seen = new Set<string>();
  const accounts = vault.accounts.map((raw) => {
    if (!raw || typeof raw !== 'object') throw new Error('Invalid account');
    const account = raw as Partial<Account>;
    if (
      typeof account.id !== 'string' ||
      account.id.length < 1 ||
      account.id.length > 100 ||
      seen.has(account.id) ||
      typeof account.issuer !== 'string' ||
      account.issuer.length > 200 ||
      typeof account.accountName !== 'string' ||
      account.accountName.length > 300 ||
      typeof account.secret !== 'string' ||
      typeof account.favorite !== 'boolean' ||
      typeof account.order !== 'number' ||
      !Number.isSafeInteger(account.order) ||
      typeof account.createdAt !== 'number' ||
      typeof account.updatedAt !== 'number' ||
      !Number.isFinite(account.createdAt) ||
      !Number.isFinite(account.updatedAt) ||
      !['SHA-1', 'SHA-256', 'SHA-512'].includes(account.algorithm ?? '') ||
      (account.digits !== 6 && account.digits !== 8) ||
      !['totp', 'hotp'].includes(account.type ?? '') ||
      typeof account.period !== 'number' ||
      !Number.isSafeInteger(account.period) ||
      account.period < 1 ||
      account.period > 3600
    ) {
      throw new Error('Invalid account schema');
    }
    const secret = base32ToBytes(account.secret);
    if (secret.length < 5 || secret.length > 128) throw new Error('Invalid secret length');
    if (
      account.type === 'hotp' &&
      (account.counter === undefined || !Number.isSafeInteger(account.counter) || account.counter < 0)
    ) {
      throw new Error('Invalid HOTP counter');
    }
    seen.add(account.id);
    return account as Account;
  });

  return { version: 1, accounts, settings: settings as Settings };
}

export interface PreparedDraftCipher {
  kdf: KdfParams;
  salt: string;
  key: CryptoKey;
}

function draftAadFor(blob: Pick<EncryptedDraft, 'format' | 'version' | 'kdf' | 'salt' | 'iv'>): Uint8Array {
  return encoder.encode(
    JSON.stringify({
      format: blob.format,
      version: blob.version,
      kdf: {
        name: blob.kdf.name,
        hash: blob.kdf.hash,
        iterations: blob.kdf.iterations
      },
      salt: blob.salt,
      iv: blob.iv
    })
  );
}

export async function prepareDraftCipher(
  password: string,
  kdf: KdfParams = QUICK_KDF
): Promise<PreparedDraftCipher> {
  if (!password) throw new Error('Password required');
  assertKdf(kdf);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveKey(password, salt, kdf);
  return { kdf, salt: bytesToBase64(salt), key };
}

export async function encryptDraftWithCipher(
  draft: DraftState,
  cipher: PreparedDraftCipher
): Promise<EncryptedDraft> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = encoder.encode(JSON.stringify(draft));
  const envelope = {
    format: 'private-authenticator-draft-v1' as const,
    version: 1 as const,
    kdf: cipher.kdf,
    salt: cipher.salt,
    iv: bytesToBase64(iv)
  };
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: draftAadFor(envelope) as BufferSource },
      cipher.key,
      plaintext
    )
  );
  plaintext.fill(0);
  return { ...envelope, ciphertext: bytesToBase64(ciphertext) };
}

function isValidDraftScreen(value: unknown): value is DraftState['screen'] {
  return (
    value === 'screen-main' ||
    value === 'screen-add' ||
    value === 'screen-import-preview' ||
    value === 'screen-transfer' ||
    value === 'screen-settings'
  );
}

export function validateDraft(value: unknown): DraftState {
  if (!value || typeof value !== 'object') throw new Error('Invalid draft');
  const d = value as Partial<DraftState>;
  if (
    d.version !== 1 ||
    typeof d.savedAt !== 'number' ||
    !Number.isFinite(d.savedAt) ||
    !isValidDraftScreen(d.screen) ||
    !['all', 'favorite', 'totp', 'hotp'].includes(String(d.filter)) ||
    typeof d.search !== 'string' ||
    d.search.length > 500 ||
    !['custom', 'alpha', 'created'].includes(String(d.sort)) ||
    !['qr', 'manual', 'paste'].includes(String(d.addTab)) ||
    !['import', 'export'].includes(String(d.transferMode)) ||
    !['google-qr', 'otpauth-qr', 'files', 'backup'].includes(String(d.exportTab)) ||
    !d.manual ||
    typeof d.manual !== 'object' ||
    typeof d.uriText !== 'string' ||
    d.uriText.length > 2_000_000 ||
    !d.qrQueue ||
    typeof d.qrQueue !== 'object'
  ) {
    throw new Error('Invalid draft schema');
  }
  return d as DraftState;
}

export async function decryptDraft(blob: unknown, password: string): Promise<DraftState | null> {
  if (!blob || typeof blob !== 'object' || !password) return null;
  const value = blob as Partial<EncryptedDraft>;
  if (
    value.format !== 'private-authenticator-draft-v1' ||
    value.version !== 1 ||
    !value.kdf ||
    !value.salt ||
    !value.iv ||
    !value.ciphertext
  ) {
    return null;
  }
  try {
    assertKdf(value.kdf);
    const salt = base64ToBytes(value.salt);
    const iv = base64ToBytes(value.iv);
    const ciphertext = base64ToBytes(value.ciphertext);
    if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 16 || ciphertext.length > 4_000_000) {
      return null;
    }
    const key = await deriveKey(password, salt, value.kdf);
    const plaintext = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: iv as BufferSource, additionalData: draftAadFor(value as EncryptedDraft) as BufferSource },
        key,
        ciphertext as BufferSource
      )
    );
    try {
      const parsed = JSON.parse(decoder.decode(plaintext));
      return validateDraft(parsed);
    } finally {
      plaintext.fill(0);
    }
  } catch {
    return null;
  }
}
