import type { EncryptedDraft, EncryptedVault, ProtectionMode } from './types.js';

const VAULT_KEY = 'encryptedVault';
const QUICK_KEY = 'quickUnlockKey';
const MODE_KEY = 'protectionMode';
const DRAFT_KEY = 'encryptedDraft';
const SESSION_UNLOCK_KEY = 'sessionUnlockState';

export interface SessionUnlockState {
  password: string;
  expiresAt: number | null;
}

export interface VaultStorageState {
  blob: EncryptedVault | null;
  quickKey: string | null;
  protectionMode: ProtectionMode | null;
}

export async function loadVaultBlob(): Promise<EncryptedVault | null> {
  const result = await chrome.storage.local.get(VAULT_KEY);
  return (result[VAULT_KEY] as EncryptedVault | undefined) ?? null;
}

export async function saveVaultBlob(blob: EncryptedVault): Promise<void> {
  await chrome.storage.local.set({ [VAULT_KEY]: blob });
}

export async function clearVaultBlob(): Promise<void> {
  await chrome.storage.local.remove(VAULT_KEY);
}

export async function loadQuickKey(): Promise<string | null> {
  const result = await chrome.storage.local.get(QUICK_KEY);
  const value = result[QUICK_KEY];
  return typeof value === 'string' && value.length >= 32 ? value : null;
}

export async function saveQuickKey(key: string): Promise<void> {
  await chrome.storage.local.set({ [QUICK_KEY]: key });
}

export async function clearQuickKey(): Promise<void> {
  await chrome.storage.local.remove(QUICK_KEY);
}

export async function loadVaultStorageState(): Promise<VaultStorageState> {
  const result = await chrome.storage.local.get([VAULT_KEY, QUICK_KEY, MODE_KEY]);
  const blob = (result[VAULT_KEY] as EncryptedVault | undefined) ?? null;
  const rawQuick = result[QUICK_KEY];
  const quickKey = typeof rawQuick === 'string' && rawQuick.length >= 32 ? rawQuick : null;
  const rawMode = result[MODE_KEY];
  const protectionMode: ProtectionMode | null =
    rawMode === 'quick' || rawMode === 'password' ? rawMode : null;
  return { blob, quickKey, protectionMode };
}

export async function saveQuickVaultState(blob: EncryptedVault, quickKey: string): Promise<void> {
  await chrome.storage.local.set({
    [VAULT_KEY]: blob,
    [QUICK_KEY]: quickKey,
    [MODE_KEY]: 'quick'
  });
}

export async function savePasswordVaultState(blob: EncryptedVault): Promise<void> {
  await chrome.storage.local.set({
    [VAULT_KEY]: blob,
    [MODE_KEY]: 'password'
  });
  await chrome.storage.local.remove(QUICK_KEY);
}

export async function loadDraftBlob(): Promise<EncryptedDraft | null> {
  const result = await chrome.storage.local.get(DRAFT_KEY);
  return (result[DRAFT_KEY] as EncryptedDraft | undefined) ?? null;
}

export async function saveDraftBlob(blob: EncryptedDraft): Promise<void> {
  await chrome.storage.local.set({ [DRAFT_KEY]: blob });
}

export async function clearDraftBlob(): Promise<void> {
  await chrome.storage.local.remove(DRAFT_KEY);
}

export async function loadSessionUnlock(now = Date.now()): Promise<SessionUnlockState | null> {
  const session = chrome.storage?.session;
  if (!session) return null;
  const result = await session.get(SESSION_UNLOCK_KEY);
  const raw = result[SESSION_UNLOCK_KEY] as Partial<SessionUnlockState> | undefined;
  if (!raw || typeof raw.password !== 'string' || !raw.password) return null;
  if (raw.expiresAt !== null && (typeof raw.expiresAt !== 'number' || now >= raw.expiresAt)) {
    await session.remove(SESSION_UNLOCK_KEY);
    return null;
  }
  return { password: raw.password, expiresAt: raw.expiresAt };
}

export async function saveSessionUnlock(password: string, expiresAt: number | null): Promise<void> {
  const session = chrome.storage?.session;
  if (!session) return;
  await session.set({ [SESSION_UNLOCK_KEY]: { password, expiresAt } });
}

export async function clearSessionUnlock(): Promise<void> {
  const session = chrome.storage?.session;
  if (!session) return;
  await session.remove(SESSION_UNLOCK_KEY);
}

export async function clearAllVaultData(): Promise<void> {
  await chrome.storage.local.remove([VAULT_KEY, QUICK_KEY, MODE_KEY, DRAFT_KEY]);
  await clearSessionUnlock();
}
