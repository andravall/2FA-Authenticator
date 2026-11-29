import {
  DEFAULT_KDF,
  QUICK_KDF,
  VaultValidationError,
  decryptDraft,
  decryptVault,
  encryptDraftWithCipher,
  encryptVault,
  generateQuickKey,
  prepareDraftCipher,
  resolveSettings,
  type PreparedDraftCipher
} from './crypto.js';
import { base32ToBytes, normalizeBase32Input } from './encoding.js';
import { t, type CopyKey } from './i18n.js';
import { buildMigrationUris } from './migration.js';
import {
  cloneTpl,
  closeModal,
  showAccountMenuModal,
  showAccountQrModal,
  showDeleteAccountModal,
  showEditAccountModal,
  showResetVaultModal,
  showRestoreBackupModal
} from './modals.js';
import { formatOtpDigits, nextOtpForAccount, otpForAccount, secondsRemaining } from './otp.js';
import { buildOtpAuthUri, createManualAccount, parseOtpAuth } from './otpauth.js';
import {
  exportAegisJson,
  exportOtpAuthText,
  exportUniversalJson,
  isEncryptedBackupObject,
  parseAnyImportText
} from './portability.js';
import { decodeQrImageFile } from './qr-decode.js';
import { renderQrToCanvas } from './qr-encode.js';
import {
  clearAllVaultData,
  clearDraftBlob,
  clearSessionUnlock,
  loadDraftBlob,
  loadSessionUnlock,
  loadVaultStorageState,
  saveDraftBlob,
  savePasswordVaultState,
  saveQuickVaultState,
  saveSessionUnlock
} from './storage.js';
import type {
  Account,
  AutoLock,
  DraftState,
  FilterMode,
  ImportSourceFormat,
  Locale,
  ProtectionMode,
  ResolvedSettings,
  Settings,
  SortMode,
  Theme,
  Vault
} from './types.js';

interface QueuedQrBatch {
  accounts: Account[];
  filesCount: number;
  seenUris: Set<string>;
  batchProgress?: { batchId: number; batchSize: number; loadedIndices: Set<number> };
}

interface CardDomRef {
  account: Account;
  card: HTMLElement;
  otpPrimary: HTMLElement;
  otpReveal: HTMLElement | null;
  nextPill: HTMLElement | null;
  copiedPill: HTMLElement;
  timerFill: HTMLElement | null;
  timerSeconds: HTMLElement | null;
  hotpMeta: HTMLElement | null;
  lastCode: string;
}

const state: {
  vault: Vault | null;
  protection: ProtectionMode;
  password: string;
  quickKey: string;
  currentScreen: string;
  filter: FilterMode;
  sort: SortMode;
  addTab: 'qr' | 'manual' | 'paste';
  transferMode: 'import' | 'export';
  exportTab: 'google-qr' | 'otpauth-qr' | 'files' | 'backup';
  previewReturnScreen: 'screen-add' | 'screen-transfer';
  exportAuthOk: boolean;
  exportBatchIndex: number;
  exportMigrationUris: string[];
  qrQueue: QueuedQrBatch;
  pendingImport: {
    accounts: Account[];
    source: ImportSourceFormat;
    skipped: number;
  } | null;
  passwordFormMode: 'enable' | 'change' | 'disable' | null;
  cardRefs: CardDomRef[];
  copiedAccountId: string | null;
  copiedUntil: number;
  draftCipher: PreparedDraftCipher | null;
  isRestoringDraft: boolean;
  draftSaveTimer?: number;
  tickTimer?: number;
  lockTimer?: number;
  toastTimer?: number;
} = {
  vault: null,
  protection: 'quick',
  password: '',
  quickKey: '',
  currentScreen: 'screen-main',
  filter: 'all',
  sort: 'custom',
  addTab: 'qr',
  transferMode: 'import',
  exportTab: 'google-qr',
  previewReturnScreen: 'screen-add',
  exportAuthOk: false,
  exportBatchIndex: 0,
  exportMigrationUris: [],
  qrQueue: { accounts: [], filesCount: 0, seenUris: new Set() },
  pendingImport: null,
  passwordFormMode: null,
  cardRefs: [],
  copiedAccountId: null,
  copiedUntil: 0,
  draftCipher: null,
  isRestoringDraft: false
};

const $ = <T extends HTMLElement>(selector: string): T => document.querySelector<T>(selector)!;
const inputEl = (selector: string): HTMLInputElement => $(selector);
const selectEl = (selector: string): HTMLSelectElement => $(selector);
const areaEl = (selector: string): HTMLTextAreaElement => $(selector);

function currentLocale(): Locale {
  return state.vault?.settings.locale ?? 'id';
}

function currentSettings(): ResolvedSettings {
  return resolveSettings(state.vault?.settings);
}

function defaultSettings(): Settings {
  return {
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
}

function createEmptyVault(): Vault {
  return { version: 1, accounts: [], settings: defaultSettings() };
}

function showToast(msg: string): void {
  const toast = $('#toast');
  toast.textContent = msg;
  toast.hidden = false;
  if (state.toastTimer) clearTimeout(state.toastTimer);
  state.toastTimer = window.setTimeout(() => {
    toast.hidden = true;
  }, 2600);
}

async function ensureDraftCipher(): Promise<PreparedDraftCipher | null> {
  if (!state.vault) return null;
  if (state.draftCipher) return state.draftCipher;
  const key = state.protection === 'password' ? state.password : state.quickKey;
  if (!key) return null;
  const kdf = state.protection === 'password' ? DEFAULT_KDF : QUICK_KDF;
  state.draftCipher = await prepareDraftCipher(key, kdf);
  return state.draftCipher;
}

function isStandaloneTab(): boolean {
  return window.innerWidth >= 400 || new URLSearchParams(window.location.search).has('view');
}

async function openInBrowserTab(view: 'add-qr' | 'transfer-import' | 'transfer-export'): Promise<void> {
  await flushDraftSave();
  const target = new URL(window.location.href);
  target.search = `?view=${encodeURIComponent(view)}`;
  window.open(target.toString(), '_blank', 'noopener');
}

function captureDraftState(): DraftState {
  const screen: DraftState['screen'] =
    state.currentScreen === 'screen-add' ||
    state.currentScreen === 'screen-import-preview' ||
    state.currentScreen === 'screen-transfer' ||
    state.currentScreen === 'screen-settings'
      ? state.currentScreen
      : 'screen-main';

  const selectedIds = state.pendingImport
    ? [...document.querySelectorAll<HTMLInputElement>('#import-preview-list input:checked')]
        .map((el) => el.dataset.accountId ?? '')
        .filter(Boolean)
    : [];

  return {
    version: 1,
    savedAt: Date.now(),
    screen,
    filter: state.filter,
    search: inputEl('#search').value,
    sort: state.sort,
    addTab: state.addTab,
    transferMode: state.transferMode,
    exportTab: state.exportTab,
    manual: {
      issuer: inputEl('#manual-issuer').value,
      account: inputEl('#manual-account').value,
      secret: areaEl('#manual-secret').value,
      type: selectEl('#manual-type').value === 'hotp' ? 'hotp' : 'totp',
      algorithm: (selectEl('#manual-algorithm').value as Account['algorithm']) || 'SHA-1',
      digits: selectEl('#manual-digits').value === '8' ? 8 : 6,
      period: inputEl('#manual-period').value || '30',
      counter: inputEl('#manual-counter').value || '0'
    },
    uriText:
      state.currentScreen === 'screen-transfer'
        ? areaEl('#transfer-paste-input').value
        : areaEl('#uri-input').value,
    qrQueue: {
      accounts: state.qrQueue.accounts,
      filesCount: state.qrQueue.filesCount,
      seenUris: [...state.qrQueue.seenUris],
      ...(state.qrQueue.batchProgress
        ? {
            batchProgress: {
              batchId: state.qrQueue.batchProgress.batchId,
              batchSize: state.qrQueue.batchProgress.batchSize,
              loadedIndices: [...state.qrQueue.batchProgress.loadedIndices]
            }
          }
        : {})
    },
    pendingImport: state.pendingImport
      ? {
          accounts: state.pendingImport.accounts,
          source: state.pendingImport.source,
          skipped: state.pendingImport.skipped,
          selectedIds
        }
      : null
  };
}

async function flushDraftSave(): Promise<void> {
  if (state.isRestoringDraft || !state.vault || state.currentScreen === 'screen-unlock') return;
  if (state.draftSaveTimer) {
    clearTimeout(state.draftSaveTimer);
    state.draftSaveTimer = undefined;
  }
  const cipher = await ensureDraftCipher();
  if (!cipher) return;
  const encrypted = await encryptDraftWithCipher(captureDraftState(), cipher);
  await saveDraftBlob(encrypted);
}

function scheduleDraftSave(): void {
  if (state.isRestoringDraft || !state.vault || state.currentScreen === 'screen-unlock') return;
  if (state.draftSaveTimer) clearTimeout(state.draftSaveTimer);
  state.draftSaveTimer = window.setTimeout(() => {
    void flushDraftSave();
  }, 150);
}

function resetAddInputs(): void {
  inputEl('#manual-issuer').value = '';
  inputEl('#manual-account').value = '';
  areaEl('#manual-secret').value = '';
  selectEl('#manual-type').value = 'totp';
  selectEl('#manual-algorithm').value = 'SHA-1';
  selectEl('#manual-digits').value = '6';
  inputEl('#manual-period').value = '30';
  inputEl('#manual-counter').value = '0';
  $('#manual-period-wrap').hidden = false;
  $('#manual-counter-wrap').hidden = true;
  areaEl('#uri-input').value = '';
  areaEl('#transfer-paste-input').value = '';
  state.pendingImport = null;
  resetQrQueue();
}

async function restoreDraftIfPresent(): Promise<boolean> {
  if (!state.vault) return false;
  const key = state.protection === 'password' ? state.password : state.quickKey;
  if (!key) return false;
  const blob = await loadDraftBlob();
  if (!blob) return false;
  const draft = await decryptDraft(blob, key);
  if (!draft || Date.now() - draft.savedAt > 24 * 60 * 60_000) {
    await clearDraftBlob();
    return false;
  }

  state.isRestoringDraft = true;
  try {
    state.filter = 'all';
    state.sort = draft.sort;
    selectEl('#sort').value = draft.sort;
    inputEl('#search').value = draft.search;
    $('#search-clear').hidden = !draft.search;

    inputEl('#manual-issuer').value = draft.manual.issuer;
    inputEl('#manual-account').value = draft.manual.account;
    areaEl('#manual-secret').value = draft.manual.secret;
    selectEl('#manual-type').value = draft.manual.type;
    selectEl('#manual-algorithm').value = draft.manual.algorithm;
    selectEl('#manual-digits').value = String(draft.manual.digits);
    inputEl('#manual-period').value = draft.manual.period;
    inputEl('#manual-counter').value = draft.manual.counter;
    const isHotp = draft.manual.type === 'hotp';
    $('#manual-period-wrap').hidden = isHotp;
    $('#manual-counter-wrap').hidden = !isHotp;

    areaEl('#uri-input').value = draft.uriText;
    areaEl('#transfer-paste-input').value = draft.uriText;

    state.qrQueue = {
      accounts: draft.qrQueue.accounts ?? [],
      filesCount: draft.qrQueue.filesCount ?? 0,
      seenUris: new Set(draft.qrQueue.seenUris ?? []),
      ...(draft.qrQueue.batchProgress
        ? {
            batchProgress: {
              batchId: draft.qrQueue.batchProgress.batchId,
              batchSize: draft.qrQueue.batchProgress.batchSize,
              loadedIndices: new Set(draft.qrQueue.batchProgress.loadedIndices ?? [])
            }
          }
        : {})
    };
    renderQrQueueUi();

    await renderAccounts();

    if (draft.screen === 'screen-import-preview' && draft.pendingImport) {
      openImportPreview(
        draft.pendingImport.accounts,
        draft.pendingImport.source,
        draft.pendingImport.skipped,
        new Set(draft.pendingImport.selectedIds)
      );
    } else if (draft.screen === 'screen-add') {
      setAddTab(draft.addTab);
      showScreen('screen-add');
    } else if (draft.screen === 'screen-transfer') {
      openTransferScreen(draft.transferMode ?? 'import', draft.exportTab);
    } else if (draft.screen === 'screen-settings') {
      renderSettings();
      showScreen('screen-settings');
    } else {
      showScreen('screen-main');
    }
    return true;
  } finally {
    state.isRestoringDraft = false;
  }
}

function showScreen(id: string): void {
  state.currentScreen = id;
  for (const el of document.querySelectorAll<HTMLElement>('[data-screen]')) {
    if (id === 'screen-add') {
      el.hidden = el.id !== 'screen-main' && el.id !== 'screen-add';
    } else {
      el.hidden = el.id !== id;
    }
  }
  if (id !== 'screen-transfer') {
    state.exportAuthOk = false;
  }
  scheduleDraftSave();
}

function applyTheme(): void {
  const theme: Theme = state.vault?.settings.theme ?? 'system';
  document.documentElement.dataset.theme = theme;
}

function armAutoLock(): void {
  if (state.lockTimer) clearTimeout(state.lockTimer);
  if (state.protection !== 'password' || !state.vault || !state.password) {
    void clearSessionUnlock();
    return;
  }
  const mode = state.vault.settings.autoLock;
  if (mode === 'close') {
    void clearSessionUnlock();
  } else if (mode === 'browser-close') {
    void saveSessionUnlock(state.password, null);
  } else if (typeof mode === 'number') {
    const ms = mode * 60_000;
    void saveSessionUnlock(state.password, Date.now() + ms);
    state.lockTimer = window.setTimeout(lockVault, ms);
  }
}

async function persist(): Promise<void> {
  if (!state.vault) return;
  if (state.protection === 'password') {
    if (!state.password) throw new Error('Missing master password');
    await savePasswordVaultState(await encryptVault(state.vault, state.password, DEFAULT_KDF));
  } else {
    if (!state.quickKey) throw new Error('Missing quick key');
    await saveQuickVaultState(await encryptVault(state.vault, state.quickKey, QUICK_KDF), state.quickKey);
  }
}

function lockVault(): void {
  if (state.protection !== 'password') return;
  state.vault = null;
  state.password = '';
  state.draftCipher = null;
  state.exportAuthOk = false;
  state.cardRefs = [];
  if (state.draftSaveTimer) clearTimeout(state.draftSaveTimer);
  if (state.lockTimer) clearTimeout(state.lockTimer);
  void clearDraftBlob();
  void clearSessionUnlock();
  inputEl('#unlock-password').value = '';
  $('#unlock-error').hidden = true;
  $('#unlock-legacy-note').hidden = true;
  $('#btn-unlock-start-fresh').hidden = true;
  closeModal();
  showScreen('screen-unlock');
}

function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

function downloadCanvasPng(canvas: HTMLCanvasElement, filename: string): void {
  canvas.toBlob((blob) => {
    if (blob) downloadBlob(blob, filename);
  }, 'image/png');
}

async function copyText(value: string, toastText?: string): Promise<boolean> {
  try {
    if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
    await navigator.clipboard.writeText(value);
    if (toastText) showToast(toastText);
    return true;
  } catch {
    showToast(t(currentLocale(), 'msgClipboardUnavailable'));
    return false;
  }
}

function evaluatePasswordStrength(pass: string): 'weak' | 'medium' | 'strong' {
  if (pass.length < 8) return 'weak';
  let classes = 0;
  if (/[a-z]/.test(pass)) classes++;
  if (/[A-Z]/.test(pass)) classes++;
  if (/[0-9]/.test(pass)) classes++;
  if (/[^a-zA-Z0-9]/.test(pass)) classes++;
  if (pass.length >= 12 && classes >= 3) return 'strong';
  if (pass.length >= 10 && classes >= 2) return 'medium';
  return 'weak';
}

function applyLocaleText(): void {
  const loc = currentLocale();
  document.documentElement.lang = loc;
  document.documentElement.dir = loc === 'ar' ? 'rtl' : 'ltr';

  // Unlock screen
  $('#unlock-title').textContent = t(loc, 'unlockTitle');
  $('#unlock-password-label').textContent = t(loc, 'unlockPasswordLabel');
  $('#unlock-submit').textContent = t(loc, 'unlockSubmit');
  $('#btn-unlock-start-fresh').textContent = t(loc, 'unlockStartFreshBtn');
  $('#btn-unlock-restore').textContent = t(loc, 'unlockRestoreBtn');
  $('#btn-unlock-reset').textContent = t(loc, 'unlockResetBtn');

  // Main screen
  $('#main-app-title').textContent = t(loc, 'appName');
  $('#nav-settings').title = t(loc, 'btnSettings');
  $('#btn-lock').title = t(loc, 'btnLock');
  inputEl('#search').placeholder = t(loc, 'searchPlaceholder');
  $('#btn-add-main').replaceChildren(cloneTpl('tpl-icon-plus'));
  $('#btn-add-main').title = t(loc, 'btnAdd');
  $('#btn-add-main').setAttribute('aria-label', t(loc, 'btnAdd'));
  $('#btn-export-main').replaceChildren(cloneTpl('tpl-icon-transfer'));
  $('#btn-export-main').title = t(loc, 'btnTransfer');
  $('#btn-export-main').setAttribute('aria-label', t(loc, 'btnTransfer'));

  const sortSel = selectEl('#sort');
  const prevSort = sortSel.value || state.sort;
  sortSel.replaceChildren(
    new Option(t(loc, 'sortCustom'), 'custom'),
    new Option(t(loc, 'sortAlpha'), 'alpha'),
    new Option(t(loc, 'sortCreated'), 'created')
  );
  sortSel.value = prevSort;

  $('#btn-lock').hidden = state.protection !== 'password';

  // Add account modal
  $('#add-title').textContent = t(loc, 'addTitle');
  $('#add-back').title = t(loc, 'btnClose');
  const addTabKeys: Record<'qr' | 'manual' | 'paste', { label: CopyKey; icon: string }> = {
    qr: { label: 'tabQr', icon: 'tpl-icon-qr' },
    manual: { label: 'tabManual', icon: 'tpl-icon-key' },
    paste: { label: 'tabPaste', icon: 'tpl-icon-clipboard' }
  };
  for (const btn of document.querySelectorAll<HTMLButtonElement>('#add-tabs .seg-tab')) {
    const tab = btn.dataset.addTab as 'qr' | 'manual' | 'paste';
    btn.replaceChildren(cloneTpl(addTabKeys[tab].icon), document.createTextNode(t(loc, addTabKeys[tab].label)));
  }
  $('#qr-guide-steps').textContent = t(loc, 'qrGuideSteps');
  $('#qr-drop-title').textContent = t(loc, 'qrDropTitle');
  $('#qr-drop-hint').textContent = t(loc, 'qrDropHint');
  $('#btn-qr-pick').replaceChildren(cloneTpl('tpl-icon-image'), document.createTextNode(t(loc, 'qrPickBtn')));
  $('#btn-qr-open-tab').title = t(loc, 'openTabHint');
  $('#btn-qr-open-tab').hidden = isStandaloneTab();
  $('#btn-qr-paste').replaceChildren(cloneTpl('tpl-icon-clipboard'), document.createTextNode(t(loc, 'qrPasteBtn')));
  $('#btn-qr-clear').textContent = t(loc, 'qrClearQueue');
  $('#manual-issuer-label').textContent = t(loc, 'manualIssuer');
  inputEl('#manual-issuer').placeholder = t(loc, 'manualIssuerPlaceholder');
  $('#manual-account-label').textContent = t(loc, 'manualAccount');
  inputEl('#manual-account').placeholder = t(loc, 'manualAccountPlaceholder');
  $('#manual-secret-label').textContent = t(loc, 'manualSecretLabel');
  areaEl('#manual-secret').placeholder = t(loc, 'manualSecretPlaceholder');
  $('#manual-type-label').textContent = t(loc, 'manualType');
  $('#opt-type-totp').textContent = t(loc, 'manualTypeTotp');
  $('#opt-type-hotp').textContent = t(loc, 'manualTypeHotp');
  $('#manual-algo-label').textContent = t(loc, 'manualAlgorithm');
  $('#manual-digits-label').textContent = t(loc, 'manualDigits');
  $('#manual-period-label').textContent = t(loc, 'manualPeriod');
  $('#manual-counter-label').textContent = t(loc, 'manualCounter');
  $('#manual-live-label').textContent = t(loc, 'manualLivePreview');
  $('#btn-manual-save').textContent = t(loc, 'manualSaveBtn');
  $('#paste-desc').textContent = t(loc, 'pasteDesc');
  areaEl('#uri-input').placeholder = t(loc, 'pastePlaceholder');
  $('#btn-uri-preview').replaceChildren(cloneTpl('tpl-icon-upload'), document.createTextNode(t(loc, 'pasteImportBtn')));

  // Import Preview
  $('#preview-title').textContent = t(loc, 'previewTitle');
  $('#btn-preview-all').textContent = t(loc, 'previewSelectAll');
  $('#btn-preview-none').textContent = t(loc, 'previewDeselectAll');
  $('#btn-cancel-import').textContent = t(loc, 'btnCancel');

  // Unified Import / Export screen
  $('#transfer-title').textContent = t(loc, 'transferTitle');
  $('#btn-transfer-open-tab').title = t(loc, 'openTabHint');
  $('#btn-import-open-tab').title = t(loc, 'openTabHint');
  const standalone = isStandaloneTab();
  $('#btn-transfer-open-tab').hidden = standalone;
  $('#btn-import-open-tab').hidden = standalone;

  const transferModeKeys: Record<'import' | 'export', { label: CopyKey; icon: string }> = {
    import: { label: 'transferTabImport', icon: 'tpl-icon-upload' },
    export: { label: 'transferTabExport', icon: 'tpl-icon-download' }
  };
  for (const btn of document.querySelectorAll<HTMLButtonElement>('#transfer-mode-tabs .seg-tab')) {
    const mode = btn.dataset.transferMode as 'import' | 'export';
    btn.replaceChildren(
      cloneTpl(transferModeKeys[mode].icon),
      document.createTextNode(t(loc, transferModeKeys[mode].label))
    );
  }
  $('#file-drop-title').textContent = t(loc, standalone ? 'transferDropTabTitle' : 'transferDropTitle');
  $('#file-drop-hint').textContent = t(loc, 'transferDropHint');
  $('#transfer-paste-label').textContent = t(loc, 'transferPasteLabel');
  areaEl('#transfer-paste-input').placeholder = t(loc, 'pastePlaceholder');
  $('#btn-transfer-paste-import').replaceChildren(
    cloneTpl('tpl-icon-upload'),
    document.createTextNode(t(loc, 'transferImportBtn'))
  );

  $('#export-gate-title').textContent = t(loc, 'exportNeedPasswordTitle');
  $('#export-gate-desc').textContent = t(loc, 'exportNeedPasswordDesc');
  $('#export-gate-pass-label').textContent = t(loc, 'unlockPasswordLabel');
  $('#export-gate-submit').textContent = t(loc, 'unlockSubmit');

  const exportTabKeys: Record<typeof state.exportTab, { label: CopyKey; icon: string }> = {
    'google-qr': { label: 'exportTabGoogle', icon: 'tpl-icon-qr' },
    'otpauth-qr': { label: 'exportTabStandardQr', icon: 'tpl-icon-qr' },
    files: { label: 'exportTabFiles', icon: 'tpl-icon-file' },
    backup: { label: 'exportTabBackup', icon: 'tpl-icon-lock' }
  };
  for (const btn of document.querySelectorAll<HTMLButtonElement>('#export-tabs .seg-tab')) {
    const tab = btn.dataset.exportTab as typeof state.exportTab;
    btn.replaceChildren(cloneTpl(exportTabKeys[tab].icon), document.createTextNode(t(loc, exportTabKeys[tab].label)));
  }
  $('#export-google-desc').textContent = t(loc, 'exportGoogleDesc');
  $('#btn-export-prev-batch').textContent = t(loc, 'exportPrevBatch');
  $('#btn-export-next-batch').textContent = t(loc, 'exportNextBatch');
  $('#btn-export-google-png').replaceChildren(cloneTpl('tpl-icon-download'), document.createTextNode(t(loc, 'exportDownloadPng')));
  $('#btn-export-google-uri').replaceChildren(cloneTpl('tpl-icon-copy'), document.createTextNode(t(loc, 'exportCopyUri')));
  $('#export-standard-desc').textContent = t(loc, 'exportStandardDesc');
  $('#export-select-label').textContent = t(loc, 'exportSelectAccount');
  $('#btn-export-single-png').replaceChildren(cloneTpl('tpl-icon-download'), document.createTextNode(t(loc, 'exportDownloadPng')));
  $('#btn-export-single-uri').replaceChildren(cloneTpl('tpl-icon-copy'), document.createTextNode(t(loc, 'exportCopyUri')));
  $('#export-files-desc').textContent = t(loc, 'exportFilesDesc');
  $('#export-txt-title').textContent = t(loc, 'exportTxtBtn');
  $('#export-txt-desc').textContent = t(loc, 'exportTxtDesc');
  $('#btn-export-txt').replaceChildren(cloneTpl('tpl-icon-download'), document.createTextNode(t(loc, 'exportTxtBtn')));
  $('#export-ujson-title').textContent = t(loc, 'exportUniversalJsonBtn');
  $('#export-ujson-desc').textContent = t(loc, 'exportUniversalJsonDesc');
  $('#btn-export-ujson').replaceChildren(cloneTpl('tpl-icon-download'), document.createTextNode(t(loc, 'exportUniversalJsonBtn')));
  $('#export-aegis-title').textContent = t(loc, 'exportAegisJsonBtn');
  $('#export-aegis-desc').textContent = t(loc, 'exportAegisJsonDesc');
  $('#btn-export-aegis').replaceChildren(cloneTpl('tpl-icon-download'), document.createTextNode(t(loc, 'exportAegisJsonBtn')));
  $('#export-warn-1').textContent = t(loc, 'exportUnencryptedWarn');
  $('#export-warn-2').textContent = t(loc, 'exportUnencryptedWarn');
  $('#export-warn-3').textContent = t(loc, 'exportUnencryptedWarn');
  $('#export-backup-desc').textContent = t(loc, 'exportBackupDesc');
  $('#export-backup-pass-label').textContent = t(loc, 'exportBackupPasswordLabel');
  inputEl('#export-backup-password').placeholder = t(loc, 'exportBackupPasswordPlaceholder');
  $('#btn-export-backup').replaceChildren(cloneTpl('tpl-icon-download'), document.createTextNode(t(loc, 'exportBackupBtn')));

  // Settings screen
  $('#settings-title').textContent = t(loc, 'settingsTitle');
  $('#sec-appearance-title').textContent = t(loc, 'secAppearanceTitle');
  $('#sec-theme-label').textContent = t(loc, 'secThemeLabel');
  const themeMeta: Record<Theme, { label: CopyKey; icon: string }> = {
    system: { label: 'themeSystem', icon: 'tpl-icon-monitor' },
    light: { label: 'themeLight', icon: 'tpl-icon-sun' },
    dark: { label: 'themeDark', icon: 'tpl-icon-moon' }
  };
  for (const btn of document.querySelectorAll<HTMLButtonElement>('#theme-segment .theme-seg-btn')) {
    const val = btn.dataset.themeVal as Theme;
    btn.replaceChildren(cloneTpl(themeMeta[val].icon), document.createTextNode(t(loc, themeMeta[val].label)));
  }
  $('#sec-locale-label').textContent = t(loc, 'secLocaleLabel');
  $('#sec-show-timer-label').textContent = t(loc, 'secShowTimerLabel');
  $('#sec-show-timer-hint').textContent = t(loc, 'secShowTimerHint');

  $('#sec-codes-title').textContent = t(loc, 'secCodesTitle');
  $('#sec-hide-codes-label').textContent = t(loc, 'secHideCodesLabel');
  $('#sec-hide-codes-hint').textContent = t(loc, 'secHideCodesHint');
  $('#sec-grouped-label').textContent = t(loc, 'secGroupedLabel');
  $('#sec-grouped-hint').textContent = t(loc, 'secGroupedHint');
  $('#sec-next-code-label').textContent = t(loc, 'secNextCodeLabel');
  $('#sec-next-code-hint').textContent = t(loc, 'secNextCodeHint');
  $('#sec-compact-label').textContent = t(loc, 'secCompactLabel');
  $('#sec-compact-hint').textContent = t(loc, 'secCompactHint');
  $('#sec-default-sort-label').textContent = t(loc, 'secDefaultSortLabel');

  $('#sec-data-title').textContent = t(loc, 'secDataTitle');
  const rowLeft = document.createElement('span');
  rowLeft.className = 'nav-row-left';
  rowLeft.append(cloneTpl('tpl-icon-transfer'), document.createTextNode(t(loc, 'secImportExportRow')));
  $('#btn-settings-import-export').replaceChildren(rowLeft, cloneTpl('tpl-icon-chevron-right'));

  $('#sec-security-title').replaceChildren(
    cloneTpl('tpl-icon-shield-outline'),
    document.createTextNode(t(loc, 'secSecurityTitle'))
  );
  $('#sec-pass-toggle-label').textContent = t(loc, 'secPassToggleLabel');
  $('#sec-pass-toggle-hint').textContent = t(loc, 'secPassToggleHint');
  $('#btn-open-change-pass').textContent = t(loc, 'secChangePassBtn');
  $('#pm-current-label').textContent = t(loc, 'secCurrentPasswordLabel');
  $('#pm-new-label').textContent = t(loc, 'secPasswordMinLabel');
  $('#pm-confirm-label').textContent = t(loc, 'secPasswordConfirmLabel');
  $('#pm-cancel').textContent = t(loc, 'btnCancel');
  $('#sec-autolock-label').textContent = t(loc, 'secAutoLockLabel');
  $('#sec-autolock-hint').textContent = t(loc, 'secAutoLockNeedsPassHint');

  $('#sec-delete-card-title').textContent = t(loc, 'secDeleteCardTitle');
  inputEl('#settings-delete-input').placeholder = t(loc, 'secDeleteKeyword');
  $('#sec-delete-card-hint').textContent = t(loc, 'secDeleteCardHint');
  $('#btn-settings-reset').replaceChildren(cloneTpl('tpl-icon-trash'), document.createTextNode(t(loc, 'secResetBtn')));
  $('#sec-diag-title').textContent = t(loc, 'secDiagTitle');

  const autoLockSel = selectEl('#setting-autolock');
  const prevAuto = autoLockSel.value || String(state.vault?.settings.autoLock ?? 'close');
  autoLockSel.replaceChildren(
    new Option(t(loc, 'autoLockClose'), 'close'),
    new Option(t(loc, 'autoLock1'), '1'),
    new Option(t(loc, 'autoLock5'), '5'),
    new Option(t(loc, 'autoLock10'), '10'),
    new Option(t(loc, 'autoLock15'), '15'),
    new Option(t(loc, 'autoLock30'), '30'),
    new Option(t(loc, 'autoLockBrowserClose'), 'browser-close')
  );
  autoLockSel.value = prevAuto;

  const defSortSel = selectEl('#setting-default-sort');
  const prevDefSort = defSortSel.value || currentSettings().defaultSort;
  defSortSel.replaceChildren(
    new Option(t(loc, 'sortCustom'), 'custom'),
    new Option(t(loc, 'sortAlpha'), 'alpha'),
    new Option(t(loc, 'sortCreated'), 'created')
  );
  defSortSel.value = prevDefSort;
}

function filteredSortedAccounts(): Account[] {
  if (!state.vault) return [];
  const query = inputEl('#search').value.trim().toLowerCase();
  return [...state.vault.accounts]
    .filter((a) => {
      if (state.filter === 'favorite' && !a.favorite) return false;
      if (state.filter === 'totp' && a.type !== 'totp') return false;
      if (state.filter === 'hotp' && a.type !== 'hotp') return false;
      if (query && !`${a.issuer} ${a.accountName}`.toLowerCase().includes(query)) return false;
      return true;
    })
    .sort((a, b) => {
      if (state.sort === 'alpha') {
        const cmp = `${a.issuer}${a.accountName}`.localeCompare(`${b.issuer}${b.accountName}`);
        return cmp || a.order - b.order;
      }
      if (state.sort === 'created') {
        return b.createdAt - a.createdAt;
      }
      return Number(b.favorite) - Number(a.favorite) || a.order - b.order;
    });
}

function renderEmptyState(totalAccounts: number): void {
  const loc = currentLocale();
  const emptyEl = $('#empty-state');
  emptyEl.replaceChildren();
  emptyEl.hidden = false;

  const card = document.createElement('div');
  card.className = 'empty-hero';

  const title = document.createElement('h2');

  if (totalAccounts === 0) {
    const iconTile = document.createElement('div');
    iconTile.className = 'empty-icon-tile';
    iconTile.append(cloneTpl('tpl-icon-key'));

    title.textContent = t(loc, 'emptyTitle');
    const caption = document.createElement('p');
    caption.className = 'muted small-copy';
    caption.textContent = t(loc, 'emptyCaption');

    const addBtn = document.createElement('button');
    addBtn.type = 'button';
    addBtn.className = 'btn btn-tonal';
    addBtn.append(cloneTpl('tpl-icon-plus'), document.createTextNode(t(loc, 'emptyActionAdd')));
    addBtn.addEventListener('click', () => openAddScreen('qr'));

    card.append(iconTile, title, caption, addBtn);
  } else {
    const subtitle = document.createElement('p');
    subtitle.className = 'muted small-copy';
    title.textContent = t(loc, 'emptySearchTitle');
    subtitle.textContent = t(loc, 'emptySearchSubtitle');
    card.append(title, subtitle);
  }

  emptyEl.append(card);
}

async function moveAccountOrder(accountId: string, delta: -1 | 1): Promise<void> {
  if (!state.vault) return;
  const ordered = [...state.vault.accounts].sort((a, b) => a.order - b.order);
  const idx = ordered.findIndex((item) => item.id === accountId);
  const targetIdx = idx + delta;
  if (idx < 0 || targetIdx < 0 || targetIdx >= ordered.length) return;
  const current = ordered[idx]!;
  const swap = ordered[targetIdx]!;
  const temp = current.order;
  current.order = swap.order;
  swap.order = temp === swap.order ? temp + delta : temp;
  current.updatedAt = Date.now();
  swap.updatedAt = Date.now();
  await persist();
  await renderAccounts();
}

async function copyAccountOtp(account: Account, cardRef: CardDomRef): Promise<void> {
  const code = await otpForAccount(account);
  const ok = await copyText(code, `${account.issuer || account.accountName}: ${t(currentLocale(), 'btnCopied')}`);
  if (!ok) return;
  state.copiedAccountId = account.id;
  state.copiedUntil = Date.now() + 1400;
  cardRef.card.classList.add('is-copied');
  cardRef.copiedPill.hidden = false;
  if (cardRef.nextPill) cardRef.nextPill.hidden = true;
}

async function renderAccounts(): Promise<void> {
  if (!state.vault) return;
  const loc = currentLocale();
  const cfg = currentSettings();
  const list = $('#account-list');
  const emptyEl = $('#empty-state');
  list.classList.toggle('is-compact', cfg.compactMode);

  const total = state.vault.accounts.length;
  const accounts = filteredSortedAccounts();
  state.cardRefs = [];
  list.replaceChildren();

  const hasAccounts = total > 0;
  $('#main-toolbar').hidden = !hasAccounts;
  $('#btn-add-main').hidden = !hasAccounts;
  $('#btn-export-main').hidden = !hasAccounts;

  if (!accounts.length) {
    renderEmptyState(total);
    return;
  }
  emptyEl.hidden = true;

  const customOrdered = [...state.vault.accounts].sort((a, b) => a.order - b.order);
  const now = Date.now();

  for (const account of accounts) {
    const card = document.createElement('article');
    card.className = 'account-card';

    // Left: Issuer + Account meta + crisp JetBrains Mono OTP code (click to copy)
    const otpBtn = document.createElement('button');
    otpBtn.type = 'button';
    otpBtn.className = 'otp-trigger';
    otpBtn.title = cfg.hideCodes ? t(loc, 'revealHint') : t(loc, 'btnCopy');

    const titleRow = document.createElement('div');
    titleRow.className = 'account-title-line';
    const issuerEl = document.createElement('strong');
    issuerEl.className = 'account-issuer-text';
    issuerEl.textContent = account.issuer || account.accountName;
    titleRow.append(issuerEl);

    if (account.issuer && account.accountName && account.issuer !== account.accountName) {
      const sep = document.createElement('span');
      sep.className = 'account-meta-sep';
      sep.textContent = '/';
      const accEl = document.createElement('span');
      accEl.className = 'account-sub-text';
      accEl.textContent = account.accountName;
      titleRow.append(sep, accEl);
    }

    if (account.favorite) {
      const star = document.createElement('span');
      star.className = 'fav-inline';
      star.textContent = '★';
      titleRow.append(star);
    }

    let hotpMeta: HTMLElement | null = null;
    if (account.type === 'hotp') {
      hotpMeta = document.createElement('span');
      hotpMeta.className = 'mini-badge';
      hotpMeta.textContent = t(loc, 'hotpMeta', { counter: account.counter ?? 0 });
      titleRow.append(hotpMeta);
    }
    if (account.digits === 8) {
      const b = document.createElement('span');
      b.className = 'mini-badge';
      b.textContent = '8d';
      titleRow.append(b);
    }
    if (account.algorithm !== 'SHA-1') {
      const b = document.createElement('span');
      b.className = 'mini-badge';
      b.textContent = account.algorithm;
      titleRow.append(b);
    }
    if (account.type === 'totp' && account.period !== 30) {
      const b = document.createElement('span');
      b.className = 'mini-badge';
      b.textContent = `${account.period}s`;
      titleRow.append(b);
    }

    const rawCode = await otpForAccount(account, now);
    const formattedCode = formatOtpDigits(rawCode, cfg.groupedCodes);

    const otpPrimary = document.createElement('output');
    let otpReveal: HTMLElement | null = null;

    if (cfg.hideCodes) {
      otpPrimary.className = 'otp-code is-masked';
      otpPrimary.textContent = account.digits === 8 ? '•••• ••••' : '••• •••';
      otpReveal = document.createElement('output');
      otpReveal.className = 'otp-code otp-code-reveal';
      otpReveal.textContent = formattedCode;
      otpBtn.append(titleRow, otpPrimary, otpReveal);
    } else {
      otpPrimary.className = 'otp-code';
      otpPrimary.textContent = formattedCode;
      otpBtn.append(titleRow, otpPrimary);
    }

    const copiedPill = document.createElement('span');
    copiedPill.className = 'copied-pill';
    copiedPill.append(cloneTpl('tpl-icon-check'), document.createTextNode(t(loc, 'btnCopied')));
    copiedPill.hidden = true;
    otpBtn.append(copiedPill);

    let nextPill: HTMLElement | null = null;
    if (account.type === 'totp' && cfg.showNextCode) {
      nextPill = document.createElement('span');
      nextPill.className = 'next-code-pill';
      nextPill.hidden = true;
      otpBtn.append(nextPill);
    }

    // Right: compact seconds badge (or HOTP +1) + vertical 3-dots menu
    const right = document.createElement('div');
    right.className = 'account-right';

    let timerFill: HTMLElement | null = null;
    let timerSeconds: HTMLElement | null = null;

    if (account.type === 'totp') {
      timerSeconds = document.createElement('span');
      timerSeconds.className = 'timer-badge';
      timerSeconds.hidden = !cfg.showTimer;
      right.append(timerSeconds);
    } else {
      const hotpBtn = document.createElement('button');
      hotpBtn.type = 'button';
      hotpBtn.className = 'hotp-btn';
      hotpBtn.textContent = t(loc, 'hotpNextBtn');
      hotpBtn.addEventListener('click', async () => {
        const counter = account.counter ?? 0;
        if (!Number.isSafeInteger(counter) || counter >= Number.MAX_SAFE_INTEGER) {
          showToast(t(loc, 'msgHotpLimit'));
          return;
        }
        account.counter = counter + 1;
        account.updatedAt = Date.now();
        await persist();
        await renderAccounts();
      });
      right.append(hotpBtn);
    }

    const menuBtn = document.createElement('button');
    menuBtn.type = 'button';
    menuBtn.className = 'icon-btn';
    menuBtn.ariaLabel = t(loc, 'actionEdit');
    menuBtn.append(cloneTpl('tpl-icon-more'));
    right.append(menuBtn);

    card.append(otpBtn, right);

    if (account.type === 'totp') {
      const track = document.createElement('div');
      track.className = 'card-timer-track';
      timerFill = document.createElement('div');
      timerFill.className = 'card-timer-fill';
      track.append(timerFill);
      card.append(track);
    }

    list.append(card);

    const ref: CardDomRef = {
      account,
      card,
      otpPrimary,
      otpReveal,
      nextPill,
      copiedPill,
      timerFill,
      timerSeconds,
      hotpMeta,
      lastCode: rawCode
    };
    state.cardRefs.push(ref);

    otpBtn.addEventListener('click', () => void copyAccountOtp(account, ref));

    const customIdx = customOrdered.findIndex((item) => item.id === account.id);
    menuBtn.addEventListener('click', () => {
      showAccountMenuModal(account, currentLocale(), {
        canMoveUp: customIdx > 0,
        canMoveDown: customIdx >= 0 && customIdx < customOrdered.length - 1,
        onCopyCode: () => void copyAccountOtp(account, ref),
        onShowQr: () =>
          showAccountQrModal(
            account,
            currentLocale(),
            (uri) => void copyText(uri, t(currentLocale(), 'btnCopied')),
            downloadCanvasPng
          ),
        onCopyUri: () => void copyText(buildOtpAuthUri(account), t(currentLocale(), 'btnCopied')),
        onEdit: () =>
          showEditAccountModal(account, currentLocale(), async (issuer, accountName, favorite) => {
            account.issuer = issuer;
            account.accountName = accountName;
            account.favorite = favorite;
            account.updatedAt = Date.now();
            await persist();
            await renderAccounts();
            showToast(t(currentLocale(), 'msgAccountUpdated'));
          }),
        onMoveUp: () => void moveAccountOrder(account.id, -1),
        onMoveDown: () => void moveAccountOrder(account.id, 1),
        onDelete: () =>
          showDeleteAccountModal(account, currentLocale(), async () => {
            if (!state.vault) return;
            state.vault.accounts = state.vault.accounts.filter((item) => item.id !== account.id);
            await persist();
            await renderAccounts();
            showToast(t(currentLocale(), 'msgAccountDeleted'));
          })
      });
    });
  }

  await updateLiveCounters();
}

async function updateLiveCounters(): Promise<void> {
  const now = Date.now();
  const cfg = currentSettings();
  const loc = currentLocale();

  if (state.currentScreen === 'screen-main' && state.vault) {
    for (const ref of state.cardRefs) {
      const code = await otpForAccount(ref.account, now);
      const formatted = formatOtpDigits(code, cfg.groupedCodes);
      if (ref.lastCode !== code) {
        ref.lastCode = code;
        if (cfg.hideCodes && ref.otpReveal) {
          ref.otpReveal.textContent = formatted;
        } else {
          ref.otpPrimary.textContent = formatted;
        }
      }

      if (state.copiedAccountId === ref.account.id && now > state.copiedUntil) {
        state.copiedAccountId = null;
        ref.card.classList.remove('is-copied');
        ref.copiedPill.hidden = true;
      }

      if (ref.account.type === 'totp' && ref.timerFill && ref.timerSeconds) {
        const period = Math.max(1, ref.account.period);
        const rem = secondsRemaining(ref.account, now);
        const expiring = rem <= 5;
        ref.timerSeconds.hidden = !cfg.showTimer;
        ref.timerSeconds.textContent = `${rem}s`;
        ref.timerSeconds.classList.toggle('is-expiring', expiring);
        ref.timerFill.classList.toggle('is-expiring', expiring);
        ref.otpPrimary.classList.toggle('is-expiring', expiring);
        ref.timerFill.style.width = `${(rem / period) * 100}%`;

        if (ref.nextPill) {
          const showNext = expiring && cfg.showNextCode && state.copiedAccountId !== ref.account.id;
          ref.nextPill.hidden = !showNext;
          if (showNext) {
            const nextCode = await nextOtpForAccount(ref.account, now);
            ref.nextPill.textContent = `${t(loc, 'nextCodeLabel')}: ${formatOtpDigits(nextCode, cfg.groupedCodes)}`;
          }
        }
      }
    }
  }

  if (state.currentScreen === 'screen-add' && state.addTab === 'manual') {
    await updateManualLivePreview();
  }

  if (state.currentScreen === 'screen-settings') {
    $('#diag-clock').textContent = t(loc, 'diagClock', {
      utc: new Date(now).toISOString().replace('T', ' ').slice(0, 19)
    });
  }
}

async function updateManualLivePreview(): Promise<void> {
  const loc = currentLocale();
  const secretRaw = areaEl('#manual-secret').value;
  const statusEl = $('#manual-secret-status');
  const otpOut = $('#manual-live-otp');
  const timerEl = $('#manual-live-timer');

  if (!secretRaw.trim()) {
    statusEl.textContent = '';
    statusEl.className = 'hint-text';
    otpOut.textContent = '--- ---';
    timerEl.textContent = t(loc, 'manualLiveHint');
    return;
  }

  try {
    const clean = normalizeBase32Input(secretRaw);
    const bytes = base32ToBytes(clean);
    if (bytes.length < 5 || bytes.length > 128) throw new Error('Length');
    statusEl.textContent = t(loc, 'manualSecretValid', { bits: bytes.length * 8 });
    statusEl.className = 'hint-text is-ok';

    const type = selectEl('#manual-type').value as 'totp' | 'hotp';
    const algorithm = selectEl('#manual-algorithm').value as Account['algorithm'];
    const digits = Number(selectEl('#manual-digits').value) as 6 | 8;
    const period = Math.max(1, Math.min(3600, Number(inputEl('#manual-period').value) || 30));
    const counter = Math.max(0, Number(inputEl('#manual-counter').value) || 0);

    const previewAcc = createManualAccount({
      issuer: inputEl('#manual-issuer').value || 'Preview',
      accountName: inputEl('#manual-account').value || 'preview',
      secret: clean,
      type,
      algorithm,
      digits,
      period,
      counter
    });

    const code = await otpForAccount(previewAcc);
    otpOut.textContent = formatOtpDigits(code, currentSettings().groupedCodes);
    timerEl.textContent = type === 'totp' ? `${secondsRemaining(previewAcc)}s` : `HOTP #${counter}`;
  } catch {
    statusEl.textContent = t(loc, 'manualSecretInvalid');
    statusEl.className = 'hint-text is-bad';
    otpOut.textContent = '--- ---';
    timerEl.textContent = t(loc, 'manualLiveHint');
  }
}

function setAddTab(tab: 'qr' | 'manual' | 'paste'): void {
  state.addTab = tab;
  for (const btn of document.querySelectorAll<HTMLButtonElement>('#add-tabs .seg-tab')) {
    btn.classList.toggle('active', btn.dataset.addTab === tab);
  }
  $('#add-panel-qr').hidden = tab !== 'qr';
  $('#add-panel-manual').hidden = tab !== 'manual';
  $('#add-panel-paste').hidden = tab !== 'paste';
  if (tab === 'manual') void updateManualLivePreview();
  scheduleDraftSave();
}

function resetQrQueue(): void {
  state.qrQueue = { accounts: [], filesCount: 0, seenUris: new Set() };
  renderQrQueueUi();
  scheduleDraftSave();
}

function renderQrQueueUi(): void {
  const loc = currentLocale();
  const card = $('#qr-queue-card');
  const q = state.qrQueue;
  if (!q.accounts.length) {
    card.hidden = true;
    return;
  }
  card.hidden = false;

  if (q.batchProgress && q.batchProgress.batchSize > 1) {
    $('#qr-queue-status').textContent = t(loc, 'qrBatchProgress', {
      loaded: q.batchProgress.loadedIndices.size,
      total: q.batchProgress.batchSize,
      accounts: q.accounts.length
    });
  } else {
    $('#qr-queue-status').textContent = t(loc, 'qrBatchStatus', {
      count: q.accounts.length,
      files: q.filesCount
    });
  }

  const list = $('#qr-queue-list');
  list.replaceChildren();
  for (const acc of q.accounts.slice(0, 8)) {
    const pill = document.createElement('span');
    pill.className = 'queue-pill';
    pill.textContent = acc.issuer || acc.accountName;
    list.append(pill);
  }
  if (q.accounts.length > 8) {
    const more = document.createElement('span');
    more.className = 'queue-pill';
    more.textContent = `+${q.accounts.length - 8}`;
    list.append(more);
  }

  $('#btn-qr-preview').textContent = t(loc, 'qrContinuePreview', { count: q.accounts.length });
}

function translateImportError(err: unknown): string {
  const loc = currentLocale();
  const code = err instanceof Error ? err.message : '';
  if (code === 'QR_FILE_TOO_LARGE') return t(loc, 'msgQrTooLarge');
  if (code === 'QR_DIM_TOO_LARGE') return t(loc, 'msgQrDimTooLarge');
  if (code === 'QR_UNREADABLE') return t(loc, 'msgQrUnreadable');
  if (code === 'AEGIS_ENCRYPTED_UNSUPPORTED') return t(loc, 'msgImportEncryptedAegis');
  if (code === 'TWOFAS_ENCRYPTED_UNSUPPORTED') return t(loc, 'msgImportEncryptedTwoFas');
  if (code === 'BITWARDEN_ENCRYPTED_UNSUPPORTED') return t(loc, 'msgImportEncryptedBitwarden');
  if (code && code !== 'IMPORT_INVALID_FORMAT' && code !== 'IMPORT_INVALID_URI') {
    return `${t(loc, 'msgImportInvalid')} (${code})`;
  }
  return t(loc, 'msgImportInvalid');
}

async function handleQrImageFiles(files: FileList | File[] | undefined): Promise<void> {
  const arr = [...(files ?? [])].slice(0, 20);
  if (!arr.length) return;
  let addedNow = 0;

  for (const file of arr) {
    const rawText = await decodeQrImageFile(file);
    const trimmed = rawText.trim();
    if (state.qrQueue.seenUris.has(trimmed)) continue;

    const bundle = parseAnyImportText(trimmed);
    state.qrQueue.seenUris.add(trimmed);
    state.qrQueue.filesCount++;
    state.qrQueue.accounts.push(...bundle.accounts);
    addedNow += bundle.accounts.length;

    if (bundle.migrationMeta && bundle.migrationMeta.batchSize > 1) {
      const meta = bundle.migrationMeta;
      if (!state.qrQueue.batchProgress || state.qrQueue.batchProgress.batchId !== meta.batchId) {
        state.qrQueue.batchProgress = {
          batchId: meta.batchId,
          batchSize: meta.batchSize,
          loadedIndices: new Set([meta.batchIndex])
        };
      } else {
        state.qrQueue.batchProgress.loadedIndices.add(meta.batchIndex);
      }
    }
  }

  renderQrQueueUi();
  scheduleDraftSave();

  // If it's a complete single QR or complete multi-QR batch, jump straight to preview.
  const batch = state.qrQueue.batchProgress;
  const isCompleteBatch = !batch || batch.loadedIndices.size >= batch.batchSize;
  if (addedNow > 0 && isCompleteBatch) {
    openImportPreview(state.qrQueue.accounts, batch ? 'google-migration' : 'otpauth', 0);
  }
}

function isDuplicateAccount(candidate: Account): boolean {
  if (!state.vault) return false;
  return state.vault.accounts.some(
    (existing) => existing.secret === candidate.secret && existing.accountName === candidate.accountName
  );
}

function updateImportConfirmCount(): void {
  const count = document.querySelectorAll<HTMLInputElement>('#import-preview-list input:checked').length;
  $('#btn-confirm-import').textContent = t(currentLocale(), 'previewConfirmBtn', { count });
}

function openImportPreview(
  accounts: Account[],
  source: ImportSourceFormat,
  skipped: number,
  preselectedIds?: Set<string>
): void {
  const loc = currentLocale();
  if (state.currentScreen === 'screen-transfer' || state.currentScreen === 'screen-add') {
    state.previewReturnScreen = state.currentScreen;
  }
  state.pendingImport = { accounts, source, skipped };

  const sourceMap: Record<ImportSourceFormat, CopyKey> = {
    otpauth: 'previewSourceOtp',
    'google-migration': 'previewSourceMigration',
    'aegis-json': 'previewSourceAegis',
    '2fas-json': 'previewSourceTwoFas',
    'bitwarden-json': 'previewSourceBitwarden',
    'universal-json': 'previewSourceUniversal'
  };
  $('#preview-source').textContent = t(loc, sourceMap[source]);
  const skipEl = $('#preview-skipped');
  if (skipped > 0) {
    skipEl.textContent = t(loc, 'previewSkippedNote', { count: skipped });
    skipEl.hidden = false;
  } else {
    skipEl.hidden = true;
  }

  const list = $('#import-preview-list');
  list.replaceChildren();

  for (const account of accounts) {
    const dup = isDuplicateAccount(account);
    const row = document.createElement('label');
    row.className = 'import-row';

    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.checked = preselectedIds ? preselectedIds.has(account.id) : !dup;
    checkbox.dataset.accountId = account.id;
    checkbox.addEventListener('change', () => {
      updateImportConfirmCount();
      scheduleDraftSave();
    });

    const info = document.createElement('div');
    info.className = 'import-row-info';
    const title = document.createElement('strong');
    title.textContent = account.issuer || account.accountName;
    const sub = document.createElement('small');
    sub.textContent = `${account.issuer ? `${account.accountName} · ` : ''}${account.type.toUpperCase()} · ${account.digits}d`;
    info.append(title, sub);

    row.append(checkbox, info);

    if (dup) {
      const dupBadge = document.createElement('span');
      dupBadge.className = 'dup-badge';
      dupBadge.textContent = t(loc, 'previewDuplicateBadge');
      row.append(dupBadge);
    }

    list.append(row);
  }

  updateImportConfirmCount();
  showScreen('screen-import-preview');
}

function openAddScreen(tab: 'qr' | 'manual' | 'paste' = 'qr'): void {
  resetAddInputs();
  setAddTab(tab);
  showScreen('screen-add');
}

function renderGoogleExportBatch(): void {
  const loc = currentLocale();
  const uris = state.exportMigrationUris;
  if (!uris.length) return;
  const idx = Math.max(0, Math.min(state.exportBatchIndex, uris.length - 1));
  state.exportBatchIndex = idx;

  const canvas = document.querySelector<HTMLCanvasElement>('#export-google-canvas')!;
  renderQrToCanvas(canvas, uris[idx]!, 232, 'M');

  const nav = $('#export-batch-nav');
  nav.hidden = uris.length <= 1;
  $('#export-batch-label').textContent = t(loc, 'exportBatchLabel', { index: idx + 1, total: uris.length });
  (document.querySelector<HTMLButtonElement>('#btn-export-prev-batch')!).disabled = idx === 0;
  (document.querySelector<HTMLButtonElement>('#btn-export-next-batch')!).disabled = idx >= uris.length - 1;
}

function renderSingleExportQr(): void {
  if (!state.vault?.accounts.length) return;
  const sel = selectEl('#export-single-select');
  const account = state.vault.accounts.find((a) => a.id === sel.value) ?? state.vault.accounts[0]!;
  const canvas = document.querySelector<HTMLCanvasElement>('#export-single-canvas')!;
  renderQrToCanvas(canvas, buildOtpAuthUri(account), 228, 'M');
}

function renderExportEmptyNotice(): void {
  const loc = currentLocale();
  const emptyEl = $('#export-empty-notice');
  const hero = document.createElement('div');
  hero.className = 'empty-hero';
  const title = document.createElement('h2');
  title.textContent = t(loc, 'exportNoAccounts');
  const caption = document.createElement('p');
  caption.className = 'muted small-copy';
  caption.textContent = t(loc, 'emptyCaption');
  hero.append(title, caption);
  emptyEl.replaceChildren(hero);
}

function setExportTab(tab: typeof state.exportTab): void {
  state.exportTab = tab;
  scheduleDraftSave();
  for (const btn of document.querySelectorAll<HTMLButtonElement>('#export-tabs .seg-tab')) {
    btn.classList.toggle('active', btn.dataset.exportTab === tab);
  }
  const hasAccounts = Boolean(state.vault?.accounts.length);
  $('#export-empty-notice').hidden = hasAccounts;
  $('#export-populated').hidden = !hasAccounts;
  if (!hasAccounts) {
    renderExportEmptyNotice();
    return;
  }

  $('#export-panel-google-qr').hidden = tab !== 'google-qr';
  $('#export-panel-otpauth-qr').hidden = tab !== 'otpauth-qr';
  $('#export-panel-files').hidden = tab !== 'files';
  $('#export-panel-backup').hidden = tab !== 'backup';

  if (tab === 'backup') {
    const needPass = state.protection === 'quick';
    $('#export-backup-pass-wrap').hidden = !needPass;
    inputEl('#export-backup-password').required = needPass;
  }

  if (tab === 'google-qr') {
    state.exportMigrationUris = buildMigrationUris(state.vault!.accounts, 10);
    state.exportBatchIndex = 0;
    const non30 = state.vault!.accounts.filter((a) => a.type === 'totp' && a.period !== 30).length;
    const warnEl = $('#export-period-warn');
    warnEl.hidden = non30 === 0;
    if (non30 > 0) warnEl.textContent = t(currentLocale(), 'exportPeriodWarn', { count: non30 });
    renderGoogleExportBatch();
  } else if (tab === 'otpauth-qr') {
    const sel = selectEl('#export-single-select');
    sel.replaceChildren();
    for (const acc of state.vault!.accounts) {
      const label = acc.issuer ? `${acc.issuer} · ${acc.accountName}` : acc.accountName;
      sel.append(new Option(label, acc.id));
    }
    renderSingleExportQr();
  }
}

function setTransferMode(mode: 'import' | 'export'): void {
  state.transferMode = mode;
  for (const btn of document.querySelectorAll<HTMLButtonElement>('#transfer-mode-tabs .seg-tab')) {
    btn.classList.toggle('active', btn.dataset.transferMode === mode);
  }
  $('#transfer-panel-import').hidden = mode !== 'import';
  $('#transfer-panel-export').hidden = mode !== 'export';

  if (mode === 'export' && state.vault) {
    const needGate = state.protection === 'password' && !state.exportAuthOk;
    $('#export-auth-gate').hidden = !needGate;
    $('#export-content').hidden = needGate;
    inputEl('#export-gate-password').value = '';
    $('#export-gate-error').hidden = true;
    if (!needGate) setExportTab(state.exportTab);
    else inputEl('#export-gate-password').focus();
  }
  scheduleDraftSave();
}

function openTransferScreen(
  mode: 'import' | 'export' = 'import',
  exportTab: typeof state.exportTab = state.exportTab
): void {
  if (!state.vault) return;
  state.exportTab = exportTab;
  setTransferMode(mode);
  showScreen('screen-transfer');
}

function openPasswordForm(mode: 'enable' | 'change' | 'disable' | null): void {
  const loc = currentLocale();
  state.passwordFormMode = mode;
  const form = $('#password-manager-form');
  if (!mode) {
    form.hidden = true;
    inputEl('#pm-current').value = '';
    inputEl('#pm-new').value = '';
    inputEl('#pm-confirm').value = '';
    return;
  }

  form.hidden = false;
  const needCurrent = mode === 'change' || mode === 'disable';
  const needNew = mode === 'enable' || mode === 'change';

  $('#pm-current-wrap').hidden = !needCurrent;
  inputEl('#pm-current').required = needCurrent;
  $('#pm-new-fields').hidden = !needNew;
  inputEl('#pm-new').required = needNew;
  inputEl('#pm-confirm').required = needNew;

  $('#pm-submit').textContent =
    mode === 'enable'
      ? t(loc, 'secPasswordSaveBtn')
      : mode === 'change'
        ? t(loc, 'secPasswordSaveBtn')
        : t(loc, 'secDisablePassConfirmBtn');
  $('#pm-submit').className = mode === 'disable' ? 'btn btn-danger flex-1' : 'btn btn-tonal flex-1';

  updatePasswordStrengthUi();
}

function updatePasswordStrengthUi(): void {
  const loc = currentLocale();
  const val = inputEl('#pm-new').value;
  const bar = $('#pm-strength-bar');
  const txt = $('#pm-strength-text');
  if (!val) {
    bar.className = 'strength-bar';
    txt.textContent = '';
    return;
  }
  const level = evaluatePasswordStrength(val);
  bar.className = `strength-bar ${level}`;
  txt.textContent =
    level === 'strong'
      ? t(loc, 'secStrengthStrong')
      : level === 'medium'
        ? t(loc, 'secStrengthMedium')
        : t(loc, 'secStrengthWeak');
}

function renderSettings(): void {
  if (!state.vault) return;
  const loc = currentLocale();
  const cfg = currentSettings();
  const isPass = state.protection === 'password';

  for (const btn of document.querySelectorAll<HTMLButtonElement>('#theme-segment .theme-seg-btn')) {
    btn.classList.toggle('active', btn.dataset.themeVal === cfg.theme);
  }
  selectEl('#setting-locale').value = cfg.locale;
  inputEl('#setting-show-timer').checked = cfg.showTimer;

  inputEl('#setting-hide-codes').checked = cfg.hideCodes;
  inputEl('#setting-grouped').checked = cfg.groupedCodes;
  inputEl('#setting-next-code').checked = cfg.showNextCode;
  inputEl('#setting-compact').checked = cfg.compactMode;
  selectEl('#setting-default-sort').value = cfg.defaultSort;

  inputEl('#setting-pass-toggle').checked = isPass;
  $('#security-pass-controls').hidden = !isPass;
  $('#sec-autolock-hint').hidden = isPass;
  selectEl('#setting-autolock').value = String(cfg.autoLock);
  openPasswordForm(null);

  inputEl('#settings-delete-input').value = '';
  (document.querySelector<HTMLButtonElement>('#btn-settings-reset')!).disabled = true;

  const accounts = state.vault.accounts;
  const totpCount = accounts.filter((a) => a.type === 'totp').length;
  const hotpCount = accounts.length - totpCount;
  const favCount = accounts.filter((a) => a.favorite).length;
  $('#diag-stats').textContent = t(loc, 'diagStats', {
    total: accounts.length,
    totp: totpCount,
    hotp: hotpCount,
    fav: favCount
  });
  const kdfIter = isPass ? DEFAULT_KDF.iterations.toLocaleString() : QUICK_KDF.iterations.toLocaleString();
  $('#diag-crypto').textContent = t(loc, 'diagCrypto', { kdf: kdfIter });
  $('#diag-clock').textContent = t(loc, 'diagClock', {
    utc: new Date().toISOString().replace('T', ' ').slice(0, 19)
  });
}

async function restoreVaultFromJson(jsonText: string, backupPassword: string): Promise<void> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    throw new Error('Invalid JSON');
  }
  const passToTry = backupPassword || state.password;
  if (!passToTry) throw new Error('Password required');
  const restored = await decryptVault(parsed, passToTry);

  await savePasswordVaultState(parsed as Parameters<typeof savePasswordVaultState>[0]);
  state.vault = restored;
  state.protection = 'password';
  state.password = passToTry;
  state.quickKey = '';
  state.sort = resolveSettings(restored.settings).defaultSort;
  applyTheme();
  applyLocaleText();
  showScreen('screen-main');
  armAutoLock();
  await renderAccounts();
  showToast(t(currentLocale(), 'msgBackupRestored', { count: restored.accounts.length }));
}

function hydrateStaticIcons(): void {
  $('#nav-settings').replaceChildren(cloneTpl('tpl-icon-settings'));
  $('#btn-lock').replaceChildren(cloneTpl('tpl-icon-lock'));
  $('#search-icon-slot').replaceChildren(cloneTpl('tpl-icon-search'));
  $('#qr-drop-icon').replaceChildren(cloneTpl('tpl-icon-qr'));
  $('#file-drop-icon').replaceChildren(cloneTpl('tpl-icon-upload'));
  $('#add-back').replaceChildren(cloneTpl('tpl-icon-close'));
  $('#btn-qr-open-tab').replaceChildren(cloneTpl('tpl-icon-external'));
  $('#btn-transfer-open-tab').replaceChildren(cloneTpl('tpl-icon-external'));
  $('#btn-import-open-tab').replaceChildren(cloneTpl('tpl-icon-external'));

  for (const btn of document.querySelectorAll<HTMLElement>('.back-btn')) {
    btn.replaceChildren(cloneTpl('tpl-icon-back'));
  }
  for (const btn of document.querySelectorAll<HTMLButtonElement>('.eye-toggle')) {
    btn.replaceChildren(cloneTpl('tpl-icon-eye'));
    btn.addEventListener('click', () => {
      const targetId = btn.dataset.target;
      if (!targetId) return;
      const target = document.querySelector<HTMLInputElement>(`#${targetId}`);
      if (!target) return;
      const reveal = target.type === 'password';
      target.type = reveal ? 'text' : 'password';
      btn.replaceChildren(cloneTpl(reveal ? 'tpl-icon-eye-off' : 'tpl-icon-eye'));
    });
  }
}

function bindEvents(): void {
  // Modal close handlers
  $('#modal-close').addEventListener('click', closeModal);
  $('#modal-backdrop').addEventListener('click', (event) => {
    if (event.target === $('#modal-backdrop')) closeModal();
  });

  // Unlock screen
  $('#unlock-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const loc = currentLocale();
    const errEl = $('#unlock-error');
    try {
      const { blob } = await loadVaultStorageState();
      if (!blob) throw new Error('Missing vault');
      const pass = inputEl('#unlock-password').value;
      const vault = await decryptVault(blob, pass);
      await savePasswordVaultState(blob);
      state.vault = vault;
      state.protection = 'password';
      state.password = pass;
      state.draftCipher = null;
      state.sort = resolveSettings(vault.settings).defaultSort;
      inputEl('#unlock-password').value = '';
      errEl.hidden = true;
      $('#unlock-legacy-note').hidden = true;
      $('#btn-unlock-start-fresh').hidden = true;
      applyTheme();
      applyLocaleText();
      armAutoLock();
      const restored = await restoreDraftIfPresent();
      if (!applyRequestedView() && !restored) {
        showScreen('screen-main');
        await renderAccounts();
      } else if (!restored) {
        await renderAccounts();
      }
      void ensureDraftCipher();
    } catch (error) {
      errEl.textContent = error instanceof VaultValidationError ? t(loc, 'unlockValidationError') : t(loc, 'unlockWrongPassMsg');
      errEl.hidden = false;
    }
  });

  $('#btn-unlock-restore').addEventListener('click', () => {
    showRestoreBackupModal(currentLocale(), null, restoreVaultFromJson);
  });

  $('#btn-unlock-start-fresh').addEventListener('click', () => {
    showResetVaultModal(currentLocale(), async () => {
      await clearAllVaultData();
      await initializeFreshQuickVault();
      showToast(t(currentLocale(), 'msgVaultReset'));
    });
  });

  $('#btn-unlock-reset').addEventListener('click', () => {
    showResetVaultModal(currentLocale(), async () => {
      await clearAllVaultData();
      await initializeFreshQuickVault();
      showToast(t(currentLocale(), 'msgVaultReset'));
    });
  });

  // Main navigation & toolbar
  $('#btn-export-main').addEventListener('click', () => openTransferScreen('export', 'google-qr'));
  $('#nav-settings').addEventListener('click', () => {
    renderSettings();
    showScreen('screen-settings');
  });
  $('#btn-lock').addEventListener('click', lockVault);
  $('#btn-add-main').addEventListener('click', () => openAddScreen('qr'));

  // Search & filters
  const searchInput = inputEl('#search');
  const searchClear = $('#search-clear');
  searchInput.addEventListener('input', () => {
    searchClear.hidden = !searchInput.value;
    scheduleDraftSave();
    void renderAccounts();
  });
  searchClear.addEventListener('click', () => {
    searchInput.value = '';
    searchClear.hidden = true;
    scheduleDraftSave();
    void renderAccounts();
    searchInput.focus();
  });

  selectEl('#sort').addEventListener('change', () => {
    state.sort = selectEl('#sort').value as SortMode;
    scheduleDraftSave();
    void renderAccounts();
  });

  // Add account modal overlay
  const closeAddModal = () => {
    resetAddInputs();
    showScreen('screen-main');
    void renderAccounts();
    void flushDraftSave();
  };
  $('#add-back').addEventListener('click', closeAddModal);
  $('#screen-add').addEventListener('click', (event) => {
    if (event.target === $('#screen-add')) closeAddModal();
  });

  for (const btn of document.querySelectorAll<HTMLButtonElement>('#add-tabs .seg-tab')) {
    btn.addEventListener('click', () => setAddTab(btn.dataset.addTab as 'qr' | 'manual' | 'paste'));
  }

  $('#btn-qr-open-tab').addEventListener('click', () => {
    void openInBrowserTab('add-qr');
  });

  const qrDrop = $('#qr-drop');
  const qrFile = inputEl('#qr-file');
  $('#btn-qr-pick').addEventListener('click', () => qrFile.click());
  qrFile.addEventListener('change', async () => {
    try {
      await handleQrImageFiles(qrFile.files ?? undefined);
    } catch (error) {
      showToast(translateImportError(error));
    }
    qrFile.value = '';
  });
  qrDrop.addEventListener('dragover', (event) => {
    event.preventDefault();
    qrDrop.classList.add('is-dragover');
  });
  qrDrop.addEventListener('dragleave', () => qrDrop.classList.remove('is-dragover'));
  qrDrop.addEventListener('drop', async (event) => {
    event.preventDefault();
    qrDrop.classList.remove('is-dragover');
    try {
      await handleQrImageFiles(event.dataTransfer?.files);
    } catch (error) {
      showToast(translateImportError(error));
    }
  });

  $('#btn-qr-paste').addEventListener('click', async () => {
    try {
      const clipboard = navigator.clipboard as unknown as {
        read?: () => Promise<Array<{ types: string[]; getType: (type: string) => Promise<Blob> }>>;
      };
      if (clipboard?.read) {
        const items = await clipboard.read();
        const files: File[] = [];
        for (const item of items) {
          const imgType = item.types.find((tp) => tp.startsWith('image/'));
          if (imgType) {
            const blob = await item.getType(imgType);
            files.push(new File([blob], 'pasted-qr.png', { type: imgType }));
          }
        }
        if (files.length) {
          await handleQrImageFiles(files);
          return;
        }
      }
      showToast(t(currentLocale(), 'qrPasteTip'));
    } catch {
      showToast(t(currentLocale(), 'qrPasteTip'));
    }
  });

  document.addEventListener('paste', async (event) => {
    if (state.currentScreen !== 'screen-add' || state.addTab !== 'qr') return;
    const files = [...(event.clipboardData?.files ?? [])].filter((f) => f.type.startsWith('image/'));
    if (files.length) {
      event.preventDefault();
      try {
        await handleQrImageFiles(files);
      } catch (error) {
        showToast(translateImportError(error));
      }
    }
  });

  $('#btn-qr-clear').addEventListener('click', resetQrQueue);
  $('#btn-qr-preview').addEventListener('click', () => {
    if (!state.qrQueue.accounts.length) return;
    openImportPreview(
      state.qrQueue.accounts,
      state.qrQueue.batchProgress ? 'google-migration' : 'otpauth',
      0
    );
  });

  // Manual form
  selectEl('#manual-type').addEventListener('change', () => {
    const isHotp = selectEl('#manual-type').value === 'hotp';
    $('#manual-period-wrap').hidden = isHotp;
    $('#manual-counter-wrap').hidden = !isHotp;
    scheduleDraftSave();
    void updateManualLivePreview();
  });

  // Auto-extract issuer/account/params if user pastes an otpauth:// URI into the Secret Key box
  areaEl('#manual-secret').addEventListener('input', () => {
    const raw = areaEl('#manual-secret').value.trim();
    if (raw.startsWith('otpauth://')) {
      try {
        const parsed = parseOtpAuth(raw);
        areaEl('#manual-secret').value = parsed.secret;
        if (parsed.issuer && !inputEl('#manual-issuer').value.trim()) {
          inputEl('#manual-issuer').value = parsed.issuer;
        }
        if (parsed.accountName && !inputEl('#manual-account').value.trim()) {
          inputEl('#manual-account').value = parsed.accountName;
        }
        selectEl('#manual-type').value = parsed.type;
        selectEl('#manual-algorithm').value = parsed.algorithm;
        selectEl('#manual-digits').value = String(parsed.digits);
        inputEl('#manual-period').value = String(parsed.period);
        if (parsed.type === 'hotp') {
          inputEl('#manual-counter').value = String(parsed.counter ?? 0);
          $('#manual-period-wrap').hidden = true;
          $('#manual-counter-wrap').hidden = false;
        } else {
          $('#manual-period-wrap').hidden = false;
          $('#manual-counter-wrap').hidden = true;
        }
      } catch {
        // Let normal live validation show feedback.
      }
    }
  });

  for (const sel of ['#manual-issuer', '#manual-account']) {
    $(sel).addEventListener('input', scheduleDraftSave);
  }

  for (const sel of ['#manual-secret', '#manual-algorithm', '#manual-digits', '#manual-period', '#manual-counter']) {
    $(sel).addEventListener('input', () => {
      scheduleDraftSave();
      void updateManualLivePreview();
    });
    $(sel).addEventListener('change', () => {
      scheduleDraftSave();
      void updateManualLivePreview();
    });
  }

  $('#manual-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!state.vault) return;
    try {
      const type = selectEl('#manual-type').value as 'totp' | 'hotp';
      const account = createManualAccount({
        issuer: inputEl('#manual-issuer').value,
        accountName: inputEl('#manual-account').value,
        secret: areaEl('#manual-secret').value,
        type,
        algorithm: selectEl('#manual-algorithm').value as Account['algorithm'],
        digits: Number(selectEl('#manual-digits').value) as 6 | 8,
        period: Math.max(1, Math.min(3600, Number(inputEl('#manual-period').value) || 30)),
        counter: Math.max(0, Number(inputEl('#manual-counter').value) || 0)
      });
      state.vault.accounts.push(account);
      await persist();
      resetAddInputs();
      showScreen('screen-main');
      await renderAccounts();
      void flushDraftSave();
      showToast(t(currentLocale(), 'msgAccountAdded'));
    } catch {
      showToast(t(currentLocale(), 'msgInvalidManual'));
    }
  });

  // Paste tab in Add modal + Unified Import/Export Screen
  const importPastedText = (rawText: string) => {
    try {
      const parsed = JSON.parse(rawText);
      if (isEncryptedBackupObject(parsed)) {
        showRestoreBackupModal(currentLocale(), rawText, restoreVaultFromJson);
        return;
      }
    } catch {
      // Not encrypted backup JSON, continue with URI/text importer.
    }
    try {
      const bundle = parseAnyImportText(rawText);
      openImportPreview(bundle.accounts, bundle.format, bundle.skipped);
    } catch (error) {
      showToast(translateImportError(error));
    }
  };

  areaEl('#uri-input').addEventListener('input', scheduleDraftSave);
  $('#uri-form').addEventListener('submit', (event) => {
    event.preventDefault();
    importPastedText(areaEl('#uri-input').value);
  });

  areaEl('#transfer-paste-input').addEventListener('input', scheduleDraftSave);
  $('#transfer-paste-form').addEventListener('submit', (event) => {
    event.preventDefault();
    importPastedText(areaEl('#transfer-paste-input').value);
  });

  const anyFileInput = inputEl('#import-any-file');
  const fileDrop = $('#file-import-drop');
  fileDrop.addEventListener('click', (event) => {
    const target = event.target as HTMLElement | null;
    if (target?.closest('#btn-import-open-tab')) return;
    anyFileInput.click();
  });
  $('#btn-import-open-tab').addEventListener('click', (event) => {
    event.stopPropagation();
    void openInBrowserTab('transfer-import');
  });
  $('#btn-transfer-open-tab').addEventListener('click', () => {
    void openInBrowserTab(state.transferMode === 'export' ? 'transfer-export' : 'transfer-import');
  });

  const processAnyFiles = async (fileList: FileList | File[] | undefined) => {
    const files = [...(fileList ?? [])];
    if (!files.length) return;
    const imageFiles = files.filter(
      (f) => f.type.startsWith('image/') || /\.(png|jpe?g|webp|gif|bmp)$/i.test(f.name)
    );
    if (imageFiles.length) {
      try {
        await handleQrImageFiles(imageFiles);
      } catch (error) {
        showToast(translateImportError(error));
      }
      return;
    }
    const file = files[0]!;
    if (file.size > 10_000_000) {
      showToast(t(currentLocale(), 'msgImportInvalid'));
      return;
    }
    const text = await file.text();
    importPastedText(text);
  };

  anyFileInput.addEventListener('change', async () => {
    await processAnyFiles(anyFileInput.files ?? undefined);
    anyFileInput.value = '';
  });
  fileDrop.addEventListener('dragover', (event) => {
    event.preventDefault();
    fileDrop.classList.add('is-dragover');
  });
  fileDrop.addEventListener('dragleave', () => fileDrop.classList.remove('is-dragover'));
  fileDrop.addEventListener('drop', async (event) => {
    event.preventDefault();
    fileDrop.classList.remove('is-dragover');
    await processAnyFiles(event.dataTransfer?.files);
  });

  // Import preview screen
  $('#preview-back').addEventListener('click', () => {
    state.pendingImport = null;
    showScreen(state.previewReturnScreen);
  });
  $('#btn-cancel-import').addEventListener('click', () => {
    state.pendingImport = null;
    showScreen(state.previewReturnScreen);
  });
  $('#btn-preview-all').addEventListener('click', () => {
    for (const cb of document.querySelectorAll<HTMLInputElement>('#import-preview-list input')) cb.checked = true;
    updateImportConfirmCount();
    scheduleDraftSave();
  });
  $('#btn-preview-none').addEventListener('click', () => {
    for (const cb of document.querySelectorAll<HTMLInputElement>('#import-preview-list input')) cb.checked = false;
    updateImportConfirmCount();
    scheduleDraftSave();
  });

  $('#btn-confirm-import').addEventListener('click', async () => {
    if (!state.vault || !state.pendingImport) return;
    const ids = new Set(
      [...document.querySelectorAll<HTMLInputElement>('#import-preview-list input:checked')].map(
        (item) => item.dataset.accountId
      )
    );
    const chosen = state.pendingImport.accounts.filter((acc) => ids.has(acc.id));
    if (!chosen.length) {
      showToast(t(currentLocale(), 'msgAllDuplicates'));
      return;
    }
    const baseOrder = Date.now();
    chosen.forEach((acc, i) => {
      acc.order = baseOrder + i;
    });
    state.vault.accounts.push(...chosen);
    await persist();
    resetAddInputs();
    showScreen('screen-main');
    await renderAccounts();
    void flushDraftSave();
    showToast(t(currentLocale(), 'msgImportedCount', { count: chosen.length }));
  });

  // Unified Import / Export screen
  $('#transfer-back').addEventListener('click', () => {
    showScreen('screen-main');
    void renderAccounts();
  });

  for (const btn of document.querySelectorAll<HTMLButtonElement>('#transfer-mode-tabs .seg-tab')) {
    btn.addEventListener('click', () => setTransferMode(btn.dataset.transferMode as 'import' | 'export'));
  }

  $('#export-gate-form').addEventListener('submit', (event) => {
    event.preventDefault();
    if (inputEl('#export-gate-password').value !== state.password) {
      $('#export-gate-error').textContent = t(currentLocale(), 'msgWrongOldPassError');
      $('#export-gate-error').hidden = false;
      return;
    }
    state.exportAuthOk = true;
    inputEl('#export-gate-password').value = '';
    $('#export-auth-gate').hidden = true;
    $('#export-content').hidden = false;
    setExportTab(state.exportTab);
  });

  for (const btn of document.querySelectorAll<HTMLButtonElement>('#export-tabs .seg-tab')) {
    btn.addEventListener('click', () => setExportTab(btn.dataset.exportTab as typeof state.exportTab));
  }

  $('#btn-export-prev-batch').addEventListener('click', () => {
    state.exportBatchIndex = Math.max(0, state.exportBatchIndex - 1);
    renderGoogleExportBatch();
  });
  $('#btn-export-next-batch').addEventListener('click', () => {
    state.exportBatchIndex = Math.min(state.exportMigrationUris.length - 1, state.exportBatchIndex + 1);
    renderGoogleExportBatch();
  });
  $('#btn-export-google-png').addEventListener('click', () => {
    const canvas = document.querySelector<HTMLCanvasElement>('#export-google-canvas')!;
    downloadCanvasPng(canvas, `google-auth-export-batch-${state.exportBatchIndex + 1}.png`);
  });
  $('#btn-export-google-uri').addEventListener('click', () => {
    const uri = state.exportMigrationUris[state.exportBatchIndex];
    if (uri) void copyText(uri, t(currentLocale(), 'btnCopied'));
  });

  selectEl('#export-single-select').addEventListener('change', renderSingleExportQr);
  $('#btn-export-single-png').addEventListener('click', () => {
    const canvas = document.querySelector<HTMLCanvasElement>('#export-single-canvas')!;
    downloadCanvasPng(canvas, 'authenticator-qr.png');
  });
  $('#btn-export-single-uri').addEventListener('click', () => {
    if (!state.vault?.accounts.length) return;
    const acc =
      state.vault.accounts.find((a) => a.id === selectEl('#export-single-select').value) ?? state.vault.accounts[0]!;
    void copyText(buildOtpAuthUri(acc), t(currentLocale(), 'btnCopied'));
  });

  $('#btn-export-txt').addEventListener('click', () => {
    if (!state.vault?.accounts.length) return;
    const text = exportOtpAuthText(state.vault.accounts);
    downloadBlob(new Blob([text], { type: 'text/plain' }), `authenticator-uris-${new Date().toISOString().slice(0, 10)}.txt`);
  });
  $('#btn-export-ujson').addEventListener('click', () => {
    if (!state.vault?.accounts.length) return;
    const text = exportUniversalJson(state.vault.accounts);
    downloadBlob(new Blob([text], { type: 'application/json' }), `authenticator-universal-${new Date().toISOString().slice(0, 10)}.json`);
  });
  $('#btn-export-aegis').addEventListener('click', () => {
    if (!state.vault?.accounts.length) return;
    const text = exportAegisJson(state.vault.accounts);
    downloadBlob(new Blob([text], { type: 'application/json' }), `authenticator-aegis-${new Date().toISOString().slice(0, 10)}.json`);
  });

  $('#export-backup-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!state.vault) return;
    const backupPass =
      state.protection === 'password' ? state.password : inputEl('#export-backup-password').value;
    if (backupPass.length < 8) {
      showToast(t(currentLocale(), 'msgPasswordMismatch'));
      return;
    }
    const blob = await encryptVault(state.vault, backupPass, DEFAULT_KDF);
    inputEl('#export-backup-password').value = '';
    downloadBlob(
      new Blob([JSON.stringify(blob)], { type: 'application/json' }),
      `2fa-authenticator-backup-${new Date().toISOString().slice(0, 10)}.json`
    );
  });

  // Settings screen
  $('#settings-back').addEventListener('click', () => {
    showScreen('screen-main');
    void renderAccounts();
  });

  for (const btn of document.querySelectorAll<HTMLButtonElement>('#theme-segment .theme-seg-btn')) {
    btn.addEventListener('click', async () => {
      if (!state.vault) return;
      state.vault.settings.theme = btn.dataset.themeVal as Theme;
      applyTheme();
      for (const item of document.querySelectorAll<HTMLButtonElement>('#theme-segment .theme-seg-btn')) {
        item.classList.toggle('active', item === btn);
      }
      await persist();
    });
  }

  selectEl('#setting-locale').addEventListener('change', async () => {
    if (!state.vault) return;
    state.vault.settings.locale = selectEl('#setting-locale').value as Locale;
    applyLocaleText();
    renderSettings();
    await persist();
  });

  inputEl('#setting-show-timer').addEventListener('change', async () => {
    if (!state.vault) return;
    state.vault.settings.showTimer = inputEl('#setting-show-timer').checked;
    await persist();
  });

  inputEl('#setting-pass-toggle').addEventListener('change', () => {
    const wantsPass = inputEl('#setting-pass-toggle').checked;
    if (wantsPass && state.protection !== 'password') {
      openPasswordForm('enable');
    } else if (!wantsPass && state.protection === 'password') {
      openPasswordForm('disable');
    } else {
      openPasswordForm(null);
    }
  });

  $('#btn-open-change-pass').addEventListener('click', () => openPasswordForm('change'));
  $('#pm-cancel').addEventListener('click', () => {
    inputEl('#setting-pass-toggle').checked = state.protection === 'password';
    openPasswordForm(null);
  });
  inputEl('#pm-new').addEventListener('input', updatePasswordStrengthUi);

  $('#password-manager-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!state.vault || !state.passwordFormMode) return;
    const loc = currentLocale();
    const cur = inputEl('#pm-current').value;
    const next = inputEl('#pm-new').value;
    const confirm = inputEl('#pm-confirm').value;

    if (state.passwordFormMode === 'enable') {
      if (next.length < 8 || next !== confirm) {
        showToast(t(loc, 'msgPasswordMismatch'));
        return;
      }
      const blob = await encryptVault(state.vault, next, DEFAULT_KDF);
      await savePasswordVaultState(blob);
      state.protection = 'password';
      state.password = next;
      state.quickKey = '';
      state.draftCipher = null;
      await clearDraftBlob();
      armAutoLock();
      applyLocaleText();
      renderSettings();
      void flushDraftSave();
      showToast(t(loc, 'msgPasswordEnabled'));
    } else if (state.passwordFormMode === 'change') {
      if (cur !== state.password) {
        showToast(t(loc, 'msgWrongOldPassError'));
        return;
      }
      if (next.length < 8 || next !== confirm) {
        showToast(t(loc, 'msgPasswordMismatch'));
        return;
      }
      const blob = await encryptVault(state.vault, next, DEFAULT_KDF);
      await savePasswordVaultState(blob);
      state.password = next;
      state.draftCipher = null;
      await clearDraftBlob();
      renderSettings();
      void flushDraftSave();
      showToast(t(loc, 'msgPasswordChanged'));
    } else if (state.passwordFormMode === 'disable') {
      if (cur !== state.password) {
        showToast(t(loc, 'msgWrongOldPassError'));
        return;
      }
      const quickKey = generateQuickKey();
      const blob = await encryptVault(state.vault, quickKey, QUICK_KDF);
      await saveQuickVaultState(blob, quickKey);
      state.protection = 'quick';
      state.password = '';
      state.quickKey = quickKey;
      state.draftCipher = null;
      await clearDraftBlob();
      if (state.lockTimer) clearTimeout(state.lockTimer);
      void clearSessionUnlock();
      applyLocaleText();
      renderSettings();
      void flushDraftSave();
      showToast(t(loc, 'msgPasswordDisabled'));
    }
  });

  selectEl('#setting-autolock').addEventListener('change', async () => {
    if (!state.vault) return;
    const val = selectEl('#setting-autolock').value;
    state.vault.settings.autoLock =
      val === 'close' || val === 'browser-close' ? val : (Number(val) as AutoLock);
    await persist();
    armAutoLock();
  });

  inputEl('#setting-hide-codes').addEventListener('change', async () => {
    if (!state.vault) return;
    state.vault.settings.hideCodes = inputEl('#setting-hide-codes').checked;
    await persist();
  });

  selectEl('#setting-default-sort').addEventListener('change', async () => {
    if (!state.vault) return;
    const val = selectEl('#setting-default-sort').value as SortMode;
    state.vault.settings.defaultSort = val;
    state.sort = val;
    selectEl('#sort').value = val;
    await persist();
  });

  inputEl('#setting-grouped').addEventListener('change', async () => {
    if (!state.vault) return;
    state.vault.settings.groupedCodes = inputEl('#setting-grouped').checked;
    await persist();
  });

  inputEl('#setting-next-code').addEventListener('change', async () => {
    if (!state.vault) return;
    state.vault.settings.showNextCode = inputEl('#setting-next-code').checked;
    await persist();
  });

  inputEl('#setting-compact').addEventListener('change', async () => {
    if (!state.vault) return;
    state.vault.settings.compactMode = inputEl('#setting-compact').checked;
    await persist();
  });

  $('#btn-settings-import-export').addEventListener('click', () => openTransferScreen('import'));

  const deleteInput = inputEl('#settings-delete-input');
  const deleteBtn = document.querySelector<HTMLButtonElement>('#btn-settings-reset')!;
  deleteInput.addEventListener('input', () => {
    const keyword = t(currentLocale(), 'secDeleteKeyword');
    deleteBtn.disabled = deleteInput.value.trim().toUpperCase() !== keyword;
  });
  deleteBtn.addEventListener('click', async () => {
    const keyword = t(currentLocale(), 'secDeleteKeyword');
    if (deleteInput.value.trim().toUpperCase() !== keyword) return;
    await clearAllVaultData();
    await initializeFreshQuickVault();
    showToast(t(currentLocale(), 'msgVaultReset'));
  });

  // Flush encrypted draft when popup loses focus or closes
  window.addEventListener('blur', () => void flushDraftSave());
  window.addEventListener('pagehide', () => void flushDraftSave());
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') void flushDraftSave();
  });

  // Global keyboard shortcuts & activity auto-lock
  document.addEventListener('click', armAutoLock);
  document.addEventListener('keydown', (event) => {
    armAutoLock();
    if (event.key === 'Escape') {
      if (!$('#modal-backdrop').hidden) {
        closeModal();
        return;
      }
      if (state.currentScreen === 'screen-add') {
        resetAddInputs();
        showScreen('screen-main');
        void renderAccounts();
        void flushDraftSave();
        return;
      }
      if (state.currentScreen === 'screen-main' && searchInput.value) {
        searchInput.value = '';
        searchClear.hidden = true;
        void renderAccounts();
      }
    } else if (
      event.key === '/' &&
      state.currentScreen === 'screen-main' &&
      $('#modal-backdrop').hidden &&
      document.activeElement?.tagName !== 'INPUT' &&
      document.activeElement?.tagName !== 'TEXTAREA'
    ) {
      event.preventDefault();
      searchInput.focus();
    }
  });
}

function applyRequestedView(): boolean {
  const view = new URLSearchParams(window.location.search).get('view');
  if (view === 'transfer-import') {
    openTransferScreen('import');
    return true;
  }
  if (view === 'transfer-export') {
    openTransferScreen('export');
    return true;
  }
  if (view === 'add-qr') {
    openAddScreen('qr');
    return true;
  }
  return false;
}

async function initializeFreshQuickVault(): Promise<void> {
  const vault = createEmptyVault();
  const quickKey = generateQuickKey();
  const blob = await encryptVault(vault, quickKey, QUICK_KDF);
  await saveQuickVaultState(blob, quickKey);
  state.vault = vault;
  state.protection = 'quick';
  state.quickKey = quickKey;
  state.password = '';
  state.draftCipher = null;
  resetAddInputs();
  state.sort = resolveSettings(vault.settings).defaultSort;
  applyTheme();
  applyLocaleText();
  showScreen('screen-main');
  await renderAccounts();
  applyRequestedView();
  void ensureDraftCipher();
}

async function start(): Promise<void> {
  hydrateStaticIcons();
  bindEvents();

  const { blob, quickKey, protectionMode } = await loadVaultStorageState();

  if (!blob) {
    await initializeFreshQuickVault();
  } else if (quickKey) {
    let vault: Vault | null = null;
    try {
      vault = await decryptVault(blob, quickKey);
    } catch {
      state.protection = 'password';
      applyTheme();
      applyLocaleText();
      $('#unlock-legacy-note').textContent = t(currentLocale(), 'unlockLegacyNotice');
      $('#unlock-legacy-note').hidden = false;
      $('#btn-unlock-start-fresh').hidden = false;
      showScreen('screen-unlock');
    }
    if (vault) {
      if (protectionMode !== 'quick') {
        await saveQuickVaultState(blob, quickKey);
      }
      state.vault = vault;
      state.protection = 'quick';
      state.quickKey = quickKey;
      state.draftCipher = null;
      state.sort = resolveSettings(vault.settings).defaultSort;
      applyTheme();
      applyLocaleText();
      const restored = await restoreDraftIfPresent();
      if (!applyRequestedView() && !restored) {
        showScreen('screen-main');
        await renderAccounts();
      } else if (!restored) {
        await renderAccounts();
      }
      void ensureDraftCipher();
    }
  } else {
    state.protection = 'password';
    const session = await loadSessionUnlock();
    let sessionVault: Vault | null = null;
    if (session) {
      try {
        const candidate = await decryptVault(blob, session.password);
        if (candidate.settings.autoLock !== 'close') {
          sessionVault = candidate;
        } else {
          await clearSessionUnlock();
        }
      } catch {
        await clearSessionUnlock();
      }
    }

    if (sessionVault && session) {
      state.vault = sessionVault;
      state.password = session.password;
      state.draftCipher = null;
      state.sort = resolveSettings(sessionVault.settings).defaultSort;
      applyTheme();
      applyLocaleText();
      armAutoLock();
      const restored = await restoreDraftIfPresent();
      if (!applyRequestedView() && !restored) {
        showScreen('screen-main');
        await renderAccounts();
      } else if (!restored) {
        await renderAccounts();
      }
      void ensureDraftCipher();
    } else {
      applyTheme();
      applyLocaleText();
      if (protectionMode !== 'password') {
        $('#unlock-legacy-note').textContent = t(currentLocale(), 'unlockLegacyNotice');
        $('#unlock-legacy-note').hidden = false;
        $('#btn-unlock-start-fresh').hidden = false;
      } else {
        $('#unlock-legacy-note').hidden = true;
        $('#btn-unlock-start-fresh').hidden = true;
      }
      showScreen('screen-unlock');
      inputEl('#unlock-password').focus();
    }
  }

  state.tickTimer = window.setInterval(() => {
    void updateLiveCounters();
  }, 1000);
}

void start().catch(() => {
  showToast('Storage unavailable');
});
