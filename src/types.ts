export type Algorithm = 'SHA-1' | 'SHA-256' | 'SHA-512';
export type OtpType = 'totp' | 'hotp';
export type Theme = 'system' | 'light' | 'dark';
export type Locale = 'id' | 'en' | 'es' | 'fr' | 'de' | 'pt' | 'ja' | 'ko' | 'zh' | 'ar';
export type AutoLock = 'close' | 'browser-close' | 1 | 5 | 10 | 15 | 30;
export type SortMode = 'custom' | 'alpha' | 'created';
export type FilterMode = 'all' | 'favorite' | 'totp' | 'hotp';
export type ProtectionMode = 'quick' | 'password';

export interface Account {
  id: string;
  issuer: string;
  accountName: string;
  secret: string;
  algorithm: Algorithm;
  digits: 6 | 8;
  period: number;
  type: OtpType;
  counter?: number;
  favorite: boolean;
  order: number;
  createdAt: number;
  updatedAt: number;
}

export interface Settings {
  theme: Theme;
  locale: Locale;
  autoLock: AutoLock;
  showTimer?: boolean;
  hideCodes?: boolean;
  showNextCode?: boolean;
  groupedCodes?: boolean;
  compactMode?: boolean;
  tapToCopy?: boolean;
  defaultSort?: SortMode;
}

export interface ResolvedSettings {
  theme: Theme;
  locale: Locale;
  autoLock: AutoLock;
  showTimer: boolean;
  hideCodes: boolean;
  showNextCode: boolean;
  groupedCodes: boolean;
  compactMode: boolean;
  tapToCopy: boolean;
  defaultSort: SortMode;
}

export interface Vault {
  version: 1;
  accounts: Account[];
  settings: Settings;
}

export interface KdfParams {
  name: 'PBKDF2';
  hash: 'SHA-256';
  iterations: number;
}

export interface EncryptedVault {
  format: 'private-authenticator-v1';
  version: 1 | 2;
  kdf: KdfParams;
  salt: string;
  iv: string;
  ciphertext: string;
}

export interface MigrationBatchMeta {
  version: number;
  batchSize: number;
  batchIndex: number;
  batchId: number;
}

export interface MigrationParseResult {
  accounts: Account[];
  meta: MigrationBatchMeta;
}

export type ImportSourceFormat =
  | 'otpauth'
  | 'google-migration'
  | 'aegis-json'
  | '2fas-json'
  | 'bitwarden-json'
  | 'universal-json';

export interface ParsedImportBundle {
  format: ImportSourceFormat;
  accounts: Account[];
  skipped: number;
  migrationMeta?: MigrationBatchMeta;
}

export type ExportFormat =
  | 'google-qr'
  | 'otpauth-qr'
  | 'otpauth-txt'
  | 'universal-json'
  | 'aegis-json'
  | 'encrypted-backup';

export interface DraftState {
  version: 1;
  savedAt: number;
  screen: 'screen-main' | 'screen-add' | 'screen-import-preview' | 'screen-transfer' | 'screen-settings';
  filter: FilterMode;
  search: string;
  sort: SortMode;
  addTab: 'qr' | 'manual' | 'paste';
  transferMode: 'import' | 'export';
  exportTab: 'google-qr' | 'otpauth-qr' | 'files' | 'backup';
  manual: {
    issuer: string;
    account: string;
    secret: string;
    type: OtpType;
    algorithm: Algorithm;
    digits: 6 | 8;
    period: string;
    counter: string;
  };
  uriText: string;
  qrQueue: {
    accounts: Account[];
    filesCount: number;
    seenUris: string[];
    batchProgress?: { batchId: number; batchSize: number; loadedIndices: number[] };
  };
  pendingImport: {
    accounts: Account[];
    source: ImportSourceFormat;
    skipped: number;
    selectedIds: string[];
  } | null;
}

export interface EncryptedDraft {
  format: 'private-authenticator-draft-v1';
  version: 1;
  kdf: KdfParams;
  salt: string;
  iv: string;
  ciphertext: string;
}
