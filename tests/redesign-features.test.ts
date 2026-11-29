import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import jsQRModule from 'jsqr';
import {
  DEFAULT_KDF,
  QUICK_KDF,
  decryptDraft,
  decryptVault,
  encryptDraftWithCipher,
  encryptVault,
  generateQuickKey,
  prepareDraftCipher,
  resolveSettings,
  validateVault
} from '../src/crypto.js';
import { base64UrlToBytes, bytesToBase32 } from '../src/encoding.js';
import { COPY } from '../src/i18n.js';
import { buildMigrationUris, parseMigrationPayload } from '../src/migration.js';
import { formatOtpDigits, nextOtpForAccount, otpForAccount } from '../src/otp.js';
import { buildOtpAuthUri, createManualAccount, parseOtpAuth } from '../src/otpauth.js';
import {
  exportAegisJson,
  exportOtpAuthText,
  exportUniversalJson,
  parseAnyImportText
} from '../src/portability.js';
import { encodeQrMatrix } from '../src/qr-encode.js';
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
} from '../src/storage.js';
import type { Account, DraftState, Vault } from '../src/types.js';

const jsQR = jsQRModule as unknown as (
  data: Uint8ClampedArray,
  width: number,
  height: number,
  options?: { inversionAttempts?: 'dontInvert' | 'onlyInvert' | 'attemptBoth' | 'invertFirst' }
) => { data: string } | null;

function matrixToRgba(text: string): { data: Uint8ClampedArray; width: number; height: number } {
  const matrix = encodeQrMatrix(text, 'M');
  const quiet = 4;
  const scale = 2;
  const dim = (matrix.size + quiet * 2) * scale;
  const data = new Uint8ClampedArray(dim * dim * 4).fill(255);
  for (let r = 0; r < matrix.size; r++) {
    for (let c = 0; c < matrix.size; c++) {
      const dark = matrix.modules[r * matrix.size + c] === 1;
      const val = dark ? 0 : 255;
      for (let sy = 0; sy < scale; sy++) {
        for (let sx = 0; sx < scale; sx++) {
          const y = (r + quiet) * scale + sy;
          const x = (c + quiet) * scale + sx;
          const idx = (y * dim + x) * 4;
          data[idx] = val;
          data[idx + 1] = val;
          data[idx + 2] = val;
          data[idx + 3] = 255;
        }
      }
    }
  }
  return { data, width: dim, height: dim };
}

function makeSyntheticAccounts(count: number): Account[] {
  const out: Account[] = [];
  for (let i = 0; i < count; i++) {
    const rawSecret = new TextEncoder().encode(`synthetic-secret-key-${String(i).padStart(4, '0')}`);
    out.push({
      id: `acc-${i}`,
      issuer: i % 3 === 0 ? 'ExampleCloud' : i % 3 === 1 ? 'SynthBank' : 'DevPortal',
      accountName: `user${i}@example.test`,
      secret: bytesToBase32(rawSecret),
      algorithm: i % 3 === 0 ? 'SHA-1' : i % 3 === 1 ? 'SHA-256' : 'SHA-512',
      digits: i % 4 === 0 ? 8 : 6,
      period: 30,
      type: i === 2 ? 'hotp' : 'totp',
      ...(i === 2 ? { counter: 7 } : {}),
      favorite: i === 0,
      order: i,
      createdAt: 1_700_000_000_000 + i,
      updatedAt: 1_700_000_000_000 + i
    });
  }
  return out;
}

test('pure TS QR encoder produces valid scannable QR across small, UTF-8, and large migration payloads', () => {
  const single = createManualAccount({
    issuer: 'SynthCafé',
    accountName: 'alice@example.test',
    secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
    type: 'totp',
    algorithm: 'SHA-256',
    digits: 8,
    period: 30
  });
  const uri = buildOtpAuthUri(single);
  const img1 = matrixToRgba(uri);
  assert.equal(jsQR(img1.data, img1.width, img1.height)?.data, uri);

  // Large 10-account Google migration QR payload (high QR version).
  const accounts = makeSyntheticAccounts(10);
  const [migrationUri] = buildMigrationUris(accounts, 10);
  assert.ok(migrationUri);
  const img2 = matrixToRgba(migrationUri);
  assert.equal(jsQR(img2.data, img2.width, img2.height)?.data, migrationUri);
});

test('Google Migration export/import round-trips and splits batches cleanly', () => {
  const accounts = makeSyntheticAccounts(13);
  const uris = buildMigrationUris(accounts, 10);
  assert.equal(uris.length, 2);

  const p0 = parseMigrationPayload(uris[0]!);
  const p1 = parseMigrationPayload(uris[1]!);
  assert.equal(p0.meta.batchSize, 2);
  assert.equal(p0.meta.batchIndex, 0);
  assert.equal(p1.meta.batchSize, 2);
  assert.equal(p1.meta.batchIndex, 1);
  assert.equal(p0.meta.batchId, p1.meta.batchId);

  const combined = [...p0.accounts, ...p1.accounts];
  assert.equal(combined.length, 13);
  for (let i = 0; i < accounts.length; i++) {
    assert.equal(combined[i]!.secret, accounts[i]!.secret);
    assert.equal(combined[i]!.issuer, accounts[i]!.issuer);
    assert.equal(combined[i]!.accountName, accounts[i]!.accountName);
    assert.equal(combined[i]!.algorithm, accounts[i]!.algorithm);
    assert.equal(combined[i]!.digits, accounts[i]!.digits);
    assert.equal(combined[i]!.type, accounts[i]!.type);
    if (accounts[i]!.type === 'hotp') {
      assert.equal(combined[i]!.counter, accounts[i]!.counter);
    }
  }
});

test('manual account creation and otpauth URI builder round-trip', async () => {
  const manual = createManualAccount({
    issuer: 'GitLab',
    accountName: 'dev@example.test',
    secret: 'jbsw y3dp ehpk 3pxp',
    type: 'totp',
    algorithm: 'SHA-1',
    digits: 6,
    period: 45
  });
  const uri = buildOtpAuthUri(manual);
  const parsed = parseOtpAuth(uri);
  assert.equal(parsed.issuer, 'GitLab');
  assert.equal(parsed.accountName, 'dev@example.test');
  assert.equal(parsed.secret, manual.secret);
  assert.equal(parsed.period, 45);

  const cur = await otpForAccount(manual, 60_000);
  const nxt = await nextOtpForAccount(manual, 60_000);
  assert.equal(cur.length, 6);
  assert.equal(nxt.length, 6);
  assert.equal(formatOtpDigits(cur, true).length, 7);
  assert.equal(formatOtpDigits(cur, false), cur);

  // Missing issuer or account name is rejected for manual entry
  assert.throws(() =>
    createManualAccount({
      issuer: '',
      accountName: 'dev@example.test',
      secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
      type: 'totp',
      algorithm: 'SHA-1',
      digits: 6,
      period: 30
    })
  );
  assert.throws(() =>
    createManualAccount({
      issuer: 'GitLab',
      accountName: '   ',
      secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
      type: 'totp',
      algorithm: 'SHA-1',
      digits: 6,
      period: 30
    })
  );
});

test('universal import/export supports otpauth txt, universal JSON, Aegis, 2FAS, and Bitwarden', () => {
  const accounts = makeSyntheticAccounts(3);

  const txt = exportOtpAuthText(accounts);
  const fromTxt = parseAnyImportText(txt);
  assert.equal(fromTxt.format, 'otpauth');
  assert.equal(fromTxt.accounts.length, 3);

  const ujson = exportUniversalJson(accounts);
  const fromUjson = parseAnyImportText(ujson);
  assert.equal(fromUjson.format, 'universal-json');
  assert.equal(fromUjson.accounts.length, 3);

  const aegis = exportAegisJson(accounts);
  const fromAegis = parseAnyImportText(aegis);
  assert.equal(fromAegis.format, 'aegis-json');
  assert.equal(fromAegis.accounts.length, 3);
  assert.equal(fromAegis.accounts[2]!.type, 'hotp');
  assert.equal(fromAegis.accounts[2]!.counter, 7);

  // 2FAS sample
  const twoFasSample = JSON.stringify({
    services: [
      {
        name: 'CloudService',
        secret: accounts[0]!.secret,
        otp: {
          account: 'admin@example.test',
          issuer: 'CloudService',
          digits: 6,
          period: 30,
          algorithm: 'SHA1',
          tokenType: 'TOTP'
        }
      }
    ]
  });
  const fromTwoFas = parseAnyImportText(twoFasSample);
  assert.equal(fromTwoFas.format, '2fas-json');
  assert.equal(fromTwoFas.accounts[0]!.issuer, 'CloudService');

  // Bitwarden sample (both raw secret and otpauth URI)
  const bitwardenSample = JSON.stringify({
    encrypted: false,
    items: [
      { name: 'Repo', login: { username: 'coder@example.test', totp: accounts[0]!.secret } },
      { name: 'Mail', login: { username: 'mail@example.test', totp: buildOtpAuthUri(accounts[1]!) } },
      { name: 'NoOtp', login: { username: 'plain@example.test', totp: null } }
    ]
  });
  const fromBitwarden = parseAnyImportText(bitwardenSample);
  assert.equal(fromBitwarden.format, 'bitwarden-json');
  assert.equal(fromBitwarden.accounts.length, 2);

  // Encrypted external exports return clear diagnostic codes
  assert.throws(() => parseAnyImportText(JSON.stringify({ db: 'encrypted-base64' })), /AEGIS_ENCRYPTED_UNSUPPORTED/);
  assert.throws(
    () => parseAnyImportText(JSON.stringify({ services: [], servicesEncrypted: 'cipher' })),
    /TWOFAS_ENCRYPTED_UNSUPPORTED/
  );
  assert.throws(
    () => parseAnyImportText(JSON.stringify({ encrypted: true, items: [] })),
    /BITWARDEN_ENCRYPTED_UNSUPPORTED/
  );
});

test('quick key passwordless mode transitions cleanly to master password and validates extended settings', async () => {
  const quickKey = generateQuickKey();
  assert.ok(quickKey.length >= 32);

  const vault: Vault = {
    version: 1,
    accounts: makeSyntheticAccounts(1),
    settings: {
      theme: 'dark',
      locale: 'en',
      autoLock: 5,
      showTimer: false,
      hideCodes: true,
      showNextCode: false,
      groupedCodes: true,
      compactMode: true,
      defaultSort: 'alpha'
    }
  };

  const quickBlob = await encryptVault(vault, quickKey, QUICK_KDF);
  const decryptedQuick = await decryptVault(quickBlob, quickKey);
  assert.deepEqual(decryptedQuick, vault);

  // Transition to master password
  const masterBlob = await encryptVault(decryptedQuick, 'synthetic-master-pass-99', DEFAULT_KDF);
  await assert.rejects(() => decryptVault(masterBlob, quickKey));
  const decryptedMaster = await decryptVault(masterBlob, 'synthetic-master-pass-99');
  assert.equal(decryptedMaster.settings.showTimer, false);
  assert.equal(decryptedMaster.settings.hideCodes, true);
  assert.equal(resolveSettings({ theme: 'light', locale: 'id', autoLock: 'close' }).showTimer, true);
  assert.equal(resolveSettings({ theme: 'light', locale: 'id', autoLock: 'close' }).showNextCode, true);

  // 'browser-close' auto-lock setting validates cleanly
  const browserCloseVault = validateVault({
    ...vault,
    settings: { ...vault.settings, autoLock: 'browser-close' }
  });
  assert.equal(browserCloseVault.settings.autoLock, 'browser-close');

  // Session unlock persistence respects expiry and manual clear
  const sessionStore = new Map<string, unknown>();
  (globalThis as unknown as { chrome: unknown }).chrome = {
    storage: {
      local: {
        async get() { return {}; },
        async set() {},
        async remove() {},
        async clear() {}
      },
      session: {
        async get(keys: string | string[]) {
          const arr = Array.isArray(keys) ? keys : [keys];
          const out: Record<string, unknown> = {};
          for (const k of arr) if (sessionStore.has(k)) out[k] = sessionStore.get(k);
          return out;
        },
        async set(items: Record<string, unknown>) {
          for (const [k, v] of Object.entries(items)) sessionStore.set(k, v);
        },
        async remove(keys: string | string[]) {
          for (const k of Array.isArray(keys) ? keys : [keys]) sessionStore.delete(k);
        }
      }
    }
  };
  await saveSessionUnlock('synthetic-pass-1', null);
  assert.deepEqual(await loadSessionUnlock(1_000), { password: 'synthetic-pass-1', expiresAt: null });
  await saveSessionUnlock('synthetic-pass-2', 5_000);
  assert.deepEqual(await loadSessionUnlock(4_999), { password: 'synthetic-pass-2', expiresAt: 5_000 });
  assert.equal(await loadSessionUnlock(5_000), null);
  await saveSessionUnlock('synthetic-pass-3', null);
  await clearSessionUnlock();
  assert.equal(await loadSessionUnlock(1_000), null);

  // Invalid extended setting type rejected
  assert.throws(() =>
    validateVault({
      ...vault,
      settings: { ...vault.settings, hideCodes: 'yes' }
    })
  );
});

test('popup HTML DOM IDs, SVG templates, fonts, and i18n keys stay consistent', () => {
  const html = readFileSync('src/popup.html', 'utf8');
  const css = readFileSync('src/styles.css', 'utf8');
  const appTs = readFileSync('src/app.ts', 'utf8');

  // Verify only Space Grotesk and JetBrains Mono fonts are configured (no OS/system fallbacks)
  assert.ok(css.includes('"Space Grotesk"'));
  assert.ok(css.includes('"JetBrains Mono"'));
  assert.ok(/body\s*\{[^}]*font-family:\s*var\(--font-ui\)/.test(css));
  assert.equal(/-(?:apple-system)|BlinkMacSystemFont|system-ui|ui-monospace|Menlo|Consolas/i.test(css), false);

  // Check every template referenced in app.ts exists in popup.html
  const tplMatches = appTs.matchAll(/cloneTpl\('([^']+)'\)/g);
  for (const match of tplMatches) {
    assert.ok(html.includes(`id="${match[1]}"`), `Missing template #${match[1]} in popup.html`);
  }

  // Check every '#id' selector used in app.ts exists in popup.html
  const idMatches = appTs.matchAll(/(?:\$|inputEl|selectEl|areaEl|querySelector<[^>]+>)\(['"]#([a-z0-9-]+)['"]\)/g);
  for (const match of idMatches) {
    assert.ok(html.includes(`id="${match[1]}"`), `Missing element #${match[1]} in popup.html`);
  }

  // Check i18n parity across all 10 global locales
  const idKeys = Object.keys(COPY.id).sort();
  for (const [locale, dict] of Object.entries(COPY)) {
    const keys = Object.keys(dict).sort();
    assert.deepEqual(keys, idKeys, `Locale ${locale} keys mismatch`);
  }
});

test('atomic quick-vault and password-vault storage state survives simulated popup close/reopen with sorted dict keys', async () => {
  const sortKeysAlphabetically = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(sortKeysAlphabetically);
    if (!value || typeof value !== 'object') return value;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      sorted[key] = sortKeysAlphabetically((value as Record<string, unknown>)[key]);
    }
    return sorted;
  };

  const store = new Map<string, unknown>();
  (globalThis as unknown as { chrome: unknown }).chrome = {
    storage: {
      local: {
        async get(keys: string | string[]) {
          const arr = Array.isArray(keys) ? keys : [keys];
          const out: Record<string, unknown> = {};
          for (const k of arr) {
            if (store.has(k)) out[k] = sortKeysAlphabetically(store.get(k));
          }
          return out;
        },
        async set(items: Record<string, unknown>) {
          for (const [k, v] of Object.entries(items)) {
            store.set(k, sortKeysAlphabetically(v));
          }
        },
        async remove(keys: string | string[]) {
          const arr = Array.isArray(keys) ? keys : [keys];
          for (const k of arr) store.delete(k);
        },
        async clear() {
          store.clear();
        }
      }
    }
  };

  const vault: Vault = {
    version: 1,
    accounts: makeSyntheticAccounts(2),
    settings: { theme: 'system', locale: 'id', autoLock: 'close' }
  };

  // Fresh quick vault saved atomically
  const qk = generateQuickKey();
  const quickBlob = await encryptVault(vault, qk, QUICK_KDF);
  await saveQuickVaultState(quickBlob, qk);

  // Reopen popup: quickKey and protectionMode='quick' are present, decrypts cleanly without password
  const loadedQuick = await loadVaultStorageState();
  assert.equal(loadedQuick.protectionMode, 'quick');
  assert.equal(loadedQuick.quickKey, qk);
  assert.ok(loadedQuick.blob);
  const decQuick = await decryptVault(loadedQuick.blob, loadedQuick.quickKey!);
  assert.equal(decQuick.accounts.length, 2);

  // Enable master password in Settings: quickUnlockKey is removed, protectionMode='password'
  const passBlob = await encryptVault(decQuick, 'synthetic-user-pass-42', DEFAULT_KDF);
  await savePasswordVaultState(passBlob);

  const loadedPass = await loadVaultStorageState();
  assert.equal(loadedPass.protectionMode, 'password');
  assert.equal(loadedPass.quickKey, null);
  assert.ok(loadedPass.blob);
  const decPass = await decryptVault(loadedPass.blob, 'synthetic-user-pass-42');
  assert.equal(decPass.accounts.length, 2);

  await clearAllVaultData();
  const cleared = await loadVaultStorageState();
  assert.equal(cleared.blob, null);
  assert.equal(cleared.quickKey, null);
  assert.equal(cleared.protectionMode, null);
});

test('handles real-world iOS Google Authenticator migration quirks (standard Base64, negative 10-byte varint batch_id, proto3 defaults, 64-bit secret)', () => {
  const encodeVarintSigned = (val: bigint): number[] => {
    let v = BigInt.asUintN(64, val);
    const out: number[] = [];
    while (v >= 0x80n) {
      out.push(Number((v & 0x7fn) | 0x80n));
      v >>= 7n;
    }
    out.push(Number(v));
    return out;
  };
  const field = (num: number, wire: number, data: number[]) => [
    (num << 3) | wire,
    ...(wire === 2 ? [data.length] : []),
    ...data
  ];

  // 8-byte (64-bit) secret + duplicated Issuer:name + proto3 unspecified defaults (0)
  const secret8 = Array.from(new TextEncoder().encode('12345678'));
  const accBytes = [
    ...field(1, 2, secret8),
    ...field(2, 2, Array.from(new TextEncoder().encode('SynthApp:user+tag@example.test'))),
    ...field(3, 2, Array.from(new TextEncoder().encode('SynthApp'))),
    ...field(4, 0, [0]),
    ...field(5, 0, [0]),
    ...field(6, 0, [0])
  ];
  // Negative int32 batch_id (-42) produces a 10-byte two's-complement protobuf varint!
  const negBatchId = encodeVarintSigned(-42n);
  assert.equal(negBatchId.length, 10);

  const payloadBytes = Uint8Array.from([
    ...field(1, 2, accBytes),
    ...field(2, 0, [1]),
    ...field(3, 0, [1]),
    ...field(4, 0, [0]),
    ...field(5, 0, negBatchId)
  ]);

  // Standard Base64 (with +, /, =) URL-encoded without trailing slash before ?
  const stdB64 = Buffer.from(payloadBytes).toString('base64');
  const iosUri = `otpauth-migration://offline?data=${encodeURIComponent(stdB64)}`;
  const parsed = parseMigrationPayload(iosUri);
  assert.equal(parsed.accounts.length, 1);
  assert.equal(parsed.accounts[0]!.issuer, 'SynthApp');
  assert.equal(parsed.accounts[0]!.accountName, 'user+tag@example.test');
  assert.equal(parsed.accounts[0]!.algorithm, 'SHA-1');
  assert.equal(parsed.accounts[0]!.digits, 6);
  assert.equal(parsed.accounts[0]!.type, 'totp');

  // Unescaped '+' turned into space by URLSearchParams still decodes cleanly
  assert.deepEqual(base64UrlToBytes('ab cd/ef=='), base64UrlToBytes('ab+cd/ef=='));
});

test('encrypted draft state preserves unsaved forms and QR batch across accidental popup close', async () => {
  const sortKeysAlphabetically = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(sortKeysAlphabetically);
    if (!value || typeof value !== 'object') return value;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      sorted[key] = sortKeysAlphabetically((value as Record<string, unknown>)[key]);
    }
    return sorted;
  };
  const store = new Map<string, unknown>();
  (globalThis as unknown as { chrome: unknown }).chrome = {
    storage: {
      local: {
        async get(keys: string | string[]) {
          const arr = Array.isArray(keys) ? keys : [keys];
          const out: Record<string, unknown> = {};
          for (const k of arr) if (store.has(k)) out[k] = sortKeysAlphabetically(store.get(k));
          return out;
        },
        async set(items: Record<string, unknown>) {
          for (const [k, v] of Object.entries(items)) store.set(k, sortKeysAlphabetically(v));
        },
        async remove(keys: string | string[]) {
          for (const k of Array.isArray(keys) ? keys : [keys]) store.delete(k);
        },
        async clear() {
          store.clear();
        }
      }
    }
  };

  const qk = generateQuickKey();
  const cipher = await prepareDraftCipher(qk, QUICK_KDF);
  const sampleAccounts = makeSyntheticAccounts(2);
  const draft: DraftState = {
    version: 1,
    savedAt: Date.now(),
    screen: 'screen-add',
    filter: 'favorite',
    search: 'synth',
    sort: 'alpha',
    addTab: 'manual',
    transferMode: 'import',
    exportTab: 'google-qr',
    manual: {
      issuer: 'SynthApp',
      account: 'user@example.test',
      secret: sampleAccounts[0]!.secret,
      type: 'totp',
      algorithm: 'SHA-256',
      digits: 8,
      period: '30',
      counter: '0'
    },
    uriText: 'otpauth://totp/Example:user@example.test?secret=GEZDGNBVGY3TQOJQ',
    qrQueue: {
      accounts: sampleAccounts,
      filesCount: 1,
      seenUris: ['otpauth-migration://offline/?data=sample'],
      batchProgress: { batchId: 42, batchSize: 2, loadedIndices: [0] }
    },
    pendingImport: null
  };

  const encrypted = await encryptDraftWithCipher(draft, cipher);
  await saveDraftBlob(encrypted);

  const loadedBlob = await loadDraftBlob();
  assert.ok(loadedBlob);
  const restored = await decryptDraft(loadedBlob, qk);
  assert.deepEqual(restored, draft);
  assert.equal(await decryptDraft(loadedBlob, 'wrong-key'), null);

  await clearDraftBlob();
  assert.equal(await loadDraftBlob(), null);
});
