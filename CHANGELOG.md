# Changelog

## 0.1.0

- Added MV3 local-only extension foundation.
- Added PBKDF2/AES-GCM encrypted vault.
- Added RFC 4226 HOTP engine and manual otpauth import.
- Added minimal popup UI and security documentation.

## 0.2.0

- Added authenticated vault envelope v2 with strict schema validation.
- Added RFC SHA-256/SHA-512 tests and synthetic migration fixture.
- Added local QR capability path, settings, password change, auto-lock timer, sorting, editing, and fresh-install restore.
- Added secret scan, artifact check, security audit, QA, browser, performance, and checksum reports.

## 0.2.1 upstream adaptation review

- Audited Authenticator Extension v8.0.2 and development commit provenance.
- Rejected direct adoption of upstream crypto, cloud, content-script, and framework dependencies.
- Added local import preview, explicit QR paste, drag/drop QR input, and bounded QR decoding helper.

## Synthetic QR verification

- Added 13 local PNG fixtures for TOTP, HOTP, migration, duplicate, malformed, and non-OTP payloads.
- Added jsQR RGBA pixel decoding tests and strict parser routing tests.
- Added manual Helium QR QA guide.

## 0.3.0 total frontend & backend redesign

- Removed mandatory startup password gate; fresh installs start in Direct Access (`quick`) mode with encrypted-at-rest local storage, while Master Password enable/change/disable controls live in Settings.
- Redesigned popup UI/UX (`400x580`) with full Indonesian/English localization, neutral light/dark/system themes, locally bundled `Space Grotesk` and `JetBrains Mono` fonts (`dist/fonts/`), custom chronometer-keyhole PNG icons (`dist/icons/`), service monogram avatars, live 30s pulse strip, circular per-card countdown rings, next-code preview, privacy code masking, compact mode, search (`/`), filter chips, and in-popup modals.
- Fixed AES-GCM AAD KDF key-order canonicalization (`aadFor`) for `chrome.storage.local` alphabetical dictionary key sorting and atomic `quickUnlockKey` / `protectionMode` storage persistence.
- Added multi-method account input: guided Google Authenticator (iPhone/Android) multi-QR batch import with multi-pass QR decoding, manual setup key form with live OTP preview and service presets, URI batch paste, and Aegis/2FAS/Bitwarden/Universal JSON import.
- Added pure TypeScript ISO/IEC 18004 QR code encoder (`src/qr-encode.ts`) and Google Migration protobuf encoder (`buildMigrationUris`) for exporting back to Google Authenticator iPhone/Android (with batch paging), per-account standard QR codes, `.txt` URI lists, Universal JSON, Aegis JSON, and encrypted backups.
- Fixed mobile Google Authenticator QR screenshot import: added portrait crop bands, native-pixel & Otsu adaptive thresholding in `src/qr-decode.ts`, standard Base64 (`+`, `/`, `=`) support in `src/encoding.ts`, 10-byte negative `batch_id` varints & proto3 default handling in `src/migration.ts`, and 64-bit (5+ byte) secret acceptance.
- Trimmed formal filler text across screens and added interactive SVG supporting icons (`tpl-icon-*`) including direct favorite toggle, eye open/off toggle, copy checkmark, and icon-backed tabs/menus.
- Added encrypted-at-rest draft persistence (`encryptedDraft` via AES-256-GCM) so accidentally clicking outside the popup preserves active screen, tabs, search/filter, manual key fields, URI text, QR batch queue, and import preview selections.
- Focused home screen layout (minimalist topbar + centered empty state with `+ Tambah akun` tonal button) and structured Settings page (`APPEARANCE` 3-way theme segmented toggle, 10 global languages with Arabic RTL support, `Show timer` toggle; `CODES` display toggles; `IMPORT/EXPORT` row link; `SECURITY` password protection toggle + inline delete vault card; `VAULT INFO`).
- Redesigned `Add account` as a dimmed backdrop overlay modal (`QR code`, `Manual` with visible 2×2 options grid and monospace `<textarea>` secret, `Paste`) and unified `Import/export` (`Import` dashed dropzone + paste box; `Export` showing empty state when zero accounts exist).
- Added `[↗]` open-in-tab helper for safe macOS file dialogs alongside `@media (min-width: 440px)` centered card layout (`max-width: 460px`) so opening extension views in a full browser tab never stretches awkwardly edge-to-edge.
- Redesigned UI into an original slim `356×540` **Swiss Utility** aesthetic (Slate matte `#0e0f11`/`#f6f6f3` + Warm Amber `#f59e0b` accent), integrated header `+` button replacing the floating FAB, structured token cards with thin bottom-edge countdown bars and monospace seconds pills, and compact 2-column Issuer/Account manual form.
- Enforced required `Issuer` and `Account` fields in `createManualAccount`, manual add form, edit account modal, all 10 locale labels, and unit tests.
- Upgraded Google Authenticator–adapted PNG icons (`src/icons/icon-{16,32,48,128}.png`) to full-bleed transparent 5-arm pinwheel emblems without shrinking frame boxes and rendered directly as PNG in topbar (`26×26`) and unlock screen (`44×44`), paired with duotone geometric SVG UI icons (`tpl-icon-*`) and strict `Space Grotesk` + `JetBrains Mono` local typography without OS fallback stacks.
- Rebranded extension to `2FA Authenticator` across manifest, HTML, localization, and backup filenames while preserving backward-compatible encrypted vault envelope format IDs.
- Applied `Space Grotesk` explicitly on `body` and interactive form controls (`button`, `input`, `textarea`, `select`) in `src/styles.css` so browser extension user-agent stylesheets (`system-ui`) cannot override bundled typography.
- Added MIT `LICENSE`, organized architecture/security/audit markdown documentation into `docs/` and `docs/reports/`, removed local machine paths from documentation, and expanded [README.md](README.md) for public release.
- Added `Ketika browser ditutup` (`browser-close`) and timed (`1–30` min) auto-lock persistence via MV3 RAM-only `chrome.storage.session` (`src/storage.ts`), made the Auto-lock selector always visible in Settings → Security with guidance when Master Password is off, and aligned popup layout dimensions to a 4px/8px grid (`360×544 px`).
- Added unit tests covering QR encoding/decoding across QR versions, Google Migration round-trip batching, iOS migration payload quirks, universal import/export formats, quick-key-to-master-password transitions, sorted storage dictionary keys, encrypted draft restoration, `showTimer` setting, font stack rules, 10-locale `COPY` key parity, and DOM/i18n consistency.

## Repository restructuring

- Added private source-of-truth operations documentation, default-deny public allowlist, isolated public snapshot publisher, and manual publication workflow.
- Migrated GitHub to `andravall/2FA-Authenticator-private` as private source and republished a clean 72-file public snapshot at `andravall/2FA-Authenticator`.

- Corrected public snapshot commit attribution to the repository owner account.
