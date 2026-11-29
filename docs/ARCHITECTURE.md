# Architecture

Vanilla TypeScript MV3 bundle compiled by `esbuild` into `dist/popup.js`, paired with static `popup.html`, `styles.css`, and `manifest.json`. No content scripts, service worker, host permissions, sync, or network APIs.

## Modules (`src/`)

- `types.ts`: Strict TypeScript interfaces for accounts, resolved settings, encrypted vault envelopes, and import/export payloads.
- `encoding.ts`: Canonical Base64, Base64URL, and Base32 codecs.
- `crypto.ts`: AES-256-GCM authenticated vault v2 encryption/decryption with PBKDF2-HMAC-SHA-256 (`600,000` iterations for Master Password, `100,000` for random 256-bit quick-access device keys) and strict schema validation.
- `storage.ts`: `chrome.storage.local` wrappers for `encryptedVault` and optional `quickUnlockKey`.
- `otp.ts` & `otpauth.ts`: RFC 4226 HOTP / RFC 6238 TOTP engines, `otpauth://` URI parser/builder, and manual account factory.
- `migration.ts`: Bounded protobuf wire decoder & encoder for Google Authenticator `otpauth-migration://` multi-batch payloads.
- `qr-encode.ts`: Self-contained ISO/IEC 18004 QR matrix generator and `<canvas>` renderer.
- `qr-decode.ts`: Local multi-pass QR image decoder (`BarcodeDetector` + scaled/binarized/center-cropped `jsQR`).
- `portability.ts`: Multi-app import/export codecs (`otpauth://`, Google Migration, Aegis JSON, 2FAS JSON, Bitwarden JSON, Universal JSON).
- `i18n.ts`: Complete bilingual (`id` / `en`) UI dictionary.
- `modals.ts` & `app.ts`: In-popup modal sheets, SVG template rendering (zero `innerHTML`), live 1-second timer updates, and screen orchestration.
