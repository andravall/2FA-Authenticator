<div align="center">
  <img src="src/icons/icon-128.png" width="76" height="76" alt="2FA Authenticator icon">
  <h1>2FA Authenticator</h1>
  <p>
    Local-first Chromium Manifest V3 authenticator with offline encrypted storage, Google Authenticator QR migration, and zero network permissions.
  </p>
  <p>
    <strong>v0.3.0</strong> &middot; MV3 Extension &middot; TypeScript &middot; AES-256-GCM &middot; Offline-First &middot; MIT License
  </p>
</div>

---

## Why 2FA Authenticator

Most browser 2FA extensions request `tabs`, `<all_urls>`, content scripts, or cloud sync permissions that expose every page you visit. **2FA Authenticator** runs strictly inside its popup and extension local storage:

- **Zero network access** — `connect-src 'none'` in [manifest.json](src/manifest.json) with zero telemetry, analytics, remote fonts, or external API calls.
- **Minimal permissions** — Only `storage` (local extension vault) and `clipboardWrite` (copy OTP codes). Never requests `tabs`, `history`, `scripting`, or host permissions.
- **100% bundled runtime** — `Space Grotesk` and `JetBrains Mono` fonts, pure TypeScript ISO 18004 QR encoding ([src/qr-encode.ts](src/qr-encode.ts)), protobuf migration codecs, and `jsQR` 1.4.0 local decoding are compiled directly into `dist/`.

> **Status note:** Cryptographic primitives, strict schema validation, QR pixel decoding/encoding, import/export formats, and static security scans pass locally (`npm run verify`). Interactive runtime testing in Chrome/Helium ([docs/BROWSER_MANUAL_QA.md](docs/BROWSER_MANUAL_QA.md)) and an independent security audit remain recommended before storing high-value real credentials.

---

## Key Features

### Vault & Security
- **Instant Start (`quick` mode):** Opens immediately into your codes without forcing a password screen upfront, while keeping vault data encrypted at rest (`AES-256-GCM`).
- **Optional Master Password:** Enable, change, or remove a Master Password (`PBKDF2-HMAC-SHA-256`, `600,000` iterations) with configurable auto-lock (`close`, `1–30` minutes) under **Settings → Security**.
- **Accidental-Close Draft Recovery:** Unsaved inputs, search/sort state, QR batches, and import preview selections persist in an encrypted temporary draft (`encryptedDraft`) so clicking outside the popup does not wipe your work.

### Flexible Account Input (`+ Add account`)
- **QR Code Tab:** Upload QR images, paste screenshots (`Ctrl/Cmd+V`), or drag & drop multi-QR batches from Google Authenticator (iOS & Android), decoded locally by `BarcodeDetector` + portrait-aware multi-pass `jsQR`. Includes an **Open in tab (`[↗]`)** helper so macOS file pickers do not close the popup.
- **Manual Tab:** Enter required **Issuer** and **Account** alongside a Base32 Secret Key (or paste an `otpauth://` URI to auto-fill fields), configure `TOTP`/`HOTP`, `SHA-1`/`SHA-256`/`SHA-512`, `6`/`8` digits, and interval/counter with a live OTP preview.
- **Paste Tab:** Paste single or multi-line `otpauth://`, `otpauth-migration://`, or supported JSON exports.

### Unified Import & Export (`Import/export`)
- **Import:** QR screenshots, `otpauth://` URIs, Google Migration URIs, Aegis JSON, 2FAS JSON, Bitwarden JSON, Universal JSON, and encrypted `.json` backups.
- **Export:** Multi-batch Google Authenticator QR (`otpauth-migration://`, PNG download), per-account standard `otpauth://` QR, `.txt` URI lists, Universal JSON, Aegis JSON, and password-protected `.json` backups.

### Interface & Global Languages
- Styled exclusively with locally bundled **Space Grotesk** and tabular **JetBrains Mono** plus custom duotone geometric SVG icons.
- **10 global languages:** Bahasa Indonesia (`id`), English (`en`), Español (`es`), Français (`fr`), Deutsch (`de`), Português (`pt`), 日本語 (`ja`), 한국어 (`ko`), 中文 (简体) (`zh`), and العربية (`ar` with RTL layout).
- **Light, Dark, and System themes** in a slim `356×540` Swiss Utility slate-and-amber layout, bottom-edge countdown bar with toggleable monospace seconds badge, `<5s` next-code preview, privacy code masking (`••• •••`), compact mode, search + sort toolbar, integrated header `+` button, bottom action sheet (`⋮`), and centered `420px` card framing in standalone browser tabs.

---

## Repository Structure

```text
.
├── src/                      # Extension TypeScript sources, HTML/CSS, PNG icons, and WOFF2 fonts
├── tests/                    # Automated crypto, OTP, QR fixture, migration, and DOM tests
├── scripts/                  # Build, lint, security-check, secret-scan, and artifact checks
├── docs/                     # Architecture, cryptography, privacy, install, and QA guides
│   └── (public architecture, compatibility, security, privacy, and testing guides)
├── README.md
├── LICENSE                   # MIT License
├── SECURITY.md               # Security policy and threat boundaries
├── CHANGELOG.md              # Release history
└── package.json
```

---

## Install & Build from Source

Requires **Node.js 20+**.

```sh
# 1. Install dependencies
npm install

# 2. Run typecheck, unit tests, lint, production build, and security checks
npm run verify
```

### Load in Chromium / Chrome / Helium / Brave

1. Open `chrome://extensions` (or your browser's Extensions page).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select the generated `dist/` folder.
4. Test first in an isolated browser profile using synthetic credentials (see [docs/BROWSER_MANUAL_QA.md](docs/BROWSER_MANUAL_QA.md)).

---

## Architecture & Security Model

| Layer | Implementation |
| --- | --- |
| Cipher & Key Derivation | AES-256-GCM authenticated vault envelope v2 (`aadFor` canonical AAD) + PBKDF2-HMAC-SHA-256 (`600,000` iter for password mode) |
| Extension Permissions | `storage`, `clipboardWrite` only |
| Content Security Policy | `script-src 'self'; object-src 'none'; connect-src 'none'; img-src 'self'; style-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'` |
| QR Engine | Pure TypeScript ISO/IEC 18004 encoder ([src/qr-encode.ts](src/qr-encode.ts)) + local `BarcodeDetector`/`jsQR` multi-pass decoder ([src/qr-decode.ts](src/qr-decode.ts)) |
| DOM Safety | Zero `innerHTML` assignments; strict HTML `<template>` instantiation and `textContent` escaping |

### Important Security Notes

- In **Direct Access (passwordless)** mode, the local random unlock key is saved in extension storage (`chrome.storage.local`) so the popup opens immediately. Anyone with access to that unlocked browser profile can read codes until a Master Password is enabled in Settings.
- Unencrypted transfer exports (QRs, `.txt` URIs, Universal/Aegis JSON) contain plaintext secrets by design for cross-app portability. Delete temporary export files after migration.

---

## Development Scripts

| Command | Description |
| --- | --- |
| `npm run verify` | Runs `typecheck`, `test`, `lint`, `build:production`, `security-check`, `secret-scan`, and `artifact-check` |
| `npm run test` | Runs Node test runner across `tests/*.test.ts` (21 tests) |
| `npm run coverage` | Runs test suite with coverage report |
| `npm run build:production` | Builds production extension bundle into `dist/` |

---

## Documentation

- [Installation Guide](docs/INSTALLATION.md)
- [Cryptography Specification](docs/CRYPTOGRAPHY.md)
- [Architecture Overview](docs/ARCHITECTURE.md)
- [Security Policy](SECURITY.md) & [Threat Model](docs/THREAT_MODEL.md)
- [Privacy Policy](docs/PRIVACY.md)
- [Testing & Verification](docs/TESTING.md) & [Manual Browser QA](docs/BROWSER_MANUAL_QA.md)
- [Third-Party Notices](docs/THIRD_PARTY_NOTICES.md)
- [Changelog](CHANGELOG.md)

---

## License & Disclaimer

Licensed under the [MIT License](LICENSE).

**2FA Authenticator** is an independent local-only open-source project and is not affiliated with, endorsed by, or sponsored by Google LLC or Google Authenticator.

