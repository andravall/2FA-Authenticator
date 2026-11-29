# Dependencies

Production runtime has one dependency, `jsqr` 1.4.0, Apache-2.0. It provides local QR fallback decoding. Fixture-generation development dependency is `qrcode-generator` 1.4.4, MIT, not bundled into production. Other development dependencies are `@types/node`, `esbuild`, `tsx`, and `typescript`, pinned through `package-lock.json`. `npm audit --omit=optional --audit-level=high` was attempted, but registry DNS failed with `getaddrinfo ENOTFOUND registry.npmjs.org`. Online vulnerability status is NOT VERIFIED.

QR decoding uses browser-native `BarcodeDetector` when available. No QR package was added. This reduces supply-chain and bundle risk, with compatibility tradeoff documented in `BROWSER_COMPATIBILITY.md`.
