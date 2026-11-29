# Third-party notices

## Authenticator-Extension/Authenticator

Reference only. No source file was copied into Private Authenticator during this adaptation attempt.

Repository: https://github.com/Authenticator-Extension/Authenticator

License: MIT. Copyright (c) 2017 Authenticator Extension.

Stable reference: `a727d763503e435ac57f5128ca49f2e28f1bf4d6` (`v8.0.2`). Development reference: `9d9660bb73700b3e725800edc22836662d94afac`.

## Runtime dependencies

`jsqr` 1.4.0 is bundled as local QR fallback. License Apache-2.0. Exact package integrity is recorded in `package-lock.json`. It receives an RGBA pixel buffer and returns decoded text without network APIs. No `qrcode-reader` wrapper was added.

Build dependencies are listed in `package.json` and locked in `package-lock.json`.


## qrcode-generator

Version 1.4.4. MIT. Development-only QR fixture generator. It is not imported by application source and is not included in `dist`.

## Bundled local fonts

- **Space Grotesk** (`400`, `500`, `600`, `700` latin `.woff2` from `@fontsource/space-grotesk`): SIL Open Font License 1.1.
- **JetBrains Mono** (`500`, `600`, `700` latin `.woff2` from `@fontsource/jetbrains-mono`): SIL Open Font License 1.1.

Both font families are bundled locally under `dist/fonts/` with zero network requests at runtime.
