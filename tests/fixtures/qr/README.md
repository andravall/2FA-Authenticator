# Synthetic QR fixtures

Generate locally with `node scripts/generate-qr-fixtures.mjs`. `qrcode-generator` is dev-only and never bundled into production.

| ID | Payload | Expected |
|---|---|---|
| QR-01 | TOTP SHA-1, `sha1@example.test`, 6 digits | One valid account |
| QR-02 | TOTP SHA-256, `sha256@example.test`, 6 digits | One valid account |
| QR-03 | TOTP SHA-512, `sha512@example.test`, 6 digits | One valid account |
| QR-04 | TOTP SHA-1, `eight@example.test`, 8 digits | One valid account |
| QR-05 | HOTP SHA-1, counter 4 | One valid account |
| QR-06 | Single Google migration account | One valid account |
| QR-07 | Two Google migration accounts | Two valid accounts |
| QR-08 | Migration batch 1, batch ID 88 | One account, import first |
| QR-09 | Migration batch 2, batch ID 88 | One new account, import second |
| QR-10 | Same payload as QR-01 | Duplicate skipped or rejected |
| QR-11 | Invalid Base32 secret | Validation error |
| QR-12 | Malformed migration Base64URL | Validation error |
| QR-13 | HTTPS payload | Unsupported QR payload error |

All accounts use synthetic secrets. Import flow must show preview and require confirmation before persistence. Re-importing QR-08 or QR-09 must not create duplicates.
