# Manual QR test guide

Status: manual browser tests are **NOT RUN** by agent. Run in isolated Helium profile only.

## Preparation

1. Run `npm run build:production`.
2. Open Helium with an isolated profile.
3. Reload unpacked extension from `dist/`.
4. Create or open a synthetic test vault. Never use real authenticator data.
5. Keep `tests/fixtures/qr/` open in Finder.

## Fixture flow

For each valid fixture from QR-01 through QR-09:

1. Open **Tambah akun**.
2. Choose the PNG file, drag it onto the QR drop zone, or paste its image into the URI field.
3. Confirm decoded payload appears in the import preview.
4. Confirm issuer and account metadata.
5. Confirm secret is not shown.
6. Select intended accounts.
7. Confirm import.
8. Verify account count and OTP type in the account list.

Expected results are in `tests/fixtures/qr/README.md`.

## Batch and duplicate tests

1. Import `08-google-migration-batch-1.png`.
2. Confirm one account.
3. Import `09-google-migration-batch-2.png`.
4. Confirm one new account.
5. Import either batch again.
6. Confirm duplicate detection prevents a second copy.
7. Import `10-duplicate-account.png` after QR-01.
8. Confirm duplicate is skipped or rejected in preview.

## Negative tests

- `11-invalid-otpauth.png` must show URI validation error.
- `12-malformed-migration.png` must show migration validation error.
- `13-non-otp-qr.png` must show unsupported payload error.

## Additional checks

- Repeat with drag-and-drop.
- Repeat with explicit image paste.
- Select multiple PNG files in one file chooser.
- Export encrypted backup after successful imports.
- Restore backup in a fresh isolated profile.
- Inspect extension Network panel during import. Expected extension requests are zero.

Record browser version, fixture ID, action, expected result, actual result, and evidence in `QA_REPORT.md`. Do not mark PASS until executed manually.
