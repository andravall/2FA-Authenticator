# Manual browser QA

Use a new Chrome or Helium profile. Do not use real credentials. Synthetic URI:

```text
otpauth://totp/Synthetic:user%40example.test?secret=JBSWY3DPEHPK3PXP&issuer=Synthetic&algorithm=SHA1&digits=6&period=30
```

The secret is synthetic and used only for UI checks.

## Checklist

1. Load `dist/` as unpacked extension.
2. Create a 12-character synthetic master password.
3. Add the URI above and confirm import preview shows account metadata without secret.
4. Verify TOTP display, countdown, search, favorite, edit, delete, and copy feedback.
5. Open Settings. Change theme, locale, and auto-lock. Close and reopen popup. Confirm it starts locked.
6. Change master password. Lock. Confirm old password fails and new password unlocks.
7. Export encrypted backup. Use a fresh isolated profile and restore from setup using the same password.
8. Try malformed URI, oversized file, invalid QR image, and tampered backup. Confirm visible rejection and previous vault preservation.
9. Inspect extension page permissions. Expected permissions are `storage` and `clipboardWrite` only.
10. Inspect the extension page Network panel during startup, unlock, import, backup, restore, and lock. Expected extension-origin requests are zero.

Record browser name, version, OS, actual result, and evidence in `QA_REPORT.md`. A tab-loaded `popup.html` is not equivalent to toolbar popup testing.
