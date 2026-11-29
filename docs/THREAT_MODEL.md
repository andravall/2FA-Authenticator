# Threat model

| Threat | Surface | Mitigation | Residual risk | Verification |
|---|---|---|---|---|
| Offline brute force | Master Password vault | PBKDF2 600k, AES-256-GCM | Weak user password | crypto tests |
| Browser profile access | Direct Access (passwordless) mode | Local random key removed once Master Password is enabled | Anyone using the same unlocked OS/browser profile can open popup | documented in Settings |
| Vault tamper | `chrome.storage.local` | AES-GCM tag + AAD | Deletion or corruption | tamper test |
| Malicious QR/URI/JSON | Importer & protobuf parser | Bounded lengths, allow-lists, strict Base32 & schema checks | Novel parser edge defects | parser & fuzz tests |
| XSS | Labels & account metadata | `textContent`, DOM cloning, no `innerHTML`, strict CSP | Browser bug | lint & security-check |
| Unencrypted transfer export | QR / TXT / Universal JSON | Explicit warning; password gate when Master Password is set | User mishandling exported plaintext files | manual QA |
| Clipboard leakage | Click-to-copy | Explicit user click only | OS clipboard history managers | manual QA |
| Supply chain | npm/build | Pinned dependencies, zero network runtime | Compromised build tool | security-check |
| Popup lifecycle | Unlocked popup | Popup-local state, manual/timed lock when password active | Browser lifecycle limits | manual QA |
