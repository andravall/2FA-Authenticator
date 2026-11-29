# Cryptography

AES-256-GCM provides confidentiality and integrity. PBKDF2-HMAC-SHA-256 uses 600,000 iterations by default. Salt and IV are generated with `crypto.getRandomValues`. Vault format is versioned and validates KDF bounds before work. Passwords and decrypted data cannot be guaranteed erased from JavaScript memory.
