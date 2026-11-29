# Security

Threat model assumes browser and OS may be compromised. Extension reduces remote exposure with no host permissions, no network CSP, local-only parsing, strict DOM text rendering, and encrypted storage.

Residual risks include malicious extensions, infostealers, memory inspection while unlocked, clipboard managers, supply-chain compromise of build dependencies, and local tampering with unpacked files. Independent review remains required before real secrets.

Never place real secrets in source, tests, logs, screenshots, or issue text.
