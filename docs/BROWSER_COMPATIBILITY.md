# Browser compatibility

Manifest uses MV3 action popup, `chrome.storage.local`, Web Crypto, Clipboard API, and optional `BarcodeDetector`.

Chrome: **NOT VERIFIED**. No Google Chrome bundle was found in `/Applications` or `~/Applications` during this run.

Helium: **BLOCKED**. Helium 0.22.5.1 ARM64 was found at `/Applications/Helium.app`, but `open` returned macOS `kLSNoExecutableErr` and direct isolated launch did not expose the requested DevTools endpoint.

Manual checklist is in `INSTALLATION.md`. Do not use a primary browser profile or real credentials for first install.

Detailed isolated-profile checklist is in `BROWSER_MANUAL_QA.md`.
