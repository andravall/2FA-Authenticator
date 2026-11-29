# Testing

`npm test` runs synthetic crypto and RFC 4226/RFC 6238 checks. `npm run typecheck`, `npm run lint`, `npm run build`, `npm run audit`, and `npm run security-check` are available. Migration, QR, UI, accessibility, compatibility, and performance suites remain pending.

`npm run verify` additionally runs secret scanning and production artifact checks. Browser-native QR support is capability-checked and fails closed when `BarcodeDetector` is unavailable.

`npm run coverage` uses Node's built-in test coverage. Latest run reported 95.70% line, 78.77% branch, and 98.25% function coverage for tested source modules. Popup UI and browser-only code are excluded from this runtime coverage and remain browser-test gaps.
