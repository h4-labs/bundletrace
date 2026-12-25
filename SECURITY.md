# Security Policy

## Scope

`bundletrace` parses untrusted client bundles (`.js`, `.mjs`, `.cjs`, `.ts`, `.map`), Electron `.asar` archives, `.vsix`/`.crx` ZIP-based packages, `.har` captures, and OpenAPI documents completely offline. It never executes scanned JavaScript or contacts remote URLs discovered inside artifacts.

High-severity reports include:
- Memory exhaustion (OOM), infinite loops, or panics triggered by malformed `.asar`, CRX3, ZIP, sourcemap, or `.har` inputs
- Archive path traversal (`zip-slip`) or symlink escape during inspection
- Raw credential, cookie, or Authorization header values leaked into JSON, SARIF, CycloneDX, OpenAPI, HTML, or structured log outputs

## Reporting a Vulnerability

Do not open a public issue for unpatched security bugs. Report via GitHub Private Vulnerability Reporting on `h4-labs/bundletrace` or email `facundonicolas.dev@gmail.com` with:
- Exact version or commit hash (`bundletrace version`)
- Minimal synthetic reproduction input (never real customer secrets or private HAR captures)
- Expected vs actual behavior and stack trace if applicable

## Supported Versions

Only the latest minor release on `main` receives security fixes.
