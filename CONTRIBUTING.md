# Contributing

## Local Development

```bash
export CARGO_TARGET_DIR=/tmp/bundletrace-target
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Design Rules

1. **Offline and deterministic:** parsers and analyzers never execute target code or issue outbound HTTP requests.
2. **Bounded parsing:** every archive/file/entry reader enforces explicit byte, entry-count, and nesting limits.
3. **Never emit raw secrets:** credential-like literals, HAR headers/cookies, and secret query parameters must pass through `bt_core::redact`.
4. **Tests use synthetic fixtures only:** never commit proprietary bundles, real HAR captures, or active vulnerability disclosures.
5. **Explicit confidence levels:** heuristic findings must be labeled `heuristic`; AST/semantic findings backed by resolved scopes/symbols are labeled `high`.

## Commit Style

Use small, scoped conventional commits (for example: `feat(ingest): bound ASAR header pickle decoding`, `fix(js): avoid panic on empty member expression`, `test(har): assert cookie value redaction`).
