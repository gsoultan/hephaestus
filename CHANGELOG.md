# Changelog

## v0.1.0 (unreleased)

First version of the engine.

- `Engine` with `Compile`, `Scan`, `ScanReader` and `Redact`; immutable and
  safe for concurrent use. Budgets for bytes, decoded bytes and time.
- Detection cascade: Aho-Corasick prefilter, RE2 patterns, checksum
  validators, same-line context words.
- 43 built-in detectors across cards, bank details, government IDs (US, UK,
  CA, IN, BR, SG), personal data, IP addresses and 27 kinds of credentials.
- Gzip and base64 unwrapping.
- Policy format (JSON or YAML via the CLI) with detector selection, channel
  and destination conditions, confidence and count thresholds, and full,
  partial and token masks. Built-in default policy.
- Ed25519-signed policy bundles.
- `hephaestus` CLI: `scan`, `redact`, `policy test`, `policy default`,
  `detectors`, `bundle keygen|build|verify`.
- `bench` module: seeded corpus generator and precision/recall gate.
