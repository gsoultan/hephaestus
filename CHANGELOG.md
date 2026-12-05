# Changelog

## v0.2.0 (unreleased)

- **Bundle format v1 is frozen** ([spec](docs/bundle-format.md)). Bundles
  now carry exact data match and fingerprint indexes; unknown payload
  fields are rejected. Golden tests pin the bundle and index encodings.
- **Exact data match** (`detect/edm`): keyed-hash indexes of an
  organisation's records; a match needs several columns of one record close
  together, or one primary column. `hephaestus edm build` builds one from
  CSV.
- **Fingerprinting** (`detect/fingerprint`): winnowing over word or code
  tokens finds copied excerpts of protected documents and source files,
  even re-wrapped or reformatted. `hephaestus fingerprint build`.
- **Documents**: text from Word, Excel, PowerPoint, OpenDocument, zip
  (nested) and PDF, standard library only. Findings name their location
  ("page 2", "word/document.xml").
- **Streaming**: `ScanReader` scans text and gzip streams in 1 MiB chunks
  with flat memory, up to `Budget.MaxStreamBytes`.
- **National IDs**: Spain, Netherlands, Italy, France, Germany, Australia,
  Indonesia, Japan, Mexico, South Africa and South Korea (54 detectors).
- **License**: Apache-2.0.
- Fixes: a bundle test that tampered with the unsigned key-ID hint instead
  of the payload, and so passed or failed at random.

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
