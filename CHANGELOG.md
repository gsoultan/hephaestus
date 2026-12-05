# Changelog

## v1.0.0 (unreleased)

- **Addresses and health data**: `pii.street_address` and a new `health`
  category with `health.condition`, `health.icd10_code`,
  `health.medical_record_number` and `health.us_npi` (60 detectors). The
  default policy masks health data everywhere (`redact-health-data`).
- Line selection for scoped detectors uses an Aho-Corasick pass, and
  anchors written with a leading space match whole words.

- **API freeze**: [what is stable](docs/api-stability.md) under semantic
  versioning from this release.
- **`hephaestusd`**: an HTTP sidecar with scan, streaming scan, redact,
  detector list, Prometheus counters and health endpoints; optional bearer
  token; `SIGHUP` reloads the policy or bundle without dropping requests.
  It never logs content or echoes request bodies in errors.
- **Fuzzing**: the extractors (PDF, Office, zip, gzip, base64), the policy
  parser, the bundle reader and both index decoders, for a minute each on
  every pull request.
- **Speed**: detectors that need a nearby word search only the lines that
  have one; key = value secrets only the lines with their key. Dense text
  scans about 35% faster. `bench/TestLatency` reports p50, p95 and p99 by
  input size, and [the targets are met](docs/performance.md).

## v0.3.0 (unreleased)

- **Secret verification** (`verify`, its own module and opt-in because it
  makes network calls): checks found GitHub, GitLab, Slack, Stripe, OpenAI,
  Anthropic, npm, Hugging Face, SendGrid and DigitalOcean credentials
  against each provider's read-only "who am I" endpoint, and reports live,
  invalid or unknown. Each credential is checked once; webhooks are never
  called.
- **OCR hook**: `WithOCR` reads text from images, from images inside Office
  files and zips, and from scanned PDF pages, within `Budget.MaxImages`.
  The `ocr` module adapts the Tesseract command line.
- **LLM judge hook**: `WithJudge` sends findings in an uncertain confidence
  band, with a short excerpt each, to a reviewer you provide. Calls are
  bounded by `Budget.MaxJudgeCalls` and a timeout; failures leave the
  findings as they were.
- **ML hook** (`detect/ml`): adapts any named-entity model to detectors
  (`ml.<model>.<label>`). No model ships with the engine.
- **Person names**: `pii.person_name`, a given-name gazetteer next to words
  such as "name", "patient" or "Dear" (55 detectors). Patterns can now be
  scoped to lines with a support word, which keeps this cheap.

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
