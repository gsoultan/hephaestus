# API stability

From v1.0.0 the engine follows semantic versioning. This page says what is
covered.

## Stable

A minor or patch release does not remove or change these. New fields,
options, constants and methods may be added.

- **Package `hephaestus`**: `Compile`, `CompileBundle`, `Engine` and its
  methods `Scan`, `ScanReader`, `Redact` and `Detectors`; `Input`, `Result`,
  `Finding`, `Span`, `Trace`, `Budget`, `Subject`, `Channel`, `Destination`,
  `Label`, `Verdict`; every `With…` option; `Judge`, `JudgeItem`,
  `JudgeVerdict`, `JudgeOptions`; `OCR`; `Error`, `Code`, `CodeOf` and the
  error codes.
- **Package `policy`**: the policy document format (version 1), `Parse`,
  `Compile`, `Default`, `DefaultJSON`, and the action and channel constants.
- **Package `bundle`**: format version 1 ([spec](bundle-format.md)), `Seal`,
  `Open`, `KeyID` and the `Bundle`, `EDMIndex` and `FingerprintIndex`
  types.
- **Package `detect`**: the `Detector` and `Anchored` interfaces,
  `Document`, `Candidate`, `Evidence`, `ID`, `Category`, `Layer` and their
  constants. Writing your own detector is supported.
- **Packages `detect/edm` and `detect/fingerprint`**: `Build`,
  `NewDetector`, their options, and the `HEDM` and `HEFP` version 1
  encodings.
- **Package `detect/ml`**: `Model`, `Entity`, `Options`, `NewDetector`.
- **Detector IDs** of built-in detectors. A detector may be retired only in
  a major release; until then its ID keeps working in policies.
- **JSON field names** of `Result` and everything in it.
- **`hephaestusd`** endpoints under `/v1/` and their JSON bodies.
- **CLI** commands, flags and exit codes.

## Not covered

- **What is found.** Detectors improve in every release: confidence values,
  and which near misses are rejected, change. Pin a version, and test your
  policy with `hephaestus policy test`, if you need fixed results.
- **Timing and `Trace` counts.**
- **`detect/pattern`, `detect/proximity`, `detect/validate`, `extract`,
  `redact` and `detectors`** beyond what their stable callers need. They are
  importable for building detectors and may gain options; signatures may
  change in a minor release, with a changelog note.
- **Text output of the CLI**, which is for people. Use `-format json`.
- **The `bench` module.**

## Separate modules

`ocr`, `verify`, `cmd/hephaestus` and `cmd/hephaestusd` are versioned with
the engine but are separate modules, so applications that do not import
them never pull in their dependencies or their network access.

## Deprecation

A stable API that is to be removed is marked `Deprecated:` in its doc
comment for at least one minor release before the next major release
removes it.
