# AGENTS.md

Guidance for people and coding agents working on hephaestus.

## Rules

- **Go 1.27.4.** Use modern Go: `for range n`, `min`/`max`, `slices`,
  `maps`, `errors.AsType`, `b.Loop()` in benchmarks.
- **Standard library only** in the root module. Third-party code goes in its
  own module (`cmd/hephaestus`, `bench`, future adapters). `scripts/check/boundaries.sh`
  enforces this.
- **No CGO.** Everything must build with `CGO_ENABLED=0`.
- **No `any` or `interface{}` in exported signatures.**
- **No reflection on the scan path** (`detect/...`, `detectors`, `extract`, `redact`).
- **The engine never logs content**, opens network connections or writes
  files. Findings carry offsets, not values.
- **Engines are immutable.** Anything configurable is decided at `Compile`.

## Adding a detector

1. Add a `pattern.Spec` (or a `detect.Detector`) in the right file under
   `detectors/`. Give it anchors so the prefilter can skip it, and a
   validator if the format has a checksum.
2. Add golden `hit` and `miss` cases in `detectors/detectors_test.go`. Misses
   should be realistic near misses, not random strings.
3. If it is common in real traffic, add a generator to `bench/corpus.go`
   with both a positive and a near miss.
4. Run `go test ./... && (cd bench && go test ./...)`.

Secret-shaped test values must be split with `+` (`"ghp_" + "…"`) so that
secret scanners, including GitHub push protection, do not flag the repo.
Never commit a real credential.

## Checks before a PR

```sh
gofmt -l .                      # must print nothing
go vet ./... && go test -race ./...
(cd cmd/hephaestus && go test ./...)
(cd bench && go test ./...)
./scripts/check/boundaries.sh
```

## Layout

See the table in README.md.
