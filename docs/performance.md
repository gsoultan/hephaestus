# Performance

Targets for v1.0, with the default policy (60 detectors) on one core:

| text | target |
|---|---|
| typical text up to 64 KiB | p99 under 10 ms |
| dense text up to 16 KiB | p99 under 10 ms |

"Typical" is one generated document with sensitive values per twenty lines
of ordinary prose. "Dense" puts a sensitive value and its label on every
line, which is the worst case for the detectors that need a nearby word.
Both come from the deterministic corpus in `bench/`.

## Latest run

One core (`GOMAXPROCS=1`) of the 4-vCPU development container, Go 1.27.4:

| text | input | runs | p50 | p95 | p99 | max |
|---|---|---|---|---|---|---|
| typical | 1 KiB | 2000 | 58µs | 118µs | 144µs | 567µs |
| typical | 4 KiB | 2000 | 274µs | 376µs | 461µs | 722µs |
| typical | 16 KiB | 2000 | 1.235ms | 1.511ms | 1.783ms | 5.017ms |
| typical | 64 KiB | 1024 | 5.767ms | 7.182ms | 7.867ms | 8.822ms |
| typical | 256 KiB | 256 | 22.987ms | 30.489ms | 32.11ms | 32.863ms |
| dense | 1 KiB | 2000 | 133µs | 186µs | 239µs | 791µs |
| dense | 4 KiB | 2000 | 578µs | 859µs | 1.057ms | 2.584ms |
| dense | 16 KiB | 2000 | 2.361ms | 3.437ms | 3.721ms | 18.903ms |
| dense | 64 KiB | 1024 | 9.406ms | 12.515ms | 14.513ms | 26.256ms |
| dense | 256 KiB | 256 | 39.898ms | 48.532ms | 54.176ms | 57.818ms |

Reproduce it, enforcing the targets:

```sh
cd bench && GOMAXPROCS=1 BENCH_LATENCY=1 go test -run TestLatency -v .
```

CI prints the same table in each run's summary but does not gate on it,
because shared runners are too noisy for a hard timing check.

## Where the time goes

About half of a dense scan is Go's regexp backtracker, run on the small
regions a detector can match in. Detectors avoid the regex where they can:

- The Aho-Corasick prefilter skips detectors whose anchors are absent.
- Numeric shapes run only on digit regions (`DigitScoped`).
- Tokens run only on whitespace-delimited words holding an anchor
  (`TokenScoped`).
- Detectors that need a nearby word run only on the lines holding one, and
  the line after (`SupportScoped`, automatic with `RequireSupport`).
- Key = value secrets run only on lines holding the key (`LineScoped`).
- Person names, street addresses and health conditions try the regex only
  at words that can start a match (`StartWord`).

Large inputs scale linearly; use `ScanReader` for streams, which keeps
memory flat.

## Next steps

- Share the per-line support-word pass between detectors (each detector
  runs its own Aho-Corasick pass over the text today).
- Replace the hottest numeric regexes (phone, dates, routing numbers) with
  hand-written matchers.
