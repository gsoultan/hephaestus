# Performance

Targets for v1.0, with the default policy (55 detectors) on one core:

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
| typical | 1 KiB | 2000 | 66µs | 144µs | 184µs | 670µs |
| typical | 4 KiB | 2000 | 334µs | 550µs | 660µs | 2.149ms |
| typical | 16 KiB | 2000 | 1.337ms | 2.177ms | 2.592ms | 3.45ms |
| typical | 64 KiB | 1024 | 5.216ms | 6.889ms | 8.15ms | 10.875ms |
| typical | 256 KiB | 256 | 21.946ms | 28.582ms | 30.717ms | 36.568ms |
| dense | 1 KiB | 2000 | 164µs | 237µs | 288µs | 732µs |
| dense | 4 KiB | 2000 | 690µs | 1.015ms | 1.174ms | 3.853ms |
| dense | 16 KiB | 2000 | 2.744ms | 3.795ms | 4.646ms | 11.959ms |
| dense | 64 KiB | 1024 | 10.81ms | 15.021ms | 16.493ms | 28.062ms |
| dense | 256 KiB | 256 | 44.233ms | 53.855ms | 62.658ms | 72.019ms |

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
- Person names try the regex only at known given names (`StartWord`).

Large inputs scale linearly; use `ScanReader` for streams, which keeps
memory flat.

## Next steps

- Share the per-line support-word pass between detectors (it is computed
  once per detector today, about 14% of a dense scan).
- Replace the hottest numeric regexes (phone, dates, routing numbers) with
  hand-written matchers.
