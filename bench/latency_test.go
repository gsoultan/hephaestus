package bench

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/policy"
)

// latencyBudget is the v1.0 target for p99 scan latency with the default
// policy on one core: for typical text up to 64 KiB, and for dense text (a
// sensitive value and its label on every line) up to 16 KiB.
const latencyBudget = 10 * time.Millisecond

// TestLatency measures scan latency percentiles by input size. It runs only
// when asked (BENCH_LATENCY=1 enforces the budget, LATENCY_REPORT=FILE
// writes the table), since the race detector and shared CI machines make
// timings meaningless; CI runs it in its own job.
func TestLatency(t *testing.T) {
	eng, err := hephaestus.Compile(policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	docs := Generate(seed, size)
	var dense, typical strings.Builder
	for i, d := range docs {
		dense.WriteString(d.Text)
		// Typical text: one corpus document per twenty lines of prose.
		typical.WriteString(d.Text)
		for j := range 20 {
			typical.WriteString(filler[(i*31+j)%len(filler)])
			typical.WriteString(".\n")
		}
	}
	enforce := os.Getenv("BENCH_LATENCY") == "1"
	if !enforce && os.Getenv("LATENCY_REPORT") == "" {
		t.Skip("set BENCH_LATENCY=1 to enforce the budget, or LATENCY_REPORT=FILE to write a report")
	}
	var report strings.Builder
	fmt.Fprintf(&report, "| text | input | runs | p50 | p95 | p99 | max |\n|---|---|---|---|---|---|---|\n")
	for _, kind := range []struct {
		name  string
		text  string
		limit int
	}{{"typical", typical.String(), 64 << 10}, {"dense", dense.String(), 16 << 10}} {
		text := kind.text
		for _, n := range []int{1 << 10, 4 << 10, 16 << 10, 64 << 10, 256 << 10} {
			runs := min(2000, (64<<20)/n)
			lat := make([]time.Duration, 0, runs)
			ctx := context.Background()
			for i := range runs {
				off := (i * 7919) % (len(text) - n)
				in := hephaestus.Input{Content: []byte(text[off : off+n]), Channel: hephaestus.ChannelPrompt}
				start := time.Now()
				if _, err := eng.Scan(ctx, in); err != nil {
					t.Fatal(err)
				}
				lat = append(lat, time.Since(start))
			}
			slices.Sort(lat)
			p := func(q float64) time.Duration { return lat[min(len(lat)-1, int(q*float64(len(lat))))] }
			fmt.Fprintf(&report, "| %s | %d KiB | %d | %v | %v | %v | %v |\n", kind.name, n>>10, runs,
				p(0.50).Round(time.Microsecond), p(0.95).Round(time.Microsecond), p(0.99).Round(time.Microsecond), lat[len(lat)-1].Round(time.Microsecond))
			if enforce && n <= kind.limit && p(0.99) > latencyBudget {
				t.Errorf("%s %d KiB: p99 %v is over the %v budget", kind.name, n>>10, p(0.99), latencyBudget)
			}
		}
	}
	t.Log("\n" + report.String())
	if path := os.Getenv("LATENCY_REPORT"); path != "" {
		os.WriteFile(path, []byte(report.String()), 0o644)
	}
}
