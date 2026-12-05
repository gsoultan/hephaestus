package bench

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/gsoultan/hephaestus"
)

// Thresholds the built-in pack must meet on the generated corpus. Raise them
// as detectors improve; never lower them to make a change pass.
const (
	minDetectorPrecision = 0.95
	minDetectorRecall    = 0.95
	minTotalF1           = 0.98
)

const seed, size = 20261204, 2000

func TestCorpusIsDeterministic(t *testing.T) {
	a, b := Generate(7, 50), Generate(7, 50)
	for i := range a {
		if a[i].Text != b[i].Text {
			t.Fatalf("doc %d differs between runs", i)
		}
		for _, l := range a[i].Labels {
			if l.Start < 0 || l.End > len(a[i].Text) || l.Start >= l.End {
				t.Fatalf("doc %d: bad label %+v", i, l)
			}
		}
	}
}

func TestDetectorQuality(t *testing.T) {
	eng, err := hephaestus.Compile(DetectionPolicy())
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Evaluate(context.Background(), eng, Generate(seed, size))
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	rep.Write(&sb)
	t.Log("\n" + sb.String())
	if path := os.Getenv("BENCH_REPORT"); path != "" {
		if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range rep.Scores {
		if s.Precision() < minDetectorPrecision {
			t.Errorf("%s: precision %.3f < %.2f (TP %d, FP %d)", s.Detector, s.Precision(), minDetectorPrecision, s.TP, s.FP)
		}
		if s.Recall() < minDetectorRecall {
			t.Errorf("%s: recall %.3f < %.2f (TP %d, FN %d)", s.Detector, s.Recall(), minDetectorRecall, s.TP, s.FN)
		}
	}
	if f := rep.Total.F1(); f < minTotalF1 {
		t.Errorf("total F1 %.3f < %.2f", f, minTotalF1)
	}
}

func BenchmarkCorpus(b *testing.B) {
	eng, err := hephaestus.Compile(DetectionPolicy())
	if err != nil {
		b.Fatal(err)
	}
	docs := Generate(seed, 500)
	n := 0
	for _, d := range docs {
		n += len(d.Text)
	}
	b.SetBytes(int64(n))
	ctx := context.Background()
	for b.Loop() {
		for _, d := range docs {
			if _, err := eng.Scan(ctx, hephaestus.Input{Content: []byte(d.Text)}); err != nil {
				b.Fatal(err)
			}
		}
	}
}
