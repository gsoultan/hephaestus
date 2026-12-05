package extract

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// FuzzSegments feeds arbitrary bytes, seeded with the real fixtures, to the
// extractors. They must not panic, hang or exceed their budget.
func FuzzSegments(f *testing.F) {
	files, _ := filepath.Glob("testdata/*")
	for _, p := range files {
		if data, err := os.ReadFile(p); err == nil {
			f.Add(data, "")
		}
	}
	f.Add([]byte("%PDF-1.4\n1 0 obj<</Type/ObjStm/N 1/First 4/Length 9>>stream\n1 0 <<>>\nendstream endobj"), "application/pdf")
	f.Add([]byte("H4sIAAAAAAAA/w=="), "")
	f.Fuzz(func(t *testing.T, data []byte, mediaType string) {
		const budget = 1 << 20
		start := time.Now()
		segs, err := Segments(data, mediaType, Limits{MaxDecoded: budget})
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("took %v on %d bytes", d, len(data))
		}
		if err != nil {
			return
		}
		total := 0
		for _, s := range segs {
			if s.Encoding != Plain {
				total += len(s.Text)
			}
		}
		if total > 2*budget {
			t.Fatalf("decoded %d bytes with a budget of %d", total, budget)
		}
	})
}
