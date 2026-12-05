// Package hephaestustest has helpers for testing custom detectors and
// policies.
package hephaestustest

import (
	"context"
	"testing"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
)

// Detect runs d on text and returns its candidates.
func Detect(t testing.TB, d detect.Detector, text string) []detect.Candidate {
	t.Helper()
	b := []byte(text)
	doc := detect.Document{Text: b, Lower: pattern.Lower(nil, b)}
	var out []detect.Candidate
	d.Detect(context.Background(), &doc, func(c detect.Candidate) { out = append(out, c) })
	return out
}

// AssertHits fails the test unless d finds exactly want candidates in text,
// and reports the value of each candidate it did find.
func AssertHits(t testing.TB, d detect.Detector, text string, want int) {
	t.Helper()
	got := Detect(t, d, text)
	if len(got) == want {
		return
	}
	vals := make([]string, len(got))
	for i, c := range got {
		vals[i] = text[c.Start:c.End]
	}
	t.Errorf("%s in %q: got %d candidates %q, want %d", d.ID(), text, len(got), vals, want)
}
