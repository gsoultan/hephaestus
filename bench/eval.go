package bench

import (
	"context"
	"fmt"
	"io"
	"slices"
	"sort"
	"time"

	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/policy"
)

// Score is the outcome for one detector.
type Score struct {
	Detector   string
	TP, FP, FN int
}

// Precision is TP / (TP + FP), or 1 when nothing was reported.
func (s Score) Precision() float64 {
	if s.TP+s.FP == 0 {
		return 1
	}
	return float64(s.TP) / float64(s.TP+s.FP)
}

// Recall is TP / (TP + FN), or 1 when nothing was labeled.
func (s Score) Recall() float64 {
	if s.TP+s.FN == 0 {
		return 1
	}
	return float64(s.TP) / float64(s.TP+s.FN)
}

// F1 is the harmonic mean of precision and recall.
func (s Score) F1() float64 {
	p, r := s.Precision(), s.Recall()
	if p+r == 0 {
		return 0
	}
	return 2 * p * r / (p + r)
}

// Report is the result of evaluating a corpus.
type Report struct {
	Scores []Score // one per detector, sorted by ID
	Total  Score
	Docs   int
	Bytes  int
	// Elapsed is the time spent in Scan across all documents.
	Elapsed time.Duration
}

// DetectionPolicy enables every detector and reports every finding at or
// above the default confidence, with no rules, so the benchmark measures
// detection alone.
func DetectionPolicy() policy.Policy {
	return policy.Policy{Version: 1, Name: "bench", Detectors: policy.Selection{Enable: []string{"*"}}}
}

// Evaluate scans every document and matches findings to labels. A finding
// is a true positive when it overlaps a label of the same detector; any
// other finding is a false positive, and an unmatched label a false
// negative.
func Evaluate(ctx context.Context, eng *hephaestus.Engine, docs []Doc) (Report, error) {
	scores := map[string]*Score{}
	get := func(id string) *Score {
		s, ok := scores[id]
		if !ok {
			s = &Score{Detector: id}
			scores[id] = s
		}
		return s
	}
	var rep Report
	for _, d := range docs {
		start := time.Now()
		res, err := eng.Scan(ctx, hephaestus.Input{Content: []byte(d.Text), Channel: hephaestus.ChannelFile})
		rep.Elapsed += time.Since(start)
		if err != nil {
			return Report{}, err
		}
		rep.Docs++
		rep.Bytes += len(d.Text)
		matched := make([]bool, len(d.Labels))
		for _, f := range res.Findings {
			hit := false
			for i, l := range d.Labels {
				if l.Detector == string(f.Detector) && f.Span.Start < l.End && l.Start < f.Span.End {
					if !matched[i] {
						matched[i] = true
						hit = true
					}
				}
			}
			if hit {
				get(string(f.Detector)).TP++
			} else {
				get(string(f.Detector)).FP++
			}
		}
		for i, l := range d.Labels {
			if !matched[i] {
				get(l.Detector).FN++
			}
		}
	}
	for _, id := range Detectors() {
		get(id)
	}
	for _, s := range scores {
		rep.Scores = append(rep.Scores, *s)
		rep.Total.TP += s.TP
		rep.Total.FP += s.FP
		rep.Total.FN += s.FN
	}
	rep.Total.Detector = "all"
	sort.Slice(rep.Scores, func(i, j int) bool { return rep.Scores[i].Detector < rep.Scores[j].Detector })
	return rep, nil
}

// Write prints the report as a Markdown table.
func (r Report) Write(w io.Writer) {
	fmt.Fprintf(w, "| detector | TP | FP | FN | precision | recall | F1 |\n|---|---:|---:|---:|---:|---:|---:|\n")
	rows := append(slices.Clone(r.Scores), r.Total)
	for _, s := range rows {
		fmt.Fprintf(w, "| %s | %d | %d | %d | %.3f | %.3f | %.3f |\n", s.Detector, s.TP, s.FP, s.FN, s.Precision(), s.Recall(), s.F1())
	}
	mbps := float64(r.Bytes) / r.Elapsed.Seconds() / 1e6
	fmt.Fprintf(w, "\n%d documents, %d bytes, %.1f µs per document, %.1f MB/s\n",
		r.Docs, r.Bytes, float64(r.Elapsed.Microseconds())/float64(r.Docs), mbps)
}
