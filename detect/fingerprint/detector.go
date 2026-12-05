package fingerprint

import (
	"context"
	"fmt"
	"slices"

	"github.com/gsoultan/hephaestus/detect"
)

// Options tune reporting.
type Options struct {
	// MinMatches is how many fingerprints of one document must match
	// before a passage is reported. Zero means 3, about K+2W tokens of
	// copied text.
	MinMatches int
}

// Detector reports passages copied from an index's documents. Its ID is
// "fingerprint." plus the index name.
type Detector struct {
	x   *Index
	id  detect.ID
	opt Options
}

// NewDetector returns a detector for x.
func NewDetector(x *Index, opt Options) *Detector {
	if opt.MinMatches <= 0 {
		opt.MinMatches = 3
	}
	return &Detector{x: x, id: detect.ID("fingerprint." + x.name), opt: opt}
}

// ID implements detect.Detector.
func (d *Detector) ID() detect.ID { return d.id }

// Category implements detect.Detector.
func (d *Detector) Category() detect.Category { return detect.CategoryFingerprint }

// Detect implements detect.Detector. For each protected document with
// enough matching fingerprints it emits one candidate per copied passage
// (matches less than a shingle apart are merged). Confidence grows with
// the number of matches; the evidence names the document and the share of
// its fingerprints found.
func (d *Detector) Detect(ctx context.Context, doc *detect.Document, emit func(detect.Candidate)) {
	fps := d.x.fingerprints(doc.Text)
	if len(fps) == 0 {
		return
	}
	type match struct {
		doc        uint32
		h          uint64
		start, end int
	}
	var ms []match
	for _, f := range fps {
		for _, r := range d.x.lookup(f.h) {
			ms = append(ms, match{r, f.h, f.start, f.end})
		}
	}
	if ctx.Err() != nil {
		return
	}
	slices.SortFunc(ms, func(a, b match) int {
		if a.doc != b.doc {
			return int(a.doc) - int(b.doc)
		}
		return a.start - b.start
	})
	for i := 0; i < len(ms); {
		j := i
		distinct := map[uint64]bool{}
		for j < len(ms) && ms[j].doc == ms[i].doc {
			distinct[ms[j].h] = true
			j++
		}
		group := ms[i:j]
		i = j
		di := group[0].doc
		// A short document may have fewer fingerprints than MinMatches;
		// matching all of them is enough.
		if len(distinct) < min(d.opt.MinMatches, max(1, d.x.counts[di])) {
			continue
		}
		coverage := float32(len(distinct)) / float32(max(1, d.x.counts[di]))
		conf := min(0.99, 0.6+0.05*float32(len(distinct)))
		ev := []detect.Evidence{{
			Layer:  detect.LayerFingerprint,
			Signal: fmt.Sprintf("doc:%s coverage:%.2f", d.x.docs[di], min(1, coverage)),
			Score:  conf,
		}}
		// Merge overlapping or adjacent shingles into passages.
		s, e := group[0].start, group[0].end
		for _, m := range group[1:] {
			if m.start <= e+1 {
				e = max(e, m.end)
				continue
			}
			emit(detect.Candidate{Detector: d.id, Category: detect.CategoryFingerprint, Start: s, End: e, Confidence: conf, Evidence: ev})
			s, e = m.start, m.end
		}
		emit(detect.Candidate{Detector: d.id, Category: detect.CategoryFingerprint, Start: s, End: e, Confidence: conf, Evidence: ev})
	}
}
