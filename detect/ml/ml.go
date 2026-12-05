// Package ml turns a named-entity model into detectors. The engine ships no
// model: a model runs in your process (for example through an ONNX runtime
// in a sub-module) or behind a service, and this package only adapts its
// output. A model sees the text of each segment it is asked about, so keep
// it in-process or on infrastructure you trust with that text.
package ml

import (
	"context"
	"fmt"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/proximity"
)

// Entity is one span a model labelled. Start and End are byte offsets into
// the text the model was given.
type Entity struct {
	Start, End int
	Label      string
	Score      float32
}

// Model labels entities in text. Implementations must be safe for
// concurrent use.
type Model interface {
	Entities(ctx context.Context, text []byte) ([]Entity, error)
}

// Options configures a detector for one model label.
type Options struct {
	// Name is the model's name. The detector ID is "ml.<Name>.<Label>".
	Name string
	// Label is the entity label to report, such as "PERSON".
	Label string
	// Category is the finding category. Empty means detect.CategoryPII.
	Category detect.Category
	// MinScore drops entities the model scored lower. Zero means 0.5.
	MinScore float32
	// MaxBytes skips texts longer than this, to bound model latency. Zero
	// means 64 KiB.
	MaxBytes int
	// Support words near an entity raise its confidence, as for the
	// built-in detectors.
	Support []string
}

// Detector reports a model's entities of one label.
type Detector struct {
	m   Model
	opt Options
	id  detect.ID
}

// NewDetector returns a detector for opt.Label. A model that serves several
// labels is called once per label per segment; wrap it in a cache if that
// matters.
func NewDetector(m Model, opt Options) (*Detector, error) {
	if m == nil || opt.Name == "" || opt.Label == "" {
		return nil, fmt.Errorf("ml: model, name and label are required")
	}
	if opt.Category == "" {
		opt.Category = detect.CategoryPII
	}
	if opt.MinScore == 0 {
		opt.MinScore = 0.5
	}
	if opt.MaxBytes == 0 {
		opt.MaxBytes = 64 << 10
	}
	return &Detector{m: m, opt: opt, id: detect.ID("ml." + opt.Name + "." + opt.Label)}, nil
}

// ID returns "ml.<name>.<label>".
func (d *Detector) ID() detect.ID { return d.id }

// Category returns the configured category.
func (d *Detector) Category() detect.Category { return d.opt.Category }

// Detect asks the model about doc and emits the entities of the label. A
// model error yields no candidates: a broken model must not stop a scan,
// and the pattern detectors still run.
func (d *Detector) Detect(ctx context.Context, doc *detect.Document, emit func(detect.Candidate)) {
	if len(doc.Text) == 0 || len(doc.Text) > d.opt.MaxBytes {
		return
	}
	ents, err := d.m.Entities(ctx, doc.Text)
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.Label != d.opt.Label || e.Score < d.opt.MinScore || e.Start < 0 || e.End > len(doc.Text) || e.Start >= e.End {
			continue
		}
		conf := min(e.Score, 0.95)
		ev := []detect.Evidence{{Layer: detect.LayerML, Signal: "model:" + d.opt.Name, Score: e.Score}}
		if w, ok := near(doc.Lower, e.Start, e.End, d.opt.Support); ok {
			conf = min(conf+0.1, 0.99)
			ev = append(ev, detect.Evidence{Layer: detect.LayerContext, Signal: "near:" + w, Score: 0.1})
		}
		emit(detect.Candidate{Detector: d.id, Category: d.opt.Category, Start: e.Start, End: e.End, Confidence: conf, Evidence: ev})
	}
}

func near(lower []byte, start, end int, words []string) (string, bool) {
	if len(words) == 0 {
		return "", false
	}
	r := proximity.Score(lower, start, end, proximity.Hint{Support: words})
	return r.SupportWord, r.Supported
}
