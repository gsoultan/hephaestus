package hephaestus

import (
	"context"
	"time"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/extract"
)

// Judge is a second opinion on findings the detection cascade is unsure
// about, usually a language model. The engine calls it only when one is
// configured with WithJudge, only for findings whose confidence falls in
// the configured band, at most Budget.MaxJudgeCalls times per scan, and
// only with a short excerpt around each finding.
//
// The engine itself never opens a network connection: the Judge
// implementation, supplied by the caller, decides where excerpts go. A
// failed or slow judge never fails the scan; the findings keep the
// cascade's confidence and Trace.JudgeErrors counts the failure.
type Judge interface {
	Review(ctx context.Context, items []JudgeItem) ([]JudgeVerdict, error)
}

// JudgeItem is one uncertain finding.
type JudgeItem struct {
	Detector   detect.ID
	Category   detect.Category
	Confidence float32
	Channel    Channel
	// Excerpt is the text around the value; the value is
	// Excerpt[Start:End].
	Excerpt    []byte
	Start, End int
}

// JudgeVerdict answers one JudgeItem.
type JudgeVerdict struct {
	// Item is the index of the JudgeItem this answers.
	Item int
	// Sensitive is the judge's decision.
	Sensitive bool
	// Confidence is how sure the judge is, from 0 to 1.
	Confidence float32
	// Reason is a short explanation, recorded as evidence.
	Reason string
}

// JudgeOptions configure WithJudge.
type JudgeOptions struct {
	// Low and High bound the confidence band sent to the judge: findings
	// with Low <= confidence < High. Zero values mean 0.3 and 0.8.
	Low, High float32
	// MaxItems is the most findings sent in one call. Zero means 20.
	MaxItems int
	// Context is how many bytes of text on each side of a value are sent.
	// Zero means 200.
	Context int
	// Timeout bounds one call. Zero means 5 seconds.
	Timeout time.Duration
}

// WithJudge sets a judge for uncertain findings. Budget.MaxJudgeCalls
// limits calls per scan (one by default).
func WithJudge(j Judge, o JudgeOptions) Option {
	if o.Low == 0 && o.High == 0 {
		o.Low, o.High = 0.3, 0.8
	}
	if o.MaxItems <= 0 {
		o.MaxItems = 20
	}
	if o.Context <= 0 {
		o.Context = 200
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	return func(c *config) { c.judge, c.judgeOpt = j, o }
}

// judgeCalls tracks the per-scan call budget across chunks.
type judgeCalls struct{ left int }

// review sends uncertain findings to the judge and applies its verdicts.
// segs are the segments the findings came from; base is the global index
// of segs[0], as recorded in Finding.seg.
func (e *Engine) review(ctx context.Context, found []Finding, segs []extract.Segment, base int, in Input, calls *judgeCalls, res *Result) {
	j, o := e.cfg.judge, e.cfg.judgeOpt
	if j == nil || calls.left <= 0 || len(found) == 0 {
		return
	}
	var direct []byte
	for _, s := range segs {
		if s.Direct() {
			direct = s.Text
			break
		}
	}
	var items []JudgeItem
	var which []int
	for i, f := range found {
		if f.Confidence < o.Low || f.Confidence >= o.High || len(items) == o.MaxItems {
			continue
		}
		text := direct
		if f.seg >= 0 {
			if k := f.seg - base; k >= 0 && k < len(segs) {
				text = segs[k].Text
			} else {
				continue
			}
		}
		s, t := f.inner.Start, f.inner.End
		if f.seg < 0 {
			s, t = f.Span.Start-segs0Start(segs), f.Span.End-segs0Start(segs)
		}
		if text == nil || s < 0 || t > len(text) || s > t {
			continue
		}
		lo, hi := max(0, s-o.Context), min(len(text), t+o.Context)
		items = append(items, JudgeItem{
			Detector: f.Detector, Category: f.Category, Confidence: f.Confidence, Channel: in.Channel,
			Excerpt: append([]byte(nil), text[lo:hi]...), Start: s - lo, End: t - lo,
		})
		which = append(which, i)
	}
	if len(items) == 0 {
		return
	}
	calls.left--
	res.Trace.JudgeCalls++
	cctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	verdicts, err := j.Review(cctx, items)
	if err != nil {
		res.Trace.JudgeErrors++
		return
	}
	for _, v := range verdicts {
		if v.Item < 0 || v.Item >= len(which) {
			continue
		}
		f := &found[which[v.Item]]
		conf := min(max(v.Confidence, 0), 1)
		if v.Sensitive {
			f.Confidence = max(f.Confidence, conf)
		} else {
			f.Confidence = min(f.Confidence, 1-conf, 0.1)
		}
		reason := "sensitive"
		if !v.Sensitive {
			reason = "not sensitive"
		}
		if v.Reason != "" {
			reason += ": " + v.Reason
		}
		f.Evidence = append(f.Evidence, detect.Evidence{Layer: detect.LayerJudge, Signal: reason, Score: conf})
	}
}

// segs0Start is the content offset of the direct segment, which is zero
// for Scan and the chunk's own offsets for ScanReader (spans are adjusted
// after review).
func segs0Start(segs []extract.Segment) int {
	for _, s := range segs {
		if s.Direct() {
			return s.Start
		}
	}
	return 0
}
