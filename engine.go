package hephaestus

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gsoultan/hephaestus/bundle"
	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/edm"
	"github.com/gsoultan/hephaestus/detect/fingerprint"
	"github.com/gsoultan/hephaestus/detect/pattern"
	"github.com/gsoultan/hephaestus/detectors"
	"github.com/gsoultan/hephaestus/extract"
	"github.com/gsoultan/hephaestus/policy"
	"github.com/gsoultan/hephaestus/redact"
)

// Budget bounds one scan. Hitting a limit returns the findings so far with
// Result.Partial set; it is never an error.
type Budget struct {
	// MaxBytes is the most content scanned. Zero means 16 MiB.
	MaxBytes int
	// MaxDecoded is the most bytes produced by unwrapping gzip and base64.
	// Zero means 8 MiB.
	MaxDecoded int
	// MaxDuration stops the scan between detectors. Zero means no limit.
	MaxDuration time.Duration
	// MaxStreamBytes is the most ScanReader reads from a text stream, which
	// it scans in chunks without holding it all in memory. Zero means 1 GiB.
	MaxStreamBytes int64
	// MaxJudgeCalls is the most calls to the Judge per scan, when one is
	// set with WithJudge. Zero means 1; negative means none.
	MaxJudgeCalls int
	// MaxImages is the most images read with OCR per scan, when an OCR is
	// set with WithOCR. Zero means 20.
	MaxImages int
}

// Option configures Compile.
type Option func(*config)

type config struct {
	budget     Budget
	tokenKey   []byte
	version    string
	extra      []detect.Detector
	noBuiltins bool
	judge      Judge
	judgeOpt   JudgeOptions
	ocr        OCR
}

// WithBudget sets the per-scan budget.
func WithBudget(b Budget) Option { return func(c *config) { c.budget = b } }

// WithTokenKey sets the key for token masks. Engines that share a key give
// the same token for the same value, so a tokenized prompt stays consistent
// across requests. Without it each engine uses a random key.
func WithTokenKey(key []byte) Option {
	return func(c *config) { c.tokenKey = append([]byte(nil), key...) }
}

// WithVersion records the policy or bundle version in every Result.Trace.
func WithVersion(v string) Option { return func(c *config) { c.version = v } }

// WithDetectors adds detectors to the built-in pack. IDs must be unique.
func WithDetectors(ds ...detect.Detector) Option {
	return func(c *config) { c.extra = append(c.extra, ds...) }
}

// OCR reads the text in an image. Implementations live outside the core
// module, such as ocr/tesseract, since they run external programs or
// native code.
type OCR interface {
	Text(ctx context.Context, image []byte) ([]byte, error)
}

// WithOCR sets an OCR engine for images: standalone image files, pictures
// inside Office files and archives, and scanned PDF pages. Text it returns
// is scanned like any other; findings in it have Location "image" or
// "page N image". A failing OCR call is counted in Trace.ImageErrors and
// does not fail the scan.
func WithOCR(o OCR) Option { return func(c *config) { c.ocr = o } }

// WithoutBuiltins starts from no detectors, so only WithDetectors ones run.
func WithoutBuiltins() Option { return func(c *config) { c.noBuiltins = true } }

// Engine is a compiled policy plus its detectors. It is immutable and safe
// for concurrent use. To change the policy, compile a new Engine and swap it
// in, for example with an atomic.Pointer.
type Engine struct {
	prog      *policy.Program
	cfg       config
	detectors []detect.Detector
	always    []int // detectors without anchors: always run
	matcher   *pattern.Matcher
	owner     []int // anchor index -> detector index
}

// Compile validates p and builds an engine.
func Compile(p policy.Policy, opts ...Option) (*Engine, error) {
	var cfg config
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.budget.MaxBytes <= 0 {
		cfg.budget.MaxBytes = 16 << 20
	}
	if cfg.budget.MaxStreamBytes <= 0 {
		cfg.budget.MaxStreamBytes = 1 << 30
	}
	if cfg.budget.MaxDecoded <= 0 {
		cfg.budget.MaxDecoded = extract.DefaultLimits.MaxDecoded
	}
	if len(cfg.tokenKey) == 0 {
		cfg.tokenKey = make([]byte, 32)
		if _, err := rand.Read(cfg.tokenKey); err != nil {
			return nil, newError(CodeInvalidPolicy, "generate token key", err)
		}
	}
	prog, err := policy.Compile(p)
	if err != nil {
		return nil, newError(CodeInvalidPolicy, "compile policy", err)
	}
	e := &Engine{prog: prog, cfg: cfg}

	var pool []detect.Detector
	if !cfg.noBuiltins {
		pool = append(pool, detectors.All()...)
	}
	pool = append(pool, cfg.extra...)
	seen := map[detect.ID]bool{}
	var anchors []string
	for _, d := range pool {
		if seen[d.ID()] {
			return nil, newError(CodeInvalidPolicy, fmt.Sprintf("detector %q registered twice", d.ID()), nil)
		}
		seen[d.ID()] = true
		if !prog.Enabled(d.ID(), d.Category()) {
			continue
		}
		idx := len(e.detectors)
		e.detectors = append(e.detectors, d)
		a, ok := d.(detect.Anchored)
		if !ok || len(a.Anchors()) == 0 {
			e.always = append(e.always, idx)
			continue
		}
		for _, s := range a.Anchors() {
			anchors = append(anchors, s)
			e.owner = append(e.owner, idx)
		}
	}
	e.matcher = pattern.NewMatcher(anchors)
	return e, nil
}

// CompileBundle builds an engine from an opened bundle: its policy, plus a
// detector for each exact data match and fingerprint index it carries. The
// bundle version is recorded in results.
func CompileBundle(b bundle.Bundle, opts ...Option) (*Engine, error) {
	pre := []Option{WithVersion(b.Version)}
	for i, a := range b.EDM {
		x, err := edm.UnmarshalBinary(a.Data)
		if err != nil {
			return nil, newError(CodeInvalidBundle, fmt.Sprintf("edm index %d", i), err)
		}
		pre = append(pre, WithDetectors(edm.NewDetector(x, edm.Options{MinColumns: a.MinColumns, Window: a.Window})))
	}
	for i, a := range b.Fingerprints {
		x, err := fingerprint.UnmarshalBinary(a.Data)
		if err != nil {
			return nil, newError(CodeInvalidBundle, fmt.Sprintf("fingerprint index %d", i), err)
		}
		pre = append(pre, WithDetectors(fingerprint.NewDetector(x, fingerprint.Options{MinMatches: a.MinMatches})))
	}
	return Compile(b.Policy, append(pre, opts...)...)
}

// Detectors returns the IDs of the detectors this engine runs.
func (e *Engine) Detectors() []detect.ID {
	ids := make([]detect.ID, len(e.detectors))
	for i, d := range e.detectors {
		ids[i] = d.ID()
	}
	return ids
}

// Scan inspects in.Content and returns the findings and the verdict.
func (e *Engine) Scan(ctx context.Context, in Input) (Result, error) {
	start := time.Now()
	res := Result{Trace: Trace{PolicyVersion: e.cfg.version}}
	content := in.Content
	if len(content) > e.cfg.budget.MaxBytes {
		content = content[:e.cfg.budget.MaxBytes]
		res.Partial = true
	}
	res.Trace.Bytes = len(content)

	segs, err := e.segments(ctx, content, in.MediaType, &res)
	if err != nil {
		return Result{}, err
	}
	s := e.newScanner(start)
	found, err := s.run(ctx, segs, &res)
	if err != nil {
		return Result{}, err
	}
	found = dedupe(found)
	e.review(ctx, found, segs, 0, in, e.judgeBudget(), &res)
	e.decide(&res, found, in)
	res.Trace.Duration = time.Since(start)
	return res, nil
}

func (e *Engine) segments(ctx context.Context, content []byte, mediaType string, res *Result) ([]extract.Segment, error) {
	lim := extract.Limits{MaxDecoded: e.cfg.budget.MaxDecoded, MaxImages: e.cfg.budget.MaxImages}
	if e.cfg.ocr != nil {
		lim.OCR = func(img []byte) []byte {
			res.Trace.Images++
			text, err := e.cfg.ocr.Text(ctx, img)
			if err != nil {
				res.Trace.ImageErrors++
				return nil
			}
			return text
		}
	}
	segs, err := extract.Segments(content, mediaType, lim)
	if err != nil {
		if errors.Is(err, extract.ErrUnsupported) {
			return nil, newError(CodeUnsupportedMedia, fmt.Sprintf("media type %q", mediaType), err)
		}
		return nil, newError(CodeInvalidInput, "extract content", err)
	}
	return segs, nil
}

// scanner holds the per-scan buffers, reused across segments and chunks.
type scanner struct {
	e        *Engine
	deadline time.Time
	active   []bool
	hit      []bool
	lower    []byte
	regions  [][2]int
	segBase  int // added to segment indexes, so chunks never share one
}

func (e *Engine) newScanner(start time.Time) *scanner {
	s := &scanner{e: e, active: make([]bool, len(e.detectors)), hit: make([]bool, e.matcher.Len())}
	if e.cfg.budget.MaxDuration > 0 {
		s.deadline = start.Add(e.cfg.budget.MaxDuration)
	}
	return s
}

// run detects in every segment. It sets res.Partial if the time budget
// runs out and counts work in res.Trace.
func (s *scanner) run(ctx context.Context, segs []extract.Segment, res *Result) ([]Finding, error) {
	e := s.e
	var found []Finding
	res.Trace.Segments += len(segs)
	for si, seg := range segs {
		s.lower = pattern.Lower(s.lower, seg.Text)
		s.regions = pattern.Regions(s.regions[:0], seg.Text)
		doc := detect.Document{Text: seg.Text, Lower: s.lower, Regions: s.regions, RegionsReady: true}
		clear(s.active)
		clear(s.hit)
		for _, i := range e.always {
			s.active[i] = true
		}
		e.matcher.Scan(seg.Text, s.hit)
		for ai, ok := range s.hit {
			if ok {
				s.active[e.owner[ai]] = true
			}
		}
		for i, d := range e.detectors {
			if !s.active[i] {
				res.Trace.DetectorsSkipped++
				continue
			}
			if err := ctx.Err(); err != nil {
				return nil, newError(CodeCanceled, "scan canceled", err)
			}
			if !s.deadline.IsZero() && time.Now().After(s.deadline) {
				res.Partial = true
				return found, nil
			}
			res.Trace.DetectorsRun++
			d.Detect(ctx, &doc, func(c detect.Candidate) {
				f := Finding{
					Detector:   c.Detector,
					Category:   c.Category,
					Confidence: c.Confidence,
					Evidence:   c.Evidence,
				}
				if seg.Direct() {
					f.Span = Span{seg.Start + c.Start, seg.Start + c.End}
					f.seg, f.inner = -1, f.Span
				} else {
					f.Span = Span{seg.Start, seg.End}
					f.Encoded = true
					f.Location = seg.Location
					f.seg, f.inner = s.segBase+si, Span{c.Start, c.End}
				}
				found = append(found, f)
			})
		}
	}
	s.segBase += len(segs)
	return found, nil
}

func (e *Engine) judgeBudget() *judgeCalls {
	n := e.cfg.budget.MaxJudgeCalls
	if n == 0 {
		n = 1
	}
	return &judgeCalls{left: max(n, 0)}
}

// decide applies the policy to deduplicated findings.
func (e *Engine) decide(res *Result, found []Finding, in Input) {
	hits := make([]policy.Hit, len(found))
	for i, f := range found {
		hits[i] = policy.Hit{Detector: f.Detector, Category: f.Category, Confidence: f.Confidence}
	}
	dec := e.prog.Evaluate(policy.Request{Channel: in.Channel, Destination: string(in.Destination)}, hits)
	res.Findings = make([]Finding, 0, len(found))
	for i, f := range found {
		if !dec.Keep[i] {
			res.Trace.CandidatesDropped++
			continue
		}
		f.Mask = dec.Masks[i]
		res.Findings = append(res.Findings, f)
	}
	res.Verdict = dec.Action
	res.Rules = dec.Rules
}

// Redact returns in.Content with every finding that the result marks for
// masking replaced. Pass the Result that Scan returned for the same Input.
// Text content only: redacting inside a PDF, Office file or archive would
// need rewriting the file, so for those Redact returns an error with code
// CodeUnsupportedMedia, and the caller should block or quarantine instead.
func (e *Engine) Redact(in Input, res Result) ([]byte, error) {
	for _, f := range res.Findings {
		if f.Mask != "" && f.Location != "" {
			return nil, newError(CodeUnsupportedMedia, "cannot redact inside "+f.Location+"; redaction works on text content", nil)
		}
	}
	spans := make([]redact.Span, 0, len(res.Findings))
	for _, f := range res.Findings {
		if f.Mask == "" {
			continue
		}
		if f.Span.Start < 0 || f.Span.End > len(in.Content) || f.Span.Start > f.Span.End {
			return nil, newError(CodeInvalidInput, "finding span is outside the content; was the result from another input?", nil)
		}
		spans = append(spans, redact.Span{Start: f.Span.Start, End: f.Span.End, Mask: f.Mask, Label: string(f.Detector)})
	}
	return redact.Apply(in.Content, spans, e.cfg.tokenKey), nil
}

// dedupe resolves overlapping findings. Findings are compared by their
// position in the text they were found in: the original content for plain
// text, or one extracted segment. A finding whose span contains another's
// wins; otherwise, where spans overlap, the higher confidence wins.
func dedupe(fs []Finding) []Finding {
	if len(fs) < 2 {
		return fs
	}
	slices.SortStableFunc(fs, func(a, b Finding) int {
		if a.seg != b.seg {
			return a.seg - b.seg
		}
		if a.inner.Start != b.inner.Start {
			return a.inner.Start - b.inner.Start
		}
		return b.inner.End - a.inner.End
	})
	out := fs[:0]
	for _, f := range fs {
		n := len(out)
		if n == 0 || f.seg != out[n-1].seg || f.inner.Start >= out[n-1].inner.End {
			out = append(out, f)
			continue
		}
		last := &out[n-1]
		// A match inside a larger structured match is part of it: an email
		// inside a connection string, digits inside an IP address or IBAN.
		// The containing finding wins. Sorting puts it first.
		if f.inner.End <= last.inner.End && last.inner.End-last.inner.Start > f.inner.End-f.inner.Start {
			continue
		}
		if f.Confidence > last.Confidence {
			*last = f
		}
	}
	// Report in content order; direct findings sort by position, and
	// findings in a segment keep their order within it.
	slices.SortStableFunc(out, func(a, b Finding) int { return a.Span.Start - b.Span.Start })
	return out
}
