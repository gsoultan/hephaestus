// Package pattern provides the first layers of the detection cascade: a
// multi-keyword prefilter (Matcher) and regex detectors (Spec) that confirm
// matches with validators and score them by nearby words.
package pattern

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/proximity"
	"github.com/gsoultan/hephaestus/detect/validate"
)

// Spec describes a regex detector. Build one with New.
type Spec struct {
	ID       detect.ID
	Category detect.Category
	// Pattern is an RE2 expression. If it has a capture group, Group picks
	// the one to report; otherwise the whole match is reported.
	Pattern string
	Group   int
	// Anchors are literal strings at least one of which every match
	// contains. They let the engine skip this detector on most texts. Leave
	// empty when no such literal exists (a bare number, an email).
	Anchors []string
	// Validate confirms a match, for example with a checksum. A false result
	// drops the match. Optional.
	Validate func(match []byte) bool
	// MinEntropy drops matches whose Shannon entropy in bits per byte is
	// lower, to skip placeholders like "xxxxxxxx". Zero disables it.
	MinEntropy float64
	// Hint lists words that raise or lower confidence near a match.
	Hint proximity.Hint
	// RequireSupport drops a match unless a support word is nearby. Use it
	// for shapes that are common in ordinary text, like 9-digit numbers.
	RequireSupport bool
	// Base is the confidence of a match that passed the pattern and the
	// validator, before nearby words are counted. Zero means 0.6.
	Base float32
	// DigitScoped runs the pattern only on the document's digit regions
	// (see Regions). Set it when every match contains a digit and its
	// tokens are joined by at most single separators.
	DigitScoped bool
	// TokenScoped runs the pattern only on the whitespace-delimited tokens
	// that contain an anchor. Set it when every match contains an anchor
	// and no whitespace, as with most API tokens and email addresses.
	TokenScoped bool
	// SupportScoped runs the pattern only on the lines that hold a support
	// word and the line after each (where a value sits under its label).
	// It needs RequireSupport, which turns it on unless another scope is
	// set; it never changes what is found, only how much text is searched.
	SupportScoped bool
	// LineScoped runs the pattern only on the lines that hold an anchor
	// and the line after each. Use it for key = value shapes whose regex is
	// expensive but whose key is an anchor.
	LineScoped bool
	// StartWord, with SupportScoped or LineScoped, tries the pattern only
	// where a word (a run of ASCII letters and digits and non-ASCII
	// characters) it accepts begins, and only matches that begin there. It replaces a
	// regex search over the whole line with a cheap word check.
	StartWord func(word []byte) bool
}

// Detector is a compiled Spec.
type Detector struct {
	spec         Spec
	re           *regexp.Regexp
	startRe      *regexp.Regexp // re anchored at the start, for StartWord
	lineWords    []lineWord     // words that select lines, for SupportScoped and LineScoped
	lineMatcher  *Matcher       // finds lineWords
	lowerAnchors [][]byte
}

// New compiles s into a detector.
func New(s Spec) (*Detector, error) {
	if s.ID == "" {
		return nil, fmt.Errorf("pattern: spec has no ID")
	}
	re, err := regexp.Compile(s.Pattern)
	if err != nil {
		return nil, fmt.Errorf("pattern: %s: %w", s.ID, err)
	}
	if s.TokenScoped && len(s.Anchors) == 0 {
		return nil, fmt.Errorf("pattern: %s: TokenScoped needs anchors", s.ID)
	}
	if s.LineScoped && (len(s.Anchors) == 0 || s.SupportScoped || s.TokenScoped) {
		return nil, fmt.Errorf("pattern: %s: LineScoped needs anchors and no other scope", s.ID)
	}
	// A match that needs a support word on its line or the line above can
	// only be on a line with one or the line below, so scan only those.
	if s.RequireSupport && len(s.Hint.Support) > 0 && !s.TokenScoped && !s.LineScoped {
		s.SupportScoped = true
	}
	if s.SupportScoped && (!s.RequireSupport || len(s.Hint.Support) == 0) {
		return nil, fmt.Errorf("pattern: %s: SupportScoped needs RequireSupport and support words", s.ID)
	}
	if s.Group > re.NumSubexp() {
		return nil, fmt.Errorf("pattern: %s: group %d but pattern has %d", s.ID, s.Group, re.NumSubexp())
	}
	if s.Base == 0 {
		s.Base = 0.6
	}
	// A match that needs a support word nearby needs it somewhere in the
	// text, so the support words can gate the detector in the prefilter.
	if s.RequireSupport && len(s.Anchors) == 0 {
		s.Anchors = s.Hint.Support
	}
	d := &Detector{spec: s, re: re}
	if s.SupportScoped {
		for _, w := range s.Hint.Support {
			if w != "" {
				d.lineWords = append(d.lineWords, lineWord{w: string(Lower(nil, []byte(w))), left: true})
			}
		}
	}
	if s.LineScoped {
		for _, a := range s.Anchors {
			if a = string(Lower(nil, []byte(a))); a != "" {
				// An anchor written with a leading space, such as " st",
				// stands for that whole word.
				lw := lineWord{w: a}
				if t := strings.TrimLeft(a, " "); t != a && t != "" {
					lw = lineWord{w: t, left: true, whole: true}
				}
				d.lineWords = append(d.lineWords, lw)
			}
		}
	}
	if len(d.lineWords) > 0 {
		ws := make([]string, len(d.lineWords))
		for i, w := range d.lineWords {
			ws[i] = w.w
		}
		d.lineMatcher = NewMatcher(ws)
	}
	if s.StartWord != nil {
		d.startRe = regexp.MustCompile(`^(?:` + s.Pattern + `)`)
	}
	for _, a := range s.Anchors {
		d.lowerAnchors = append(d.lowerAnchors, Lower(nil, []byte(a)))
	}
	return d, nil
}

// MustNew is New for specs written in source code; it panics on an error.
func MustNew(s Spec) *Detector {
	d, err := New(s)
	if err != nil {
		panic(err)
	}
	return d
}

// ID returns the detector's ID.
func (d *Detector) ID() detect.ID { return d.spec.ID }

// Category returns the detector's category.
func (d *Detector) Category() detect.Category { return d.spec.Category }

// Anchors returns the literals the engine's prefilter looks for.
func (d *Detector) Anchors() []string { return d.spec.Anchors }

// Detect emits a candidate for every match that survives validation.
func (d *Detector) Detect(ctx context.Context, doc *detect.Document, emit func(detect.Candidate)) {
	if d.spec.TokenScoped {
		d.detectTokens(ctx, doc, emit)
		return
	}
	var lines [][2]int
	if d.spec.SupportScoped || d.spec.LineScoped {
		lines = wordLines(doc.Lower, d.lineMatcher, d.lineWords)
		if len(lines) == 0 {
			return
		}
	}
	if d.spec.DigitScoped {
		regions := doc.Regions
		if !doc.RegionsReady {
			regions = Regions(nil, doc.Text)
		}
		li := 0
		for _, r := range regions {
			if ctx.Err() != nil {
				return
			}
			if lines != nil {
				// Both lists are ordered: skip lines that end before this
				// region, and regions that start before the next line.
				for li < len(lines) && lines[li][1] <= r[0] {
					li++
				}
				if li == len(lines) {
					return
				}
				if r[1] <= lines[li][0] {
					continue
				}
			}
			d.detectIn(ctx, doc, r[0], r[1], emit)
		}
		return
	}
	if lines != nil {
		for _, r := range lines {
			if ctx.Err() != nil {
				return
			}
			if d.spec.StartWord != nil {
				d.detectWords(ctx, doc, r[0], r[1], emit)
				continue
			}
			d.detectIn(ctx, doc, r[0], r[1], emit)
		}
		return
	}
	d.detectIn(ctx, doc, 0, len(doc.Text), emit)
}

func (d *Detector) detectIn(ctx context.Context, doc *detect.Document, from, to int, emit func(detect.Candidate)) {
	for _, loc := range d.re.FindAllSubmatchIndex(doc.Text[from:to], -1) {
		if ctx.Err() != nil {
			return
		}
		start, end := loc[2*d.spec.Group], loc[2*d.spec.Group+1]
		if start < 0 {
			continue
		}
		if c, ok := d.score(doc, from+start, from+end); ok {
			emit(c)
		}
	}
}

func (d *Detector) score(doc *detect.Document, start, end int) (detect.Candidate, bool) {
	m := doc.Text[start:end]
	ev := make([]detect.Evidence, 0, 3)
	ev = append(ev, detect.Evidence{Layer: detect.LayerPattern, Signal: "regex", Score: d.spec.Base})
	conf := d.spec.Base
	if d.spec.MinEntropy > 0 && validate.Entropy(m) < d.spec.MinEntropy {
		return detect.Candidate{}, false
	}
	if d.spec.Validate != nil {
		if !d.spec.Validate(m) {
			return detect.Candidate{}, false
		}
		conf += 0.15
		ev = append(ev, detect.Evidence{Layer: detect.LayerValidator, Signal: "checksum", Score: 0.15})
	}
	r := proximity.Score(doc.Lower, start, end, d.spec.Hint)
	if d.spec.RequireSupport && !r.Supported {
		return detect.Candidate{}, false
	}
	if r.Supported {
		conf += 0.2
		ev = append(ev, detect.Evidence{Layer: detect.LayerContext, Signal: "near:" + r.SupportWord, Score: 0.2})
	}
	if r.Against {
		conf -= 0.4
		ev = append(ev, detect.Evidence{Layer: detect.LayerContext, Signal: "near:" + r.AgainstWord, Score: -0.4})
	}
	conf = min(max(conf, 0.05), 0.99)
	return detect.Candidate{
		Detector:   d.spec.ID,
		Category:   d.spec.Category,
		Start:      start,
		End:        end,
		Confidence: conf,
		Evidence:   ev,
	}, true
}

// detectTokens runs the pattern on each whitespace-delimited span that holds
// an anchor. Spans are visited in order and never twice.
func (d *Detector) detectTokens(ctx context.Context, doc *detect.Document, emit func(detect.Candidate)) {
	var spans [8][2]int
	found := spans[:0]
	for _, a := range d.lowerAnchors {
		for off := 0; off < len(doc.Lower); {
			i := bytes.Index(doc.Lower[off:], a)
			if i < 0 {
				break
			}
			at := off + i
			s, e := at, at+len(a)
			for s > 0 && !isSpace(doc.Text[s-1]) {
				s--
			}
			for e < len(doc.Text) && !isSpace(doc.Text[e]) {
				e++
			}
			found = append(found, [2]int{s, e})
			off = e
		}
	}
	if len(found) > 1 {
		slices.SortFunc(found, func(x, y [2]int) int { return x[0] - y[0] })
		merged := found[:1]
		for _, sp := range found[1:] {
			if last := &merged[len(merged)-1]; sp[0] <= last[1] {
				last[1] = max(last[1], sp[1])
				continue
			}
			merged = append(merged, sp)
		}
		found = merged
	}
	for _, sp := range found {
		if ctx.Err() != nil {
			return
		}
		d.detectIn(ctx, doc, sp[0], sp[1], emit)
	}
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\n' || c == '\t' || c == '\r' || c == '\f' || c == '\v'
}

// detectWords tries the pattern at each word in [from, to) that StartWord
// accepts.
func (d *Detector) detectWords(ctx context.Context, doc *detect.Document, from, to int, emit func(detect.Candidate)) {
	text := doc.Text
	for i := from; i < to; {
		if !isWordChar(text[i]) || i > from && isWordChar(text[i-1]) {
			i++
			continue
		}
		j := i
		for j < to && isWordChar(text[j]) {
			j++
		}
		if !d.spec.StartWord(text[i:j]) {
			i = j
			continue
		}
		if ctx.Err() != nil {
			return
		}
		end := min(to, i+256)
		if k := bytes.IndexByte(text[i:end], '\n'); k >= 0 {
			end = i + k
		}
		loc := d.startRe.FindSubmatchIndex(text[i:end])
		if loc == nil || loc[2*d.spec.Group] < 0 {
			i = j
			continue
		}
		start, end := i+loc[2*d.spec.Group], i+loc[2*d.spec.Group+1]
		if c, ok := d.score(doc, start, end); ok {
			emit(c)
			i = i + loc[1]
			continue
		}
		i = j
	}
}

// isWordChar reports whether c belongs to a word for StartWord: an ASCII
// letter or digit, or any byte of a non-ASCII character.
func isWordChar(c byte) bool {
	return c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9' || c >= 0x80
}

// lineWord is a word that selects lines for SupportScoped and LineScoped.
type lineWord struct {
	w     string
	left  bool // needs a word boundary on its left
	whole bool // and on its right
}

// wordLines returns the merged, ordered ranges made of each line that holds
// one of the words and the line after it. It makes one pass over the text.
func wordLines(lower []byte, m *Matcher, words []lineWord) [][2]int {
	var out [][2]int
	st := int32(0)
	for i := 0; i < len(lower); i++ {
		st = m.next[st][lower[i]]
		for _, pi := range m.out[st] {
			e := words[pi]
			at, end := i+1-len(e.w), i+1
			if e.left && at > 0 && isWordByte(lower[at-1]) {
				continue
			}
			if e.whole && end < len(lower) && isWordByte(lower[end]) {
				continue
			}
			lo := bytes.LastIndexByte(lower[:at], '\n') + 1
			hi := len(lower)
			next := len(lower)
			if j := bytes.IndexByte(lower[end:], '\n'); j >= 0 {
				next = end + j // this line's newline
				hi = next + 1
				if k := bytes.IndexByte(lower[hi:], '\n'); k >= 0 {
					hi += k
				} else {
					hi = len(lower)
				}
			}
			if n := len(out); n > 0 && lo <= out[n-1][1] {
				out[n-1][1] = max(out[n-1][1], hi)
			} else {
				out = append(out, [2]int{lo, hi})
			}
			// Continue on the next line: it may hold a word too.
			i, st = next, 0
			break
		}
	}
	return out
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}
