package edm

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"hash"
	"slices"
	"strconv"
	"sync"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
)

// Options tune matching.
type Options struct {
	// MinColumns is how many distinct columns of one record must appear
	// within Window bytes for a match, unless a primary column matches.
	// Zero means 2.
	MinColumns int
	// Window is the most bytes between the first and last value of a
	// matched record. Zero means 400.
	Window int
}

// maxRowsPerValue skips values shared by many records (a common first name)
// unless they are in a primary column; they say little about any record.
const maxRowsPerValue = 64

// Detector finds an index's records in text. Its ID is "edm." plus the
// index name.
type Detector struct {
	x    *Index
	id   detect.ID
	opt  Options
	kind map[Kind]bool
	seed map[Kind]uint64
	pool sync.Pool // of hash.Hash
}

// NewDetector returns a detector for x.
func NewDetector(x *Index, opt Options) *Detector {
	if opt.MinColumns <= 0 {
		opt.MinColumns = 2
	}
	if opt.Window <= 0 {
		opt.Window = 400
	}
	d := &Detector{x: x, id: detect.ID("edm." + x.name), opt: opt, kind: map[Kind]bool{}, seed: map[Kind]uint64{}}
	for _, c := range x.cols {
		d.kind[c.Kind] = true
		d.seed[c.Kind] = quickSeed(x.key, c.Kind)
	}
	d.pool.New = func() any { return hmac.New(sha256.New, x.key) }
	return d
}

// ID implements detect.Detector.
func (d *Detector) ID() detect.ID { return d.id }

// Category implements detect.Detector.
func (d *Detector) Category() detect.Category { return detect.CategoryEDM }

type hit struct {
	start, end int
	row        uint64
	col        int
}

// Detect implements detect.Detector.
func (d *Detector) Detect(ctx context.Context, doc *detect.Document, emit func(detect.Candidate)) {
	h := d.pool.Get().(hash.Hash)
	defer d.pool.Put(h)
	var hits []hit
	var norm []byte
	// confirm looks up a normalized value that passed the prefilter.
	confirm := func(k Kind, start, end int, norm []byte) {
		refs := d.x.lookup(sum(h, k, norm))
		for _, ref := range refs {
			col := int(ref & 0xff)
			if d.x.cols[col].Kind != k {
				continue
			}
			if len(refs) > maxRowsPerValue && !d.x.cols[col].Primary {
				continue
			}
			hits = append(hits, hit{start, end, ref >> 8, col})
		}
	}
	try := func(k Kind, start, end int) {
		norm = normalize(norm[:0], k, doc.Text[start:end])
		if len(norm) < minValueLen {
			return
		}
		if _, ok := slices.BinarySearch(d.x.fast, uint32(fnvAdd(d.seed[k], norm)>>32)); ok {
			confirm(k, start, end, norm)
		}
	}
	text := doc.Text
	if d.kind[Digits] {
		regions := doc.Regions
		if !doc.RegionsReady {
			regions = pattern.Regions(nil, text)
		}
		for _, r := range regions {
			try(Digits, r[0], r[1])
			// Also each space-separated group, for "+1 415 555 0172"
			// stored as "4155550172".
			for s, e := range spaceGroups(text, r[0], r[1]) {
				if s != r[0] || e != r[1] {
					try(Digits, s, e)
				}
			}
		}
	}
	if d.kind[Email] {
		for i, c := range text {
			if c == '@' {
				if s, e, ok := emailAt(text, i); ok {
					try(Email, s, e)
				}
			}
		}
	}
	if d.kind[Token] {
		for s, e := range tokens(text) {
			try(Token, s, e)
		}
	}
	if d.kind[Text] && d.x.maxWord > 0 {
		// Normalize each word once, then extend n-grams word by word; FNV
		// is incremental, so each n-gram costs one more word of hashing.
		var words [][2]int // spans in text
		var forms [][2]int // spans of each word's normal form in buf
		var buf []byte
		for s, e := range wordSpans(text) {
			b := len(buf)
			buf = normalize(buf, Text, text[s:e])
			words = append(words, [2]int{s, e})
			forms = append(forms, [2]int{b, len(buf)})
		}
		seed := d.seed[Text]
		for i := range words {
			hsh := seed
			norm = norm[:0]
			for n := 0; n < d.x.maxWord && i+n < len(words); n++ {
				if n > 0 {
					hsh = (hsh ^ ' ') * fnvPrime
					norm = append(norm, ' ')
				}
				w := buf[forms[i+n][0]:forms[i+n][1]]
				hsh = fnvAdd(hsh, w)
				norm = append(norm, w...)
				if len(norm) < minValueLen {
					continue
				}
				if _, ok := slices.BinarySearch(d.x.fast, uint32(hsh>>32)); ok {
					confirm(Text, words[i][0], words[i+n][1], norm)
				}
			}
			if i%1024 == 0 && ctx.Err() != nil {
				return
			}
		}
	}
	d.report(hits, emit)
}

// report groups hits by record and emits those that make a match.
func (d *Detector) report(hits []hit, emit func(detect.Candidate)) {
	slices.SortFunc(hits, func(a, b hit) int {
		if a.row != b.row {
			if a.row < b.row {
				return -1
			}
			return 1
		}
		return a.start - b.start
	})
	emitted := map[[2]int]bool{}
	for i := 0; i < len(hits); {
		j := i
		for j < len(hits) && hits[j].row == hits[i].row {
			j++
		}
		row := hits[i:j]
		i = j
		// Slide a window over the record's hits; a window with enough
		// distinct columns, or any primary column, is a match.
		for lo := 0; lo < len(row); lo++ {
			cols := map[int]bool{}
			primary := false
			hi := lo
			for hi < len(row) && row[hi].start-row[lo].start <= d.opt.Window {
				cols[row[hi].col] = true
				primary = primary || d.x.cols[row[hi].col].Primary
				hi++
			}
			if len(cols) < d.opt.MinColumns && !primary {
				continue
			}
			conf := min(0.99, 0.55+0.15*float32(len(cols)))
			ev := []detect.Evidence{{Layer: detect.LayerEDM, Signal: "columns:" + strconv.Itoa(len(cols)), Score: conf}}
			for _, h := range row[lo:hi] {
				k := [2]int{h.start, h.end}
				if emitted[k] {
					continue
				}
				emitted[k] = true
				emit(detect.Candidate{Detector: d.id, Category: detect.CategoryEDM, Start: h.start, End: h.end, Confidence: conf, Evidence: ev})
			}
		}
	}
}

func isWordRune(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}

// wordSpans yields runs of letters and digits (any non-ASCII byte counts as
// a letter, so accented names stay whole).
func wordSpans(text []byte) func(func(int, int) bool) {
	return func(yield func(int, int) bool) {
		for i := 0; i < len(text); {
			if !isWordRune(text[i]) {
				i++
				continue
			}
			s := i
			for i < len(text) && isWordRune(text[i]) {
				i++
			}
			if !yield(s, i) {
				return
			}
		}
	}
}

func isTokenByte(c byte) bool {
	return isWordRune(c) || c == '-' || c == '_' || c == '.' || c == '/'
}

func tokens(text []byte) func(func(int, int) bool) {
	return func(yield func(int, int) bool) {
		for i := 0; i < len(text); {
			if !isTokenByte(text[i]) {
				i++
				continue
			}
			s := i
			for i < len(text) && isTokenByte(text[i]) {
				i++
			}
			e := i
			for e > s && (text[e-1] == '.' || text[e-1] == '-') { // sentence punctuation
				e--
			}
			if !yield(s, e) {
				return
			}
		}
	}
}

func spaceGroups(text []byte, start, end int) func(func(int, int) bool) {
	return func(yield func(int, int) bool) {
		for i := start; i < end; {
			if text[i] == ' ' {
				i++
				continue
			}
			s := i
			for i < end && text[i] != ' ' {
				i++
			}
			if !yield(s, i) {
				return
			}
		}
	}
}

func emailAt(text []byte, at int) (int, int, bool) {
	s := at
	for s > 0 && isLocal(text[s-1]) {
		s--
	}
	e := at + 1
	for e < len(text) && isDomain(text[e]) {
		e++
	}
	for e > at+1 && text[e-1] == '.' {
		e--
	}
	return s, e, s < at && e > at+1
}

func isLocal(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'
}

func isDomain(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-'
}
