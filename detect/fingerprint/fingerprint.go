// Package fingerprint recognises copies and excerpts of protected documents
// and source files, even when reformatted, re-wrapped or partly edited.
//
// It uses winnowing (Schleimer, Wilkerson and Aiken, 2003): text is cut into
// tokens, every run of K tokens is hashed, and in each window of W
// consecutive hashes the smallest is kept as a fingerprint. Any copied
// passage at least K+W-1 tokens long is guaranteed to share a fingerprint
// with the original, and the index stores only about 2/(W+1) of all hashes.
// A scan reports the passages whose fingerprints match a protected
// document, with the share of that document they cover.
//
// The index stores hashes, not text. It imports the standard library only.
package fingerprint

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Mode picks the tokenizer.
type Mode string

const (
	// Prose tokens are words, lower-cased; punctuation and layout are
	// ignored, so re-wrapping, case and quote style do not matter.
	Prose Mode = "prose"
	// Code tokens are identifiers, numbers and operators; whitespace and
	// comments' layout are ignored, so reformatting does not matter.
	Code Mode = "code"
)

// Params control fingerprint density. The defaults suit both modes.
type Params struct {
	// K is the shingle length in tokens. Zero means 8 for prose and 12 for
	// code.
	K int
	// W is the winnowing window. Zero means 8. A copied passage of K+W-1
	// tokens is always detected.
	W int
}

// Doc is a document to protect.
type Doc struct {
	// Name identifies the document in findings, such as a file path or a
	// title. It is stored in the index.
	Name string
	Text []byte
}

// Index is a built fingerprint set. It is immutable and safe for
// concurrent use.
type Index struct {
	name   string
	mode   Mode
	k, w   int
	key    []byte
	docs   []string
	counts []int    // fingerprints per document
	hashes []uint64 // sorted
	refs   []uint32 // document of hashes[i]
}

// Name returns the index name; the detector ID is "fingerprint." + name.
func (x *Index) Name() string { return x.name }

// Docs returns the names of the protected documents.
func (x *Index) Docs() []string { return slices.Clone(x.docs) }

// Build fingerprints docs. A nil key means a random key; indexes built with
// different keys do not match each other's text.
func Build(name string, mode Mode, p Params, docs []Doc, key []byte) (*Index, error) {
	if name == "" || strings.ContainsAny(name, " \t\n") {
		return nil, fmt.Errorf("fingerprint: invalid index name %q", name)
	}
	if mode != Prose && mode != Code {
		return nil, fmt.Errorf("fingerprint: unknown mode %q", mode)
	}
	p = p.withDefaults(mode)
	if len(docs) >= 1<<31 {
		return nil, errors.New("fingerprint: too many documents")
	}
	if key == nil {
		key = make([]byte, 16)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
	}
	x := &Index{name: name, mode: mode, k: p.K, w: p.W, key: slices.Clone(key)}
	type pair struct {
		h   uint64
		doc uint32
	}
	var pairs []pair
	for i, d := range docs {
		fps := x.fingerprints(d.Text)
		seen := map[uint64]bool{}
		for _, f := range fps {
			if !seen[f.h] {
				seen[f.h] = true
				pairs = append(pairs, pair{f.h, uint32(i)})
			}
		}
		x.docs = append(x.docs, d.Name)
		x.counts = append(x.counts, len(seen))
	}
	slices.SortFunc(pairs, func(a, b pair) int {
		switch {
		case a.h < b.h:
			return -1
		case a.h > b.h:
			return 1
		}
		return int(a.doc) - int(b.doc)
	})
	for _, pr := range pairs {
		x.hashes = append(x.hashes, pr.h)
		x.refs = append(x.refs, pr.doc)
	}
	return x, nil
}

func (p Params) withDefaults(m Mode) Params {
	if p.K <= 0 {
		p.K = 8
		if m == Code {
			p.K = 12
		}
	}
	if p.W <= 0 {
		p.W = 8
	}
	return p
}

// token is a token's hash and its byte span in the text.
type token struct {
	h          uint64
	start, end int
}

// fp is a fingerprint: a shingle hash and the byte span of its shingle.
type fp struct {
	h          uint64
	start, end int
}

const fnvPrime = 1099511628211

func (x *Index) tokens(text []byte) []token {
	var out []token
	seed := uint64(14695981039346656037)
	for _, c := range x.key {
		seed = (seed ^ uint64(c)) * fnvPrime
	}
	add := func(start, end int, lower bool) {
		h := seed
		for i := start; i < end; {
			r, n := utf8.DecodeRune(text[i:])
			if lower {
				r = unicode.ToLower(r)
			}
			var buf [4]byte
			for _, c := range buf[:utf8.EncodeRune(buf[:], r)] {
				h = (h ^ uint64(c)) * fnvPrime
			}
			i += n
		}
		out = append(out, token{h, start, end})
	}
	for i := 0; i < len(text); {
		r, n := utf8.DecodeRune(text[i:])
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_':
			s := i
			for i < len(text) {
				r, n := utf8.DecodeRune(text[i:])
				if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_') {
					break
				}
				i += n
			}
			add(s, i, x.mode == Prose)
		case x.mode == Code && !unicode.IsSpace(r):
			add(i, i+n, false)
			i += n
		default:
			i += n
		}
	}
	return out
}

// fingerprints winnows the shingle hashes of text.
func (x *Index) fingerprints(text []byte) []fp {
	toks := x.tokens(text)
	if len(toks) < x.k {
		return nil
	}
	shingles := make([]fp, 0, len(toks)-x.k+1)
	for i := 0; i+x.k <= len(toks); i++ {
		h := uint64(14695981039346656037)
		for _, t := range toks[i : i+x.k] {
			h = (h ^ t.h) * fnvPrime
			h ^= h >> 29
		}
		shingles = append(shingles, fp{h, toks[i].start, toks[i+x.k-1].end})
	}
	// Winnowing: in each window keep the rightmost minimum, recording it
	// once even if it stays the minimum over several windows.
	var out []fp
	last := -1
	w := min(x.w, len(shingles))
	for i := 0; i+w <= len(shingles); i++ {
		m := i
		for j := i; j < i+w; j++ {
			if shingles[j].h <= shingles[m].h {
				m = j
			}
		}
		if m != last {
			out = append(out, shingles[m])
			last = m
		}
	}
	return out
}

func (x *Index) lookup(h uint64) []uint32 {
	i, ok := slices.BinarySearch(x.hashes, h)
	if !ok {
		return nil
	}
	j := i
	for j < len(x.hashes) && x.hashes[j] == h {
		j++
	}
	return x.refs[i:j]
}

var magic = [4]byte{'H', 'E', 'F', 'P'}

const formatVersion = 1

// MarshalBinary encodes the index.
func (x *Index) MarshalBinary() ([]byte, error) {
	var b bytes.Buffer
	le := binary.LittleEndian
	w := func(v uint64) { b.Write(le.AppendUint64(nil, v)) }
	ws := func(s []byte) { w(uint64(len(s))); b.Write(s) }
	b.Write(magic[:])
	w(formatVersion)
	ws([]byte(x.name))
	ws([]byte(x.mode))
	w(uint64(x.k))
	w(uint64(x.w))
	ws(x.key)
	w(uint64(len(x.docs)))
	for i, d := range x.docs {
		ws([]byte(d))
		w(uint64(x.counts[i]))
	}
	w(uint64(len(x.hashes)))
	for i := range x.hashes {
		w(x.hashes[i])
		b.Write(le.AppendUint32(nil, x.refs[i]))
	}
	return b.Bytes(), nil
}

// ErrFormat is returned for data that is not a valid index.
var ErrFormat = errors.New("fingerprint: invalid index data")

// UnmarshalBinary decodes an index written by MarshalBinary.
func UnmarshalBinary(data []byte) (*Index, error) {
	if len(data) < 4 || !bytes.Equal(data[:4], magic[:]) {
		return nil, ErrFormat
	}
	p := data[4:]
	ok := true
	r := func() uint64 {
		if len(p) < 8 {
			ok = false
			return 0
		}
		v := binary.LittleEndian.Uint64(p)
		p = p[8:]
		return v
	}
	rs := func() []byte {
		n := r()
		if !ok || n > uint64(len(p)) {
			ok = false
			return nil
		}
		s := slices.Clone(p[:n])
		p = p[n:]
		return s
	}
	if r() != formatVersion {
		return nil, fmt.Errorf("%w: unknown version", ErrFormat)
	}
	x := &Index{name: string(rs()), mode: Mode(rs())}
	x.k, x.w = int(r()), int(r())
	x.key = rs()
	nd := r()
	if !ok || nd > uint64(len(p))/16 || x.k <= 0 || x.k > 1024 || x.w <= 0 || x.w > 1024 || (x.mode != Prose && x.mode != Code) {
		return nil, ErrFormat
	}
	for range nd {
		x.docs = append(x.docs, string(rs()))
		x.counts = append(x.counts, int(r()))
	}
	n := r()
	if !ok || n != uint64(len(p))/12 || uint64(len(p))%12 != 0 {
		return nil, ErrFormat
	}
	x.hashes = make([]uint64, n)
	x.refs = make([]uint32, n)
	for i := range n {
		x.hashes[i] = binary.LittleEndian.Uint64(p[12*i:])
		x.refs[i] = binary.LittleEndian.Uint32(p[12*i+8:])
		if uint64(x.refs[i]) >= nd || i > 0 && x.hashes[i] < x.hashes[i-1] {
			return nil, ErrFormat
		}
	}
	if x.name == "" {
		return nil, ErrFormat
	}
	return x, nil
}
