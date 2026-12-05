// Package edm is exact data match: it finds values from an organisation's
// own records (customer emails, account numbers, names) in content.
//
// The records never reach the engine. Build turns them into an Index of
// keyed hashes (HMAC-SHA256 truncated to 64 bits) of normalized cell values;
// the Detector hashes candidate values from the scanned text the same way
// and looks them up. A match on several columns of the same record, close
// together, is strong evidence that the record itself is being shared.
//
// The index is keyed, not encrypted. Anyone holding both an index and its
// key can confirm guesses, and low-entropy columns (a 9-digit SSN) can be
// enumerated. Ship indexes only to engines you trust with the data, as
// signed bundles, and prefer high-entropy columns.
//
// The package imports the standard library only.
package edm

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kind is how a column's values are normalized and found in text.
type Kind string

// The column kinds.
const (
	// Digits ignores everything but digits, for account, card, phone and
	// ID numbers: "4526 0181-5908" and "45260181 5908" are the same value.
	Digits Kind = "digits"
	// Email lower-cases an email address.
	Email Kind = "email"
	// Text lower-cases letters and collapses runs of spaces and punctuation,
	// for names and addresses. Values of up to MaxWords words match.
	Text Kind = "text"
	// Token is matched exactly, for codes and identifiers with letters.
	Token Kind = "token"
)

// MaxWords is the longest Text value, in words, that can be matched.
const MaxWords = 6

// Column describes one column of the source records.
type Column struct {
	Name string `json:"name"`
	Kind Kind   `json:"kind"`
	// Primary columns identify a record on their own, such as an account
	// number. A match on a primary column is reported even if no other
	// column of the record is nearby. Other columns (a first name) only
	// count alongside further columns of the same record.
	Primary bool `json:"primary,omitempty"`
}

// Index is a built EDM index. It is immutable and safe for concurrent use.
type Index struct {
	name    string
	key     []byte
	cols    []Column
	rows    int
	hashes  []uint64 // sorted
	refs    []uint64 // refs[i] belongs to hashes[i]: row<<8 | column
	fast    []uint32 // sorted, deduplicated prefilter hashes (see quick)
	maxWord int      // most words in any Text value
}

// quick is a cheap keyed hash (FNV-1a) used to reject most candidate
// values before the HMAC. It keeps only 32 bits, so it reveals less than
// the main hash.
func quick(key []byte, k Kind, v []byte) uint32 {
	return uint32(fnvAdd(quickSeed(key, k), v) >> 32)
}

const fnvPrime = 1099511628211

func quickSeed(key []byte, k Kind) uint64 {
	h := fnvAdd(uint64(14695981039346656037), key)
	h = fnvAdd(h, []byte(k))
	return h * fnvPrime // the zero separator
}

func fnvAdd(h uint64, v []byte) uint64 {
	for _, c := range v {
		h = (h ^ uint64(c)) * fnvPrime
	}
	return h
}

// Name returns the index name, which becomes the detector ID suffix.
func (x *Index) Name() string { return x.name }

// Columns returns the column descriptions.
func (x *Index) Columns() []Column { return slices.Clone(x.cols) }

// Rows returns the number of records indexed.
func (x *Index) Rows() int { return x.rows }

// Entries returns the number of hashed values.
func (x *Index) Entries() int { return len(x.hashes) }

// minValueLen keeps tiny values ("1", "a") out of the index; they would
// match everywhere.
const minValueLen = 3

// Build hashes rows into an index. Each row has one cell per column; empty
// cells are skipped. A nil key means a random 32-byte key.
func Build(name string, cols []Column, rows [][]string, key []byte) (*Index, error) {
	if name == "" || strings.ContainsAny(name, " \t\n") {
		return nil, fmt.Errorf("edm: invalid index name %q", name)
	}
	if len(cols) == 0 || len(cols) > 255 {
		return nil, errors.New("edm: need between 1 and 255 columns")
	}
	for _, c := range cols {
		switch c.Kind {
		case Digits, Email, Text, Token:
		default:
			return nil, fmt.Errorf("edm: column %q has unknown kind %q", c.Name, c.Kind)
		}
	}
	if len(rows) >= 1<<40 {
		return nil, errors.New("edm: too many rows")
	}
	if key == nil {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
	}
	x := &Index{name: name, key: slices.Clone(key), cols: slices.Clone(cols), rows: len(rows)}
	type pair struct{ h, ref uint64 }
	var pairs []pair
	h := hmac.New(sha256.New, x.key)
	var buf []byte
	for r, row := range rows {
		if len(row) != len(cols) {
			return nil, fmt.Errorf("edm: row %d has %d cells, want %d", r, len(row), len(cols))
		}
		for c, cell := range row {
			buf = normalize(buf[:0], cols[c].Kind, []byte(cell))
			if len(buf) < minValueLen {
				continue
			}
			if cols[c].Kind == Text {
				x.maxWord = max(x.maxWord, min(MaxWords, bytes.Count(buf, []byte(" "))+1))
			}
			pairs = append(pairs, pair{sum(h, cols[c].Kind, buf), uint64(r)<<8 | uint64(c)})
			x.fast = append(x.fast, quick(x.key, cols[c].Kind, buf))
		}
	}
	slices.SortFunc(pairs, func(a, b pair) int {
		switch {
		case a.h < b.h:
			return -1
		case a.h > b.h:
			return 1
		}
		return int(a.ref - b.ref)
	})
	slices.Sort(x.fast)
	x.fast = slices.Compact(x.fast)
	x.hashes = make([]uint64, len(pairs))
	x.refs = make([]uint64, len(pairs))
	for i, p := range pairs {
		x.hashes[i], x.refs[i] = p.h, p.ref
	}
	return x, nil
}

func sum(h hash.Hash, k Kind, v []byte) uint64 {
	h.Reset()
	h.Write([]byte(k))
	h.Write([]byte{0})
	h.Write(v)
	var out [sha256.Size]byte
	return binary.BigEndian.Uint64(h.Sum(out[:0]))
}

// normalize appends the canonical form of v for kind k.
func normalize(dst []byte, k Kind, v []byte) []byte {
	switch k {
	case Digits:
		for _, c := range v {
			if c >= '0' && c <= '9' {
				dst = append(dst, c)
			}
		}
	case Email:
		dst = append(dst, bytes.ToLower(bytes.TrimSpace(v))...)
	case Token:
		dst = append(dst, bytes.TrimSpace(v)...)
	case Text:
		space := false
		for len(v) > 0 {
			r, n := utf8.DecodeRune(v)
			v = v[n:]
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				if space && len(dst) > 0 {
					dst = append(dst, ' ')
				}
				space = false
				dst = utf8.AppendRune(dst, unicode.ToLower(r))
				continue
			}
			space = true
		}
	}
	return dst
}

// lookup returns the refs stored for hash h.
func (x *Index) lookup(h uint64) []uint64 {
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

// File format: magic, version, then length-prefixed fields, little endian.
var magic = [4]byte{'H', 'E', 'D', 'M'}

const formatVersion = 1

// MarshalBinary encodes the index. The encoding holds the key; treat it as
// sensitive.
func (x *Index) MarshalBinary() ([]byte, error) {
	var b bytes.Buffer
	b.Write(magic[:])
	le := binary.LittleEndian
	w := func(v uint64) { b.Write(le.AppendUint64(nil, v)) }
	ws := func(s []byte) { w(uint64(len(s))); b.Write(s) }
	w(formatVersion)
	ws([]byte(x.name))
	ws(x.key)
	w(uint64(x.rows))
	w(uint64(x.maxWord))
	w(uint64(len(x.cols)))
	for _, c := range x.cols {
		ws([]byte(c.Name))
		ws([]byte(c.Kind))
		if c.Primary {
			w(1)
		} else {
			w(0)
		}
	}
	w(uint64(len(x.hashes)))
	for i := range x.hashes {
		w(x.hashes[i])
		w(x.refs[i])
	}
	w(uint64(len(x.fast)))
	for _, f := range x.fast {
		b.Write(le.AppendUint32(nil, f))
	}
	return b.Bytes(), nil
}

// ErrFormat is returned for data that is not a valid index.
var ErrFormat = errors.New("edm: invalid index data")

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
		s := p[:n]
		p = p[n:]
		return slices.Clone(s)
	}
	if r() != formatVersion {
		return nil, fmt.Errorf("%w: unknown version", ErrFormat)
	}
	x := &Index{name: string(rs()), key: rs()}
	x.rows = int(r())
	x.maxWord = int(min(r(), MaxWords))
	ncol := r()
	if !ok || ncol == 0 || ncol > 255 {
		return nil, ErrFormat
	}
	for range ncol {
		c := Column{Name: string(rs()), Kind: Kind(rs()), Primary: r() == 1}
		x.cols = append(x.cols, c)
	}
	n := r()
	if !ok || n > uint64(len(p))/16 {
		return nil, ErrFormat
	}
	x.hashes = make([]uint64, n)
	x.refs = make([]uint64, n)
	for i := range n {
		x.hashes[i], x.refs[i] = r(), r()
		if x.refs[i]&0xff >= ncol || i > 0 && x.hashes[i] < x.hashes[i-1] {
			return nil, ErrFormat
		}
	}
	nf := r()
	if !ok || nf != uint64(len(p))/4 || uint64(len(p))%4 != 0 {
		return nil, ErrFormat
	}
	x.fast = make([]uint32, nf)
	for i := range nf {
		x.fast[i] = binary.LittleEndian.Uint32(p[4*i:])
		if i > 0 && x.fast[i] <= x.fast[i-1] {
			return nil, ErrFormat
		}
	}
	if x.name == "" {
		return nil, ErrFormat
	}
	return x, nil
}
