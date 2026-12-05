// Package redact masks spans of content. It imports the standard library and
// the policy package's mask names only.
package redact

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"slices"

	"github.com/gsoultan/hephaestus/policy"
)

// Span is a range of content to mask.
type Span struct {
	Start, End int
	Mask       policy.Mask
	// Label names what was found, such as "pci.card_number". It appears in
	// full and token masks so readers know what was removed.
	Label string
}

// Apply returns a copy of content with every span masked. Overlapping spans
// are merged; the merged span uses the first span's mask and label. tokenKey
// keys MaskToken; the same key and value always give the same token.
func Apply(content []byte, spans []Span, tokenKey []byte) []byte {
	if len(spans) == 0 {
		return append([]byte(nil), content...)
	}
	ss := slices.Clone(spans)
	slices.SortFunc(ss, func(a, b Span) int { return a.Start - b.Start })
	merged := ss[:0]
	for _, s := range ss {
		s.Start = max(0, s.Start)
		s.End = min(len(content), s.End)
		if s.End <= s.Start {
			continue
		}
		if n := len(merged); n > 0 && s.Start < merged[n-1].End {
			merged[n-1].End = max(merged[n-1].End, s.End)
			continue
		}
		merged = append(merged, s)
	}

	out := make([]byte, 0, len(content))
	prev := 0
	for _, s := range merged {
		out = append(out, content[prev:s.Start]...)
		out = mask(out, content[s.Start:s.End], s, tokenKey)
		prev = s.End
	}
	return append(out, content[prev:]...)
}

func mask(out, value []byte, s Span, key []byte) []byte {
	switch s.Mask {
	case policy.MaskPartial:
		return partial(out, value)
	case policy.MaskToken:
		h := hmac.New(sha256.New, key)
		h.Write([]byte(s.Label))
		h.Write([]byte{0})
		h.Write(value)
		sum := h.Sum(nil)
		out = append(out, "[TOKEN:"...)
		out = append(out, s.Label...)
		out = append(out, ':')
		out = hex.AppendEncode(out, sum[:6])
		return append(out, ']')
	default:
		out = append(out, "[REDACTED:"...)
		out = append(out, s.Label...)
		return append(out, ']')
	}
}

// partial keeps separators and the last four letters or digits, and turns
// every other letter or digit into '*'.
func partial(out, value []byte) []byte {
	keep := 4
	alnum := 0
	for _, c := range value {
		if isAlnum(c) {
			alnum++
		}
	}
	if alnum <= keep*2 {
		keep = 0 // too short to reveal anything safely
	}
	seen := 0
	for _, c := range value {
		if !isAlnum(c) {
			out = append(out, c)
			continue
		}
		seen++
		if seen > alnum-keep {
			out = append(out, c)
		} else {
			out = append(out, '*')
		}
	}
	return out
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
