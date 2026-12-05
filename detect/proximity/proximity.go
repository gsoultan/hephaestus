// Package proximity scores a match by the words around it. A card number next
// to "visa" or "card" is more likely real; one next to "test" or "example" is
// less likely. It works on the lower-cased text the engine already holds.
package proximity

import "bytes"

// Window is how many bytes on each side of a match are searched.
const Window = 80

// Hint describes the words that raise or lower confidence for one detector.
type Hint struct {
	// Support are words whose presence near a match raises confidence.
	Support []string
	// Against are words whose presence near a match lowers confidence, such
	// as "test", "example" or "dummy".
	Against []string
}

// Result is what Score found.
type Result struct {
	Supported   bool   // a support word was near the match
	Against     bool   // an against word was near the match
	SupportWord string // the support word found, for evidence
	AgainstWord string // the against word found, for evidence
}

// Score looks for hint words within Window bytes of lower[start:end]. lower
// must be the lower-cased text.
//
// The window stays on the match's own line, since lines in logs, configs and
// chat are usually separate records and a "test" on one line says nothing
// about a value on the next. One exception: when nothing but punctuation and
// spaces precedes the match on its line, the window also covers the line
// before, for forms that put the label above the value.
func Score(lower []byte, start, end int, h Hint) Result {
	lo, hi := Bounds(lower, start, end)
	var r Result
	for _, w := range h.Against {
		if containsWord(lower[lo:start], w) || containsWord(lower[end:hi], w) {
			r.Against = true
			r.AgainstWord = w
			break
		}
	}
	for _, w := range h.Support {
		if containsWord(lower[lo:start], w) || containsWord(lower[end:hi], w) {
			r.Supported = true
			r.SupportWord = w
			break
		}
	}
	return r
}

// Bounds returns the window Score searches around lower[start:end].
func Bounds(lower []byte, start, end int) (lo, hi int) {
	lo = max(0, start-Window)
	hi = min(len(lower), end+Window)
	if i := bytes.IndexByte(lower[end:hi], '\n'); i >= 0 {
		hi = end + i
	}
	if i := bytes.LastIndexByte(lower[lo:start], '\n'); i >= 0 {
		lineStart := lo + i + 1
		if hasWord(lower[lineStart:start]) {
			lo = lineStart
		} else if j := bytes.LastIndexByte(lower[lo:lineStart-1], '\n'); j >= 0 {
			lo = lo + j + 1
		}
	}
	return lo, hi
}

func hasWord(s []byte) bool {
	for _, c := range s {
		if isWordByte(c) {
			return true
		}
	}
	return false
}

// containsWord reports whether w occurs in s at a word boundary on its left,
// so "card" matches "credit card" and "card_number" but not "discard".
func containsWord(s []byte, w string) bool {
	for off := 0; ; {
		i := bytes.Index(s[off:], []byte(w))
		if i < 0 {
			return false
		}
		at := off + i
		if at == 0 || !isWordByte(s[at-1]) {
			return true
		}
		off = at + 1
	}
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}
