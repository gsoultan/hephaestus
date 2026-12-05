package pattern

// Matcher finds which of a fixed set of literal patterns occur in a text, in
// one pass, without regard to ASCII case. It is an Aho-Corasick automaton with
// a dense transition table, built once and safe for concurrent use.
type Matcher struct {
	next    [][256]int32 // next[state][byte] = state
	out     [][]int32    // out[state] = pattern indexes that end here
	nPatt   int
	nonZero bool
}

// NewMatcher builds a matcher for patterns. Empty patterns are ignored.
func NewMatcher(patterns []string) *Matcher {
	m := &Matcher{nPatt: len(patterns)}
	m.next = append(m.next, [256]int32{})
	m.out = append(m.out, nil)
	for i := range m.next[0] {
		m.next[0][i] = -1
	}
	for pi, p := range patterns {
		if p == "" {
			continue
		}
		m.nonZero = true
		s := int32(0)
		for j := 0; j < len(p); j++ {
			c := foldASCII(p[j])
			if m.next[s][c] == -1 {
				var row [256]int32
				for k := range row {
					row[k] = -1
				}
				m.next = append(m.next, row)
				m.out = append(m.out, nil)
				m.next[s][c] = int32(len(m.next) - 1)
			}
			s = m.next[s][c]
		}
		m.out[s] = append(m.out[s], int32(pi))
	}

	// Breadth-first: compute failure links and turn the trie into a full
	// transition table so that matching never follows a failure link.
	fail := make([]int32, len(m.next))
	queue := make([]int32, 0, len(m.next))
	for c := 0; c < 256; c++ {
		t := m.next[0][c]
		if t == -1 {
			m.next[0][c] = 0
			continue
		}
		fail[t] = 0
		queue = append(queue, t)
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		m.out[s] = append(m.out[s], m.out[fail[s]]...)
		for c := 0; c < 256; c++ {
			t := m.next[s][c]
			if t == -1 {
				m.next[s][c] = m.next[fail[s]][c]
				continue
			}
			fail[t] = m.next[fail[s]][c]
			queue = append(queue, t)
		}
	}
	return m
}

// Len reports how many patterns the matcher was built with.
func (m *Matcher) Len() int { return m.nPatt }

// Scan marks in hit every pattern index that occurs in text. hit must have
// length Len(); it is not cleared first.
func (m *Matcher) Scan(text []byte, hit []bool) {
	if !m.nonZero {
		return
	}
	s := int32(0)
	for _, b := range text {
		s = m.next[s][foldASCII(b)]
		for _, pi := range m.out[s] {
			hit[pi] = true
		}
	}
}

func foldASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// Lower writes text into dst with ASCII letters folded to lower case and
// returns dst resized to len(text). It reuses dst's memory when it can.
func Lower(dst, text []byte) []byte {
	if cap(dst) < len(text) {
		dst = make([]byte, len(text))
	}
	dst = dst[:len(text)]
	for i, b := range text {
		dst[i] = foldASCII(b)
	}
	return dst
}
