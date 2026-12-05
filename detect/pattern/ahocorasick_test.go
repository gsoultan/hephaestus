package pattern

import (
	"strings"
	"testing"
)

func TestMatcher(t *testing.T) {
	pats := []string{"AKIA", "ghp_", "he", "she", "hers", "", "private key"}
	m := NewMatcher(pats)
	tests := []struct {
		text string
		want []int
	}{
		{"nothing at all", nil},
		{"token ghp_abc", []int{1}},
		{"akia lower case", []int{0}},
		{"ushers", []int{2, 3, 4}},
		{"-----BEGIN RSA PRIVATE KEY-----", []int{6}},
	}
	for _, tt := range tests {
		hit := make([]bool, m.Len())
		m.Scan([]byte(tt.text), hit)
		var got []int
		for i, h := range hit {
			if h {
				got = append(got, i)
			}
		}
		if len(got) != len(tt.want) {
			t.Errorf("%q: got %v, want %v", tt.text, got, tt.want)
			continue
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Errorf("%q: got %v, want %v", tt.text, got, tt.want)
			}
		}
	}
}

func TestMatcherAgreesWithContains(t *testing.T) {
	pats := []string{"ab", "bc", "abc", "c", "zzz", "aab"}
	m := NewMatcher(pats)
	for _, text := range []string{"", "a", "aabc", "xyzzzy", "cab", "bcbcab"} {
		hit := make([]bool, m.Len())
		m.Scan([]byte(text), hit)
		for i, p := range pats {
			if want := strings.Contains(text, p); hit[i] != want {
				t.Errorf("text %q pattern %q: got %v, want %v", text, p, hit[i], want)
			}
		}
	}
}

func TestMatcherZeroAllocs(t *testing.T) {
	m := NewMatcher([]string{"AKIA", "ghp_", "password"})
	hit := make([]bool, m.Len())
	text := []byte(strings.Repeat("some ordinary text with a password inside ", 50))
	if n := testing.AllocsPerRun(100, func() { m.Scan(text, hit) }); n != 0 {
		t.Errorf("Scan allocates %v times per run, want 0", n)
	}
}
