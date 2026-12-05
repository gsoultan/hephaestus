package proximity

import (
	"bytes"
	"testing"
)

func TestScore(t *testing.T) {
	h := Hint{Support: []string{"card"}, Against: []string{"test"}}
	text := []byte("my credit card is 4526018159083012 thanks")
	r := Score(text, 18, 34, h)
	if !r.Supported || r.Against || r.SupportWord != "card" {
		t.Errorf("got %+v, want supported by card", r)
	}
	text = []byte("discard 4526018159083012 from the test run")
	r = Score(text, 8, 24, h)
	if r.Supported {
		t.Error("\"discard\" should not count as \"card\"")
	}
	if !r.Against || r.AgainstWord != "test" {
		t.Errorf("got %+v, want against test", r)
	}
}

func TestWindowStaysOnLine(t *testing.T) {
	h := Hint{Support: []string{"ssn"}, Against: []string{"test"}}
	text := []byte("test card 4111 1111 1111 1111\nssn 536-22-1874\n")
	start := bytes.Index(text, []byte("536"))
	r := Score(text, start, start+11, h)
	if !r.Supported || r.Against {
		t.Errorf("own line: got %+v, want supported and not against", r)
	}

	// A label on the line above counts when the value starts its line.
	text = []byte("test run\nssn:\n  536-22-1874\n")
	start = bytes.Index(text, []byte("536"))
	r = Score(text, start, start+11, h)
	if !r.Supported || r.Against {
		t.Errorf("label above: got %+v, want supported and not against", r)
	}
}
