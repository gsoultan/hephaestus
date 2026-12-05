package redact

import (
	"bytes"
	"testing"

	"github.com/gsoultan/hephaestus/policy"
)

func TestApply(t *testing.T) {
	in := []byte("card 4526 0181 5908 3012, mail dana@acme.io, ssn 536-22-1874.")
	at := func(s string) (int, int) { i := bytes.Index(in, []byte(s)); return i, i + len(s) }
	cs, ce := at("4526 0181 5908 3012")
	es, ee := at("dana@acme.io")
	ss, se := at("536-22-1874")
	spans := []Span{
		{Start: cs, End: ce, Mask: policy.MaskPartial, Label: "pci.card_number"},
		{Start: es, End: ee, Mask: policy.MaskToken, Label: "pii.email"},
		{Start: ss, End: se, Mask: policy.MaskFull, Label: "gov_id.us_ssn"},
	}
	out := Apply(in, spans, []byte("k"))
	want := "card **** **** **** 3012, mail [TOKEN:pii.email:"
	if !bytes.HasPrefix(out, []byte(want)) {
		t.Fatalf("got %s\nwant prefix %s", out, want)
	}
	if !bytes.HasSuffix(out, []byte("ssn [REDACTED:gov_id.us_ssn].")) {
		t.Errorf("got %s", out)
	}
	if bytes.Contains(out, []byte("dana@acme.io")) || bytes.Contains(out, []byte("536-22")) {
		t.Errorf("a value leaked: %s", out)
	}
	if string(in[:4]) != "card" || bytes.Contains(in, []byte("****")) {
		t.Error("Apply modified its input")
	}
}

func TestTokensAreStable(t *testing.T) {
	s := []Span{{Start: 0, End: 5, Mask: policy.MaskToken, Label: "x"}}
	a := Apply([]byte("hello"), s, []byte("key"))
	b := Apply([]byte("hello"), s, []byte("key"))
	c := Apply([]byte("hello"), s, []byte("other"))
	if !bytes.Equal(a, b) {
		t.Error("same key and value gave different tokens")
	}
	if bytes.Equal(a, c) {
		t.Error("different keys gave the same token")
	}
}

func TestOverlapAndBounds(t *testing.T) {
	in := []byte("0123456789")
	out := Apply(in, []Span{{Start: 2, End: 6, Label: "a"}, {Start: 4, End: 8, Label: "b"}, {Start: 9, End: 99, Label: "c"}}, nil)
	if string(out) != "01[REDACTED:a]8[REDACTED:c]" {
		t.Errorf("got %s", out)
	}
}

func TestPartialShortValueHidesAll(t *testing.T) {
	out := Apply([]byte("abc123"), []Span{{Start: 0, End: 6, Mask: policy.MaskPartial}}, nil)
	if string(out) != "******" {
		t.Errorf("got %s", out)
	}
}
