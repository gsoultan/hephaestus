package extract

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"testing"
)

func TestPlain(t *testing.T) {
	segs, err := Segments([]byte("hello"), "text/plain; charset=utf-8", Limits{})
	if err != nil || len(segs) != 1 || !segs[0].Direct() {
		t.Fatalf("got %v %v", segs, err)
	}
}

func TestBase64RunIsDecoded(t *testing.T) {
	secret := "my card is 4526 0181 5908 3012 ok"
	enc := base64.StdEncoding.EncodeToString([]byte(secret))
	content := []byte("payload=" + enc + "&x=1")
	segs, err := Segments(content, "", Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(segs) != 2 {
		t.Fatalf("want 2 segments, got %d", len(segs))
	}
	s := segs[1]
	if s.Encoding != Base64 || string(s.Text) != secret || s.Start != 8 || s.End != 8+len(enc) {
		t.Errorf("got %+v", s)
	}
}

func TestBinaryBase64IsSkipped(t *testing.T) {
	bin := make([]byte, 48)
	for i := range bin {
		bin[i] = byte(i * 7)
	}
	segs, _ := Segments([]byte(base64.StdEncoding.EncodeToString(bin)), "", Limits{})
	if len(segs) != 1 {
		t.Errorf("binary base64 should not become a segment, got %d segments", len(segs))
	}
}

func TestGzip(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte("ssn 536-22-1874"))
	zw.Close()
	segs, err := Segments(buf.Bytes(), "application/gzip", Limits{})
	if err != nil || segs[0].Encoding != Gzip || string(segs[0].Text) != "ssn 536-22-1874" {
		t.Fatalf("got %+v %v", segs, err)
	}
}

func TestDecodeLimit(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(bytes.Repeat([]byte("a"), 1<<20))
	zw.Close()
	segs, err := Segments(buf.Bytes(), "", Limits{MaxDecoded: 1000})
	if err != nil || len(segs[0].Text) != 1000 {
		t.Fatalf("want output capped at 1000 bytes, got %d (%v)", len(segs[0].Text), err)
	}
}

func TestUnsupported(t *testing.T) {
	if _, err := Segments([]byte("%PDF-1.7"), "application/pdf", Limits{}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("got %v, want ErrUnsupported", err)
	}
}
