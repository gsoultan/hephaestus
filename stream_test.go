package hephaestus_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gsoultan/hephaestus"
)

// streamDoc builds about 3.5 MiB of text with sensitive values at regular
// positions, including ones that straddle the 1 MiB chunk boundaries.
func streamDoc() ([]byte, int) {
	var b bytes.Buffer
	n := 0
	filler := "the deploy finished and the dashboards look normal again. "
	for b.Len() < 3<<20+500<<10 {
		b.WriteString(filler)
		// Put a value right across each chunk boundary, and others between.
		for _, boundary := range []int{1 << 20, 2<<20 - 16<<10, 3<<20 - 32<<10} {
			if d := boundary - b.Len(); d > 0 && d < len(filler) {
				b.WriteString(strings.Repeat("x", d-8) + " SSN 536-22-1874 ")
				n++
			}
		}
		if b.Len()%7 == 0 {
			b.WriteString("card 4526 0181 5908 3012 ")
			n++
		}
	}
	return b.Bytes(), n
}

func TestScanReaderMatchesScan(t *testing.T) {
	doc, want := streamDoc()
	e := engine(t)
	in := hephaestus.Input{Channel: hephaestus.ChannelFile}
	streamed, err := e.ScanReader(context.Background(), bytes.NewReader(doc), in)
	if err != nil {
		t.Fatal(err)
	}
	in.Content = doc
	whole, err := e.Scan(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if len(whole.Findings) != want {
		t.Fatalf("Scan found %d, want %d", len(whole.Findings), want)
	}
	if len(streamed.Findings) != len(whole.Findings) {
		t.Fatalf("ScanReader found %d, Scan found %d", len(streamed.Findings), len(whole.Findings))
	}
	for i := range whole.Findings {
		a, b := whole.Findings[i], streamed.Findings[i]
		if a.Detector != b.Detector || a.Span != b.Span || a.Confidence != b.Confidence {
			t.Fatalf("finding %d: Scan %+v, ScanReader %+v", i, a.Span, b.Span)
		}
		if got := string(doc[b.Span.Start:b.Span.End]); got != "536-22-1874" && got != "4526 0181 5908 3012" {
			t.Fatalf("finding %d points at %q", i, got)
		}
	}
	if streamed.Trace.Bytes != len(doc) {
		t.Errorf("trace bytes %d, want %d", streamed.Trace.Bytes, len(doc))
	}
}

func TestScanReaderGzip(t *testing.T) {
	doc, want := streamDoc()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(doc)
	zw.Close()
	res, err := engine(t).ScanReader(context.Background(), &gz, hephaestus.Input{})
	if err != nil || len(res.Findings) != want {
		t.Fatalf("got %d findings, err %v; want %d", len(res.Findings), err, want)
	}
}

func TestScanReaderStreamLimit(t *testing.T) {
	e := engine(t, hephaestus.WithBudget(hephaestus.Budget{MaxStreamBytes: 3 << 20}))
	endless := io.MultiReader(strings.NewReader("SSN 536-22-1874 "), zeros{})
	res, err := e.ScanReader(context.Background(), endless, hephaestus.Input{})
	if err != nil || !res.Partial || res.Trace.Bytes != 3<<20 || len(res.Findings) != 1 {
		t.Fatalf("partial %v bytes %d findings %d err %v", res.Partial, res.Trace.Bytes, len(res.Findings), err)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

func TestScanReaderDocument(t *testing.T) {
	f, err := os.Open("extract/testdata/letter.pdf")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	res, err := engine(t).ScanReader(context.Background(), f, hephaestus.Input{})
	if err != nil || len(res.Findings) != 3 || res.Findings[0].Location != "page 2" {
		t.Fatalf("got %+v %v", res.Findings, err)
	}
}
