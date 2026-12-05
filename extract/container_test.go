package extract

import (
	"os"
	"strings"
	"testing"
)

// The fixtures in testdata were made with python-docx, openpyxl,
// python-pptx, reportlab and LibreOffice, so they have the structure real
// tools produce. They contain only made-up values.
const (
	fixSSN   = "536-22-1874"
	fixCard  = "4526 0181 5908 3012"
	fixEmail = "dana.reed@acme-corp.io"
)

func extractFile(t *testing.T, name, mediaType string) []Segment {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	segs, err := Segments(data, mediaType, Limits{})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	for _, s := range segs {
		if s.Start != 0 || s.End != len(data) || s.Direct() {
			t.Errorf("%s: segment %q should map to the whole file, got [%d,%d) %q", name, s.Location, s.Start, s.End, s.Encoding)
		}
	}
	return segs
}

func textOf(segs []Segment) string {
	var b strings.Builder
	for _, s := range segs {
		b.WriteString("[" + s.Location + "]\n")
		b.Write(s.Text)
		b.WriteString("\n")
	}
	return b.String()
}

func TestContainers(t *testing.T) {
	cases := []struct {
		file, mediaType string
		want            []string
		where           string // a Location that must appear
	}{
		{"refund.docx", "", []string{"Customer SSN " + fixSSN + " asked for a refund.", fixEmail, "Footer: card " + fixCard, "Dana Reed"}, "word/document.xml"},
		{"refund.odt", "application/vnd.oasis.opendocument.text", []string{"Customer SSN " + fixSSN, fixEmail}, "content.xml"},
		{"customers.xlsx", "", []string{fixSSN, "4526018159083012", "email " + fixEmail}, "xl/worksheets/sheet1.xml"},
		{"deck.pptx", "", []string{"Escalation: SSN " + fixSSN, "Speaker note: card " + fixCard}, "ppt/slides/slide1.xml"},
		{"letter.pdf", "application/pdf", []string{"Customer SSN " + fixSSN + " and card " + fixCard, "Contact: " + fixEmail}, "page 2"},
		{"refund-libreoffice.pdf", "", []string{"Customer SSN " + fixSSN + " asked for a refund.", "Footer: card " + fixCard, fixEmail}, "page 1"},
		{"bundle.zip", "application/zip", []string{"call about SSN " + fixSSN, "Customer SSN " + fixSSN}, "docs/refund.docx!word/document.xml"},
	}
	for _, c := range cases {
		segs := extractFile(t, c.file, c.mediaType)
		got := textOf(segs)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: missing %q in:\n%s", c.file, w, got)
			}
		}
		if !strings.Contains(got, "["+c.where+"]") {
			t.Errorf("%s: no segment at %q in:\n%s", c.file, c.where, got)
		}
	}
}

func TestPDFPagesAreSeparate(t *testing.T) {
	segs := extractFile(t, "letter.pdf", "")
	if len(segs) != 2 || strings.Contains(string(segs[0].Text), fixSSN) {
		t.Errorf("want 2 pages with the SSN on page 2:\n%s", textOf(segs))
	}
}

func TestZipBudget(t *testing.T) {
	data, _ := os.ReadFile("testdata/bundle.zip")
	segs, err := Segments(data, "", Limits{MaxDecoded: 64})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range segs {
		n += len(s.Text)
	}
	if n > 64 {
		t.Errorf("extracted %d bytes with a 64-byte budget", n)
	}
}

func TestTextMentioningPDFIsText(t *testing.T) {
	segs, err := Segments([]byte("the file starts with %PDF-1.7 and then"), "", Limits{})
	if err != nil || len(segs) != 1 || !segs[0].Direct() {
		t.Errorf("got %+v %v", segs, err)
	}
}

func TestOCRHook(t *testing.T) {
	for _, c := range []struct{ file, where string }{
		{"scan.png", "image"},
		{"screenshot.docx", "word/media/image1.png"},
		{"scanned.pdf", "page 1 image"},
	} {
		data, err := os.ReadFile("testdata/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		var got []byte
		ocr := func(img []byte) []byte {
			got = img
			return []byte("Customer SSN " + fixSSN)
		}
		segs, err := Segments(data, "", Limits{OCR: ocr})
		if err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		if !isImage(got) {
			t.Errorf("%s: OCR got %d bytes that are not an image", c.file, len(got))
		}
		if txt := textOf(segs); !strings.Contains(txt, "["+c.where+"]\nCustomer SSN") {
			t.Errorf("%s: segments:\n%s", c.file, txt)
		}
	}
	// Without OCR, images are skipped, and a bare image is unsupported.
	data, _ := os.ReadFile("testdata/scan.png")
	if _, err := Segments(data, "image/png", Limits{}); err != ErrUnsupported {
		t.Errorf("bare image without OCR: %v", err)
	}
	calls := 0
	big, _ := os.ReadFile("testdata/screenshot.docx")
	Segments(big, "", Limits{OCR: func([]byte) []byte { calls++; return nil }, MaxImages: 1})
	Segments(data, "", Limits{OCR: func([]byte) []byte { calls++; return nil }, MaxImages: 1})
	if calls != 2 {
		t.Errorf("calls %d", calls)
	}
}
