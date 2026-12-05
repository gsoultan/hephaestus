// Package extract turns raw content into the text segments detectors read.
// It handles plain text, gzip, base64 runs embedded in text, zip archives,
// Office Open XML and OpenDocument files, and PDF text. It imports the
// standard library only.
package extract

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// ErrUnsupported is returned for media types this version cannot read.
var ErrUnsupported = errors.New("extract: unsupported media type")

// Encoding says how a segment was derived from the original content.
type Encoding string

// The encodings extract unwraps.
const (
	Plain  Encoding = ""
	Base64 Encoding = "base64"
	Gzip   Encoding = "gzip"
	Zip    Encoding = "zip"    // a file inside a zip archive
	Office Encoding = "office" // text of a Word, Excel, PowerPoint or OpenDocument part
	PDF    Encoding = "pdf"    // text of a PDF page
	OCR    Encoding = "ocr"    // text read from an image
)

// Segment is one piece of text to scan.
type Segment struct {
	// Text is the text detectors read.
	Text []byte
	// Encoding is how Text was obtained from the original content.
	Encoding Encoding
	// Start and End delimit the bytes of the original content this segment
	// came from. For a Plain segment, offset i in Text is offset Start+i in
	// the original. For other encodings a finding anywhere in Text maps to
	// the whole [Start, End) range, since decoded offsets have no exact
	// position in the encoded bytes.
	Start, End int
	// Location names where in a container the text came from, such as
	// "word/document.xml", "page 3" or "data.zip!report.pdf!page 1". It is
	// empty for plain text.
	Location string
}

// Direct reports whether offsets in Text map one to one onto the original.
func (s Segment) Direct() bool { return s.Encoding == Plain }

// Limits bounds the work extraction may do.
type Limits struct {
	// MaxDecoded caps the total bytes produced by decoding (gzip, base64).
	MaxDecoded int
	// OCR, if set, reads the text of an image: a standalone PNG, JPEG, GIF,
	// TIFF, WebP or BMP file, an image inside an Office file or archive, or
	// a JPEG image in a PDF (how scanners store pages). It returns nil when
	// it finds no text. Without it, images are skipped and a standalone
	// image is ErrUnsupported.
	OCR func(image []byte) []byte
	// MaxImages caps OCR calls per extraction. Zero means 20.
	MaxImages int
}

// DefaultLimits are used when a Limits field is zero.
var DefaultLimits = Limits{MaxDecoded: 8 << 20}

// Segments extracts the segments of content. mediaType may be empty, which
// means text.
func Segments(content []byte, mediaType string, lim Limits) ([]Segment, error) {
	if lim.MaxDecoded <= 0 {
		lim.MaxDecoded = DefaultLimits.MaxDecoded
	}
	if lim.MaxImages <= 0 {
		lim.MaxImages = 20
	}
	declared := mediaKind(mediaType)
	image := isImage(content)
	if declared == kindUnsupported && !(image && lim.OCR != nil) {
		return nil, ErrUnsupported
	}
	if image && (declared != kindText || strings.TrimSpace(mediaType) == "") {
		if lim.OCR == nil {
			return nil, ErrUnsupported
		}
		st := &state{budget: lim.MaxDecoded, span: [2]int{0, len(content)}, ocr: lim.OCR, images: lim.MaxImages}
		st.image(content, "image")
		return st.segs, nil
	}
	if declared == kindContainer || isZip(content) || isPDF(content) {
		if declared == kindText && !isZip(content) && !isPDF(content) {
			return nil, ErrUnsupported
		}
		st := &state{budget: lim.MaxDecoded, span: [2]int{0, len(content)}, ocr: lim.OCR, images: lim.MaxImages}
		st.container(content, "", 0)
		return st.segs, nil
	}
	budget := lim.MaxDecoded
	root := Segment{Text: content, Start: 0, End: len(content)}
	if isGzip(content) {
		out, err := gunzip(content, budget)
		if err != nil {
			return nil, err
		}
		budget -= len(out)
		root = Segment{Text: out, Encoding: Gzip, Start: 0, End: len(content)}
	}
	segs := []Segment{root}

	for _, loc := range base64Runs(root.Text) {
		if budget <= 0 {
			break
		}
		run := root.Text[loc[0]:loc[1]]
		dec, ok := decodeBase64(run)
		if !ok {
			continue
		}
		if isGzip(dec) {
			if out, err := gunzip(dec, budget); err == nil {
				dec = out
			}
		}
		if !mostlyText(dec) {
			continue
		}
		budget -= len(dec)
		start, end := loc[0], loc[1]
		if !root.Direct() {
			start, end = root.Start, root.End
		}
		segs = append(segs, Segment{Text: dec, Encoding: Base64, Start: start, End: end})
	}
	return segs, nil
}

type mediaClass int

const (
	kindText mediaClass = iota
	kindContainer
	kindUnsupported
)

func mediaKind(mt string) mediaClass {
	if i := strings.IndexByte(mt, ';'); i >= 0 {
		mt = mt[:i]
	}
	mt = strings.TrimSpace(strings.ToLower(mt))
	switch {
	case mt == "", strings.HasPrefix(mt, "text/"):
		return kindText
	case mt == "application/json", mt == "application/xml", mt == "application/yaml",
		mt == "application/x-yaml", mt == "application/javascript", mt == "application/x-ndjson",
		mt == "application/gzip", mt == "application/x-gzip", mt == "message/rfc822":
		return kindText
	case mt == "application/pdf", mt == "application/zip", mt == "application/x-zip-compressed",
		strings.HasPrefix(mt, "application/vnd.openxmlformats-officedocument."),
		strings.HasPrefix(mt, "application/vnd.oasis.opendocument."),
		mt == "application/epub+zip", mt == "application/java-archive":
		return kindContainer
	}
	return kindUnsupported
}

func isGzip(b []byte) bool { return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b }

func gunzip(b []byte, limit int) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(io.LimitReader(zr, int64(limit)))
}

func decodeBase64(run []byte) ([]byte, bool) {
	s := string(run)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if out, err := enc.DecodeString(s); err == nil && len(out) >= 16 {
			return out, true
		}
	}
	return nil, false
}

// mostlyText reports whether at least 90% of b is printable UTF-8 or
// whitespace, so that random binary that happens to be valid base64 is not
// scanned as text.
func mostlyText(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	bad := 0
	for _, c := range b {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			bad++
		}
	}
	return bad*10 <= len(b)
}

// base64Runs returns the runs of at least 24 base64 characters (standard or
// URL alphabet) with up to two trailing '=' signs.
func base64Runs(text []byte) [][2]int {
	var out [][2]int
	n := len(text)
	for i := 0; i < n; {
		if !isB64(text[i]) {
			i++
			continue
		}
		s := i
		for i < n && isB64(text[i]) {
			i++
		}
		e := i
		for k := 0; k < 2 && e < n && text[e] == '='; k++ {
			e++
		}
		if i-s >= 24 {
			out = append(out, [2]int{s, e})
		}
		i = e
	}
	return out
}

func isB64(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '_' || c == '-'
}
