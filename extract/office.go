package extract

import (
	"archive/zip"
	"bytes"
	"html"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Limits for archives. They stop zip bombs and pathological archives; the
// decoded-byte budget in Limits applies on top.
const (
	maxZipMembers = 10000
	maxDepth      = 3
)

// state is shared by one extraction, so that nested containers draw from
// one budget.
type state struct {
	budget int
	segs   []Segment
	span   [2]int // the bytes of the original content all segments map to
	ocr    func([]byte) []byte
	images int // OCR calls left
}

// image runs OCR on an image, if configured and within budget.
func (st *state) image(data []byte, loc string) {
	if st.ocr == nil || st.images <= 0 || st.budget <= 0 {
		return
	}
	st.images--
	text := st.ocr(data)
	if len(text) > st.budget {
		text = text[:st.budget]
	}
	st.budget -= len(text)
	st.add(text, OCR, loc)
}

// isImage recognises the image formats OCR engines read.
func isImage(b []byte) bool {
	switch {
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")),
		bytes.HasPrefix(b, []byte("\xff\xd8\xff")),
		bytes.HasPrefix(b, []byte("GIF87a")), bytes.HasPrefix(b, []byte("GIF89a")),
		bytes.HasPrefix(b, []byte("II*\x00")), bytes.HasPrefix(b, []byte("MM\x00*")),
		bytes.HasPrefix(b, []byte("BM")) && len(b) > 26,
		len(b) > 12 && bytes.Equal(b[:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP")):
		return true
	}
	return false
}

func (st *state) add(text []byte, enc Encoding, loc string) {
	if len(text) == 0 {
		return
	}
	st.segs = append(st.segs, Segment{Text: text, Encoding: enc, Start: st.span[0], End: st.span[1], Location: loc})
}

// container extracts text from a zip, Office or PDF file into st.
func (st *state) container(data []byte, loc string, depth int) {
	if depth > maxDepth || st.budget <= 0 {
		return
	}
	switch {
	case isZip(data):
		st.zip(data, loc, depth)
	case isPDF(data):
		var onImage func(int, []byte)
		if st.ocr != nil {
			onImage = func(page int, jpeg []byte) { st.image(jpeg, join(loc, "page "+strconv.Itoa(page+1)+" image")) }
		}
		for i, page := range pdfPages(data, &st.budget, onImage) {
			st.add(page, PDF, join(loc, "page "+strconv.Itoa(i+1)))
		}
	case isGzip(data):
		if out, err := gunzip(data, st.budget); err == nil {
			st.budget -= len(out)
			st.member(out, loc, depth+1)
		}
	}
}

func join(outer, inner string) string {
	if outer == "" {
		return inner
	}
	return outer + "!" + inner
}

// member handles one extracted file: a nested container or text.
func (st *state) member(data []byte, loc string, depth int) {
	if isImage(data) {
		st.image(data, loc)
		return
	}
	if isZip(data) || isPDF(data) || isGzip(data) {
		st.container(data, loc, depth)
		return
	}
	if mostlyText(data) {
		st.add(data, Zip, loc)
	}
}

func (st *state) zip(data []byte, loc string, depth int) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return
	}
	files := zr.File
	if len(files) > maxZipMembers {
		files = files[:maxZipMembers]
	}
	// Office packages read in a stable, human order: body, then the rest.
	files = slices.Clone(files)
	slices.SortStableFunc(files, func(a, b *zip.File) int { return strings.Compare(naturalKey(a.Name), naturalKey(b.Name)) })
	for _, f := range files {
		if st.budget <= 0 {
			return
		}
		if f.FileInfo().IsDir() || f.UncompressedSize64 == 0 {
			continue
		}
		kind := officeKind(f.Name)
		if kind == skipMember && !(st.ocr != nil && isMediaName(f.Name)) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(rc, int64(st.budget)))
		rc.Close()
		if err != nil && len(raw) == 0 {
			continue
		}
		st.budget -= len(raw)
		where := join(loc, f.Name)
		switch kind {
		case officeXML:
			st.add(xmlText(raw), Office, where)
		case sheetXML:
			st.add(sheetText(raw), Office, where)
		default:
			st.member(raw, where, depth+1)
		}
	}
}

// isMediaName reports whether a zip member is an embedded picture in an
// Office or OpenDocument file.
func isMediaName(name string) bool {
	return strings.HasPrefix(name, "word/media/") || strings.HasPrefix(name, "xl/media/") ||
		strings.HasPrefix(name, "ppt/media/") || strings.HasPrefix(name, "Pictures/")
}

// naturalKey sorts "slide10.xml" after "slide9.xml".
func naturalKey(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); {
		if name[i] >= '0' && name[i] <= '9' {
			j := i
			for j < len(name) && name[j] >= '0' && name[j] <= '9' {
				j++
			}
			b.WriteString(strings.Repeat("0", max(0, 8-(j-i))))
			b.WriteString(name[i:j])
			i = j
			continue
		}
		b.WriteByte(name[i])
		i++
	}
	return b.String()
}

type memberKind int

const (
	plainMember memberKind = iota
	officeXML
	sheetXML
	skipMember
)

// officeKind decides how to read a zip member. Office and OpenDocument
// parts that hold text are read as XML; their styles, themes and layout
// parts are skipped; anything else is treated as a file in an archive.
func officeKind(name string) memberKind {
	dir, base := path.Split(name)
	switch {
	case strings.HasPrefix(name, "xl/worksheets/") && strings.HasSuffix(name, ".xml"):
		return sheetXML
	case name == "xl/sharedStrings.xml", name == "xl/comments1.xml" || strings.HasPrefix(name, "xl/comments"),
		name == "word/document.xml", name == "word/footnotes.xml", name == "word/endnotes.xml", name == "word/comments.xml",
		strings.HasPrefix(name, "word/header") || strings.HasPrefix(name, "word/footer"),
		strings.HasPrefix(name, "ppt/slides/slide") || strings.HasPrefix(name, "ppt/notesSlides/") || strings.HasPrefix(name, "ppt/comments/"),
		name == "docProps/core.xml", name == "content.xml", name == "meta.xml":
		if strings.HasSuffix(name, ".xml") {
			return officeXML
		}
	case strings.HasPrefix(dir, "word/") || strings.HasPrefix(dir, "xl/") || strings.HasPrefix(dir, "ppt/") ||
		strings.HasPrefix(dir, "docProps/") || strings.HasPrefix(dir, "_rels/") || strings.HasPrefix(dir, "customXml/") ||
		strings.HasPrefix(dir, "META-INF/") || strings.HasPrefix(dir, "Configurations2/") || strings.HasPrefix(dir, "Thumbnails/"),
		base == "[Content_Types].xml", base == "styles.xml", base == "settings.xml", base == "manifest.rdf", base == "mimetype":
		return skipMember
	}
	return plainMember
}

// xmlText returns the character data of an XML document, with a newline
// for each paragraph, row and line break and a tab for each table cell.
func xmlText(x []byte) []byte {
	out := make([]byte, 0, len(x)/3)
	for i := 0; i < len(x); {
		if x[i] != '<' {
			j := bytes.IndexByte(x[i:], '<')
			if j < 0 {
				j = len(x) - i
			}
			out = appendUnescaped(out, x[i:i+j])
			i += j
			continue
		}
		j := bytes.IndexByte(x[i:], '>')
		if j < 0 {
			break
		}
		tag := x[i+1 : i+j]
		i += j + 1
		if sep := tagBreak(tag); sep != 0 && len(out) > 0 && out[len(out)-1] != '\n' {
			out = append(out, sep)
		}
	}
	return bytes.TrimSpace(out)
}

// tagBreak returns the separator a tag stands for, or 0.
func tagBreak(tag []byte) byte {
	closing := len(tag) > 0 && tag[0] == '/'
	name := bytes.TrimLeft(tag, "/")
	if k := bytes.IndexAny(name, " \t\r\n/"); k >= 0 {
		name = name[:k]
	}
	if k := bytes.IndexByte(name, ':'); k >= 0 {
		name = name[k+1:]
	}
	switch string(name) {
	case "p", "br", "cr", "si", "row", "tr", "h", "line-break", "creator", "lastModifiedBy", "title", "subject", "description", "keywords", "created", "modified", "lastPrinted", "revision", "category":
		if closing || string(name) == "br" || string(name) == "cr" || string(name) == "line-break" {
			return '\n'
		}
	case "tab", "tc", "c", "table-cell":
		return '\t'
	case "s", "space":
		return ' '
	}
	return 0
}

func appendUnescaped(out, s []byte) []byte {
	if bytes.IndexByte(s, '&') < 0 {
		return append(out, s...)
	}
	return append(out, html.UnescapeString(string(s))...)
}

// sheetText reads an Excel worksheet: inline strings and numbers, one row
// per line. Cells that point into the shared string table are skipped,
// since that table is extracted on its own. Large numbers stored in
// scientific notation, such as card numbers typed into a cell, are written
// back out as integers.
func sheetText(x []byte) []byte {
	var out []byte
	for i := 0; i < len(x); {
		j := bytes.Index(x[i:], []byte("<c"))
		if j < 0 {
			break
		}
		i += j
		end := bytes.IndexByte(x[i:], '>')
		if end < 0 {
			break
		}
		tag := x[i : i+end]
		if len(tag) > 2 && tag[2] != ' ' && tag[2] != '>' && tag[2] != '/' { // <col>, <cols>
			i += 2
			continue
		}
		selfClosing := bytes.HasSuffix(tag, []byte("/"))
		i += end + 1
		if selfClosing {
			continue
		}
		close := bytes.Index(x[i:], []byte("</c>"))
		if close < 0 {
			break
		}
		body := x[i : i+close]
		i += close + 4
		typ := attr(tag, "t")
		switch typ {
		case "s":
			continue
		case "inlineStr":
			out = append(out, xmlText(body)...)
		default:
			v := between(body, "<v>", "</v>")
			if typ == "" || typ == "n" {
				v = plainNumber(v)
			}
			out = appendUnescaped(out, v)
		}
		out = append(out, '\t')
		if k := bytes.Index(x[i:], []byte("</row>")); k >= 0 {
			if n := bytes.Index(x[i:], []byte("<c")); n < 0 || k < n {
				out = append(out[:len(out)-1], '\n')
			}
		}
	}
	return bytes.TrimSpace(out)
}

func attr(tag []byte, name string) string {
	key := []byte(" " + name + `="`)
	k := bytes.Index(tag, key)
	if k < 0 {
		return ""
	}
	rest := tag[k+len(key):]
	e := bytes.IndexByte(rest, '"')
	if e < 0 {
		return ""
	}
	return string(rest[:e])
}

func between(b []byte, open, close string) []byte {
	s := bytes.Index(b, []byte(open))
	if s < 0 {
		return nil
	}
	b = b[s+len(open):]
	e := bytes.Index(b, []byte(close))
	if e < 0 {
		return nil
	}
	return b[:e]
}

// plainNumber turns "4.526018159083012E+15" into "4526018159083012" when
// the value is a whole number. Other values are returned unchanged.
func plainNumber(v []byte) []byte {
	if bytes.IndexAny(v, "eE") < 0 {
		return v
	}
	f, err := strconv.ParseFloat(string(v), 64)
	if err != nil || f != float64(int64(f)) || f > 1e19 || f < -1e19 {
		return v
	}
	return strconv.AppendInt(nil, int64(f), 10)
}

func isZip(b []byte) bool { return len(b) >= 4 && b[0] == 'P' && b[1] == 'K' && b[2] == 3 && b[3] == 4 }
func isPDF(b []byte) bool {
	return bytes.HasPrefix(bytes.TrimLeft(b[:min(len(b), 64)], "\x00\t\r\n \xef\xbb\xbf"), []byte("%PDF-"))
}
