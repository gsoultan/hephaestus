package extract

import (
	"bytes"
	"compress/zlib"
	"encoding/ascii85"
	"encoding/hex"
	"io"
	"regexp"
	"slices"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// This file is a small PDF text extractor. It reads the objects in a file
// (including compressed object streams), walks the page tree, and runs each
// page's content stream through a text-only interpreter. Fonts with a
// ToUnicode map are decoded through it; other strings are read as Latin-1,
// which is right for the standard fonts most generated PDFs use. It does
// not render, so text drawn as images (scans) needs OCR, and the reading
// order is the order of drawing operators, which is usually but not always
// the reading order.
//
// Every limit is enforced: object counts, nesting, decoded bytes. Malformed
// input gives less text, never a panic or a hang; the fuzz test checks it.

const (
	maxPDFObjects = 200000
	maxPDFNesting = 64
	maxFormDepth  = 4
)

type pdfKind uint8

const (
	pNull pdfKind = iota
	pBool
	pNum
	pStr
	pName
	pArr
	pDict
	pRef
	pStream
	pOp // content-stream operator or unknown keyword
)

// pobj is one PDF value. Only the fields its kind needs are set.
type pobj struct {
	kind pdfKind
	num  float64
	str  []byte // string bytes, name, or operator
	arr  []pobj
	dict map[string]pobj
	ref  int
	data []byte // raw stream bytes, for streams (dict holds the stream dictionary)
}

type pdfFile struct {
	objs    map[int]pobj
	budget  *int
	onImage func(page int, jpeg []byte) // nil unless OCR is configured
	page    int
}

var objHeader = regexp.MustCompile(`(\d+)\s+(\d+)\s+obj\b`)

func pdfPages(data []byte, budget *int, onImage func(int, []byte)) [][]byte {
	f := &pdfFile{objs: map[int]pobj{}, budget: budget, onImage: onImage}
	f.readObjects(data)
	f.expandObjectStreams()
	var pages [][]byte
	for i, pg := range f.pageList() {
		f.page = i
		res := f.inherited(pg, "Resources")
		var text []byte
		for _, c := range f.contents(pg) {
			text = f.runContent(text, c, res, 0)
		}
		pages = append(pages, bytes.TrimSpace(text))
	}
	return pages
}

func (f *pdfFile) readObjects(data []byte) {
	locs := objHeader.FindAllSubmatchIndex(data, maxPDFObjects)
	for _, l := range locs {
		n, err := strconv.Atoi(string(data[l[2]:l[3]]))
		if err != nil {
			continue
		}
		p := &pdfParser{b: data, i: l[1]}
		o, ok := p.object(0)
		if !ok {
			continue
		}
		if o.kind == pDict {
			p.skipSpace()
			if bytes.HasPrefix(data[p.i:], []byte("stream")) {
				o = pobj{kind: pStream, dict: o.dict, data: p.streamData(o.dict, f)}
			}
		}
		f.objs[n] = o // later definitions (incremental updates) win
	}
}

// streamData returns the raw bytes after the "stream" keyword at p.i.
func (p *pdfParser) streamData(d map[string]pobj, f *pdfFile) []byte {
	i := p.i + len("stream")
	if i < len(p.b) && p.b[i] == '\r' {
		i++
	}
	if i < len(p.b) && p.b[i] == '\n' {
		i++
	}
	if l, ok := d["Length"]; ok && l.kind == pNum {
		if n := int(l.num); n >= 0 && i+n <= len(p.b) && bytes.HasPrefix(bytes.TrimLeft(p.b[i+n:], "\r\n \t"), []byte("endstream")) {
			return p.b[i : i+n]
		}
	}
	e := bytes.Index(p.b[i:], []byte("endstream"))
	if e < 0 {
		return nil
	}
	return bytes.TrimRight(p.b[i:i+e], "\r\n")
}

func (f *pdfFile) resolve(o pobj) pobj {
	for range 8 {
		if o.kind != pRef {
			return o
		}
		o = f.objs[o.ref]
	}
	return pobj{}
}

func (f *pdfFile) get(d map[string]pobj, key string) pobj {
	if d == nil {
		return pobj{}
	}
	return f.resolve(d[key])
}

func (f *pdfFile) expandObjectStreams() {
	nums := make([]int, 0)
	for n, o := range f.objs {
		if o.kind == pStream && string(o.dict["Type"].str) == "ObjStm" {
			nums = append(nums, n)
		}
	}
	slices.Sort(nums)
	for _, n := range nums {
		o := f.objs[n]
		data := f.decode(o)
		count := int(f.get(o.dict, "N").num)
		first := int(f.get(o.dict, "First").num)
		if data == nil || count <= 0 || first <= 0 || first > len(data) || count > maxPDFObjects {
			continue
		}
		hp := &pdfParser{b: data[:first]}
		for range count {
			a, ok1 := hp.object(0)
			b, ok2 := hp.object(0)
			if !ok1 || !ok2 || a.kind != pNum || b.kind != pNum {
				break
			}
			num, off := int(a.num), first+int(b.num)
			if off < first || off >= len(data) {
				continue
			}
			if _, exists := f.objs[num]; exists {
				continue
			}
			p := &pdfParser{b: data, i: off}
			if v, ok := p.object(0); ok {
				f.objs[num] = v
			}
		}
	}
}

// decode applies a stream's filters. It returns nil for filters it does not
// support (images: DCT, JPX, CCITT, JBIG2) or when the budget is spent.
func (f *pdfFile) decode(o pobj) []byte {
	data, _ := f.decodeUntil(o, "")
	return data
}

// jpeg returns the JPEG file inside an image stream whose last filter is
// DCTDecode, undoing any filters before it.
func (f *pdfFile) jpeg(o pobj) []byte {
	data, stopped := f.decodeUntil(o, "DCTDecode")
	if !stopped {
		return nil
	}
	return data
}

// decodeUntil applies filters until it reaches one named stop, reporting
// whether it did.
func (f *pdfFile) decodeUntil(o pobj, stop string) ([]byte, bool) {
	if o.kind != pStream || *f.budget <= 0 {
		return nil, false
	}
	var filters []pobj
	switch fl := f.get(o.dict, "Filter"); fl.kind {
	case pName:
		filters = []pobj{fl}
	case pArr:
		filters = fl.arr
	}
	parms := f.get(o.dict, "DecodeParms")
	data := o.data
	for i, fl := range filters {
		fl = f.resolve(fl)
		var err error
		if stop != "" && (string(fl.str) == stop || stop == "DCTDecode" && string(fl.str) == "DCT") {
			return data, true
		}
		switch string(fl.str) {
		case "FlateDecode", "Fl":
			data, err = inflate(data, *f.budget)
			p := parms
			if p.kind == pArr && i < len(p.arr) {
				p = f.resolve(p.arr[i])
			}
			if err == nil && p.kind == pDict {
				data = unpredict(data, int(f.get(p.dict, "Predictor").num), int(f.get(p.dict, "Columns").num))
			}
		case "ASCIIHexDecode", "AHx":
			data = hexDecode(data)
		case "ASCII85Decode", "A85":
			data, err = a85(data)
		default:
			return nil, false
		}
		if err != nil && len(data) == 0 {
			return nil, false
		}
	}
	*f.budget -= len(data)
	return data, false
}

func inflate(b []byte, limit int) ([]byte, error) {
	zr, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, int64(limit)))
	if err == io.ErrUnexpectedEOF {
		err = nil // many PDFs have truncated flate data; keep what decoded
	}
	return out, err
}

// unpredict undoes PNG predictors (used by xref and object streams).
func unpredict(b []byte, predictor, columns int) []byte {
	if predictor < 10 || columns <= 0 {
		return b
	}
	row := columns + 1
	out := make([]byte, 0, len(b))
	prev := make([]byte, columns)
	for i := 0; i+row <= len(b); i += row {
		typ, cur := b[i], slices.Clone(b[i+1:i+row])
		for j := range cur {
			var left, up byte
			if j > 0 {
				left = cur[j-1]
			}
			up = prev[j]
			switch typ {
			case 1:
				cur[j] += left
			case 2:
				cur[j] += up
			case 3:
				cur[j] += byte((int(left) + int(up)) / 2)
			case 4:
				var ul byte
				if j > 0 {
					ul = prev[j-1]
				}
				cur[j] += paeth(left, up, ul)
			}
		}
		out = append(out, cur...)
		prev = cur
	}
	return out
}

func paeth(a, b, c byte) byte {
	p := int(a) + int(b) - int(c)
	pa, pb, pc := abs(p-int(a)), abs(p-int(b)), abs(p-int(c))
	switch {
	case pa <= pb && pa <= pc:
		return a
	case pb <= pc:
		return b
	}
	return c
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func hexDecode(b []byte) []byte {
	clean := make([]byte, 0, len(b))
	for _, c := range b {
		if c == '>' {
			break
		}
		if isHex(c) {
			clean = append(clean, c)
		}
	}
	if len(clean)%2 == 1 {
		clean = append(clean, '0')
	}
	out := make([]byte, len(clean)/2)
	hex.Decode(out, clean)
	return out
}

func a85(b []byte) ([]byte, error) {
	b = bytes.TrimPrefix(bytes.TrimSpace(b), []byte("<~"))
	if e := bytes.Index(b, []byte("~>")); e >= 0 {
		b = b[:e]
	}
	out := make([]byte, len(b))
	n, _, err := ascii85.Decode(out, b, true)
	return out[:n], err
}

// pageList walks the page tree from the catalog, or falls back to every
// Page object in object-number order.
func (f *pdfFile) pageList() []map[string]pobj {
	var pages []map[string]pobj
	seen := map[int]bool{}
	var walk func(o pobj, depth int)
	walk = func(o pobj, depth int) {
		if depth > maxPDFNesting || len(pages) > maxPDFObjects {
			return
		}
		if o.kind == pRef {
			if seen[o.ref] {
				return
			}
			seen[o.ref] = true
		}
		o = f.resolve(o)
		if o.kind != pDict && o.kind != pStream {
			return
		}
		switch string(f.get(o.dict, "Type").str) {
		case "Pages":
			for _, k := range f.get(o.dict, "Kids").arr {
				walk(k, depth+1)
			}
		case "Page":
			pages = append(pages, o.dict)
		}
	}
	for _, n := range sortedKeys(f.objs) {
		o := f.objs[n]
		if o.kind == pDict && string(o.dict["Type"].str) == "Catalog" {
			walk(o.dict["Pages"], 0)
			if len(pages) > 0 {
				return pages
			}
		}
	}
	for _, n := range sortedKeys(f.objs) {
		if o := f.objs[n]; o.kind == pDict && string(o.dict["Type"].str) == "Page" {
			pages = append(pages, o.dict)
		}
	}
	return pages
}

func sortedKeys(m map[int]pobj) []int {
	ks := make([]int, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

// inherited looks a key up on a page, then on its ancestors.
func (f *pdfFile) inherited(d map[string]pobj, key string) map[string]pobj {
	for range maxPDFNesting {
		if d == nil {
			return nil
		}
		if v := f.get(d, key); v.kind == pDict {
			return v.dict
		}
		d = f.get(d, "Parent").dict
	}
	return nil
}

func (f *pdfFile) contents(page map[string]pobj) [][]byte {
	c := f.get(page, "Contents")
	var parts []pobj
	switch c.kind {
	case pStream:
		parts = []pobj{c}
	case pArr:
		for _, x := range c.arr {
			parts = append(parts, f.resolve(x))
		}
	}
	var out [][]byte
	for _, p := range parts {
		if d := f.decode(p); d != nil {
			out = append(out, d)
		}
	}
	return out
}

// font is what the interpreter needs to decode a font's strings.
type font struct {
	cmap  map[uint32][]rune
	width int // code width in bytes: 1 or 2
}

func (f *pdfFile) fonts(res map[string]pobj) map[string]*font {
	out := map[string]*font{}
	for name, ref := range f.get(res, "Font").dict {
		fd := f.resolve(ref)
		if fd.kind != pDict {
			continue
		}
		fn := &font{width: 1}
		if string(f.get(fd.dict, "Subtype").str) == "Type0" {
			fn.width = 2
		}
		if tu := f.get(fd.dict, "ToUnicode"); tu.kind == pStream {
			if data := f.decode(tu); data != nil {
				fn.cmap, fn.width = parseCMap(data, fn.width)
			}
		}
		out[name] = fn
	}
	return out
}

// parseCMap reads the bfchar and bfrange sections of a ToUnicode CMap.
func parseCMap(data []byte, width int) (map[uint32][]rune, int) {
	m := map[uint32][]rune{}
	p := &pdfParser{b: data}
	var stack []pobj
	for len(m) < 1<<16 {
		o, ok := p.object(0)
		if !ok {
			break
		}
		if o.kind != pOp {
			stack = append(stack, o)
			if len(stack) > 4096 {
				stack = stack[len(stack)-4096:]
			}
			continue
		}
		switch string(o.str) {
		case "begincodespacerange":
			stack = stack[:0]
		case "endcodespacerange":
			if len(stack) >= 1 && stack[0].kind == pStr {
				width = max(1, min(4, len(stack[0].str)))
			}
			stack = stack[:0]
		case "endbfchar":
			for i := 0; i+1 < len(stack); i += 2 {
				if stack[i].kind == pStr && stack[i+1].kind == pStr {
					m[code(stack[i].str)] = utf16be(stack[i+1].str)
				}
			}
			stack = stack[:0]
		case "endbfrange":
			for i := 0; i+2 < len(stack); i += 3 {
				lo, hi, dst := stack[i], stack[i+1], stack[i+2]
				if lo.kind != pStr || hi.kind != pStr {
					continue
				}
				a, b := code(lo.str), code(hi.str)
				if b < a || b-a > 0xffff {
					continue
				}
				for c := a; c <= b; c++ {
					switch dst.kind {
					case pStr:
						r := utf16be(dst.str)
						if len(r) > 0 {
							r = slices.Clone(r)
							r[len(r)-1] += rune(c - a)
						}
						m[c] = r
					case pArr:
						if k := int(c - a); k < len(dst.arr) && dst.arr[k].kind == pStr {
							m[c] = utf16be(dst.arr[k].str)
						}
					}
				}
			}
			stack = stack[:0]
		default:
			stack = stack[:0]
		}
	}
	return m, width
}

func code(b []byte) uint32 {
	var c uint32
	for _, x := range b[:min(len(b), 4)] {
		c = c<<8 | uint32(x)
	}
	return c
}

func utf16be(b []byte) []rune {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
	}
	return utf16.Decode(u)
}

func (fn *font) appendText(out, s []byte) []byte {
	if fn == nil || fn.cmap == nil {
		if fn != nil && fn.width == 2 {
			return out // CID font without a ToUnicode map: codes are glyph IDs
		}
		for _, c := range s {
			out = utf8.AppendRune(out, rune(c)) // Latin-1
		}
		return out
	}
	for i := 0; i+fn.width <= len(s); i += fn.width {
		if r, ok := fn.cmap[code(s[i:i+fn.width])]; ok {
			for _, x := range r {
				out = utf8.AppendRune(out, x)
			}
		}
	}
	return out
}

// runContent interprets a content stream for text. Positioning operators
// become spaces or newlines so that words and lines stay apart.
func (f *pdfFile) runContent(out, content []byte, res map[string]pobj, depth int) []byte {
	fonts := f.fonts(res)
	var cur *font
	var stack []pobj
	lastY, haveY := 0.0, false
	sep := func(c byte) {
		if len(out) > 0 && out[len(out)-1] != '\n' && out[len(out)-1] != c {
			out = append(out, c)
		}
	}
	p := &pdfParser{b: content}
	for {
		o, ok := p.object(0)
		if !ok {
			break
		}
		if o.kind != pOp {
			stack = append(stack, o)
			if len(stack) > 1024 {
				stack = stack[len(stack)-1024:]
			}
			continue
		}
		op := string(o.str)
		arg := func(i int) pobj { // i-th operand from the end, 1-based
			if i <= len(stack) {
				return stack[len(stack)-i]
			}
			return pobj{}
		}
		switch op {
		case "Tf":
			cur = fonts[string(arg(2).str)]
		case "Tj":
			out = cur.appendText(out, arg(1).str)
		case "'":
			sep('\n')
			out = cur.appendText(out, arg(1).str)
		case "\"":
			sep('\n')
			out = cur.appendText(out, arg(1).str)
		case "TJ":
			for _, e := range arg(1).arr {
				switch e.kind {
				case pStr:
					out = cur.appendText(out, e.str)
				case pNum:
					if e.num < -180 {
						sep(' ')
					}
				}
			}
		case "Td", "TD":
			if arg(1).num != 0 {
				sep('\n')
			} else {
				sep(' ')
			}
		case "T*":
			sep('\n')
		case "Tm":
			y := arg(1).num
			if haveY && y != lastY {
				sep('\n')
			} else {
				sep(' ')
			}
			lastY, haveY = y, true
		case "ET":
			sep(' ')
		case "BI":
			p.skipInlineImage()
		case "Do":
			if depth < maxFormDepth {
				xo := f.get(f.get(res, "XObject").dict, string(arg(1).str))
				if xo.kind == pStream && string(f.get(xo.dict, "Subtype").str) == "Image" && f.onImage != nil {
					// Scanned pages are JPEG images: DCTDecode streams are
					// JPEG files as they are.
					if jpeg := f.jpeg(xo); jpeg != nil {
						f.onImage(f.page, jpeg)
					}
				}
				if xo.kind == pStream && string(f.get(xo.dict, "Subtype").str) == "Form" {
					fres := f.get(xo.dict, "Resources").dict
					if fres == nil {
						fres = res
					}
					if data := f.decode(xo); data != nil {
						sep('\n')
						out = f.runContent(out, data, fres, depth+1)
					}
				}
			}
		}
		stack = stack[:0]
	}
	return out
}

// pdfParser reads PDF objects and content-stream tokens.
type pdfParser struct {
	b []byte
	i int
}

func isPDFSpace(c byte) bool {
	return c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '\f' || c == 0
}

func isDelim(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func (p *pdfParser) skipSpace() {
	for p.i < len(p.b) {
		c := p.b[p.i]
		if isPDFSpace(c) {
			p.i++
			continue
		}
		if c == '%' {
			for p.i < len(p.b) && p.b[p.i] != '\n' && p.b[p.i] != '\r' {
				p.i++
			}
			continue
		}
		return
	}
}

// object reads one value. Keywords other than true, false, null and the
// structural ones come back as pOp, which content streams need.
func (p *pdfParser) object(depth int) (pobj, bool) {
	if depth > maxPDFNesting {
		return pobj{}, false
	}
	p.skipSpace()
	if p.i >= len(p.b) {
		return pobj{}, false
	}
	switch c := p.b[p.i]; {
	case c == '/':
		p.i++
		s := p.i
		for p.i < len(p.b) && !isPDFSpace(p.b[p.i]) && !isDelim(p.b[p.i]) {
			p.i++
		}
		return pobj{kind: pName, str: unhashName(p.b[s:p.i])}, true
	case c == '(':
		return pobj{kind: pStr, str: p.literal()}, true
	case c == '<' && p.i+1 < len(p.b) && p.b[p.i+1] == '<':
		p.i += 2
		d := map[string]pobj{}
		for {
			p.skipSpace()
			if p.i >= len(p.b) {
				return pobj{kind: pDict, dict: d}, true
			}
			if p.b[p.i] == '>' {
				p.i = min(len(p.b), p.i+2)
				return pobj{kind: pDict, dict: d}, true
			}
			k, ok := p.object(depth + 1)
			if !ok {
				return pobj{kind: pDict, dict: d}, true
			}
			if k.kind != pName {
				continue
			}
			v, ok := p.object(depth + 1)
			if !ok {
				return pobj{kind: pDict, dict: d}, true
			}
			d[string(k.str)] = v
		}
	case c == '<':
		p.i++
		s := p.i
		for p.i < len(p.b) && p.b[p.i] != '>' {
			p.i++
		}
		h := hexDecode(p.b[s:min(p.i, len(p.b))])
		p.i = min(len(p.b), p.i+1)
		return pobj{kind: pStr, str: h}, true
	case c == '[':
		p.i++
		var arr []pobj
		for {
			p.skipSpace()
			if p.i >= len(p.b) {
				return pobj{kind: pArr, arr: arr}, true
			}
			if p.b[p.i] == ']' {
				p.i++
				return pobj{kind: pArr, arr: arr}, true
			}
			v, ok := p.object(depth + 1)
			if !ok {
				return pobj{kind: pArr, arr: arr}, true
			}
			arr = append(arr, v)
		}
	case c == ']' || c == '>' || c == ')' || c == '{' || c == '}':
		p.i++
		return pobj{kind: pOp, str: []byte{c}}, true
	case c == '+' || c == '-' || c == '.' || c >= '0' && c <= '9':
		s := p.i
		p.i++
		for p.i < len(p.b) && (p.b[p.i] >= '0' && p.b[p.i] <= '9' || p.b[p.i] == '.') {
			p.i++
		}
		n, _ := strconv.ParseFloat(string(p.b[s:p.i]), 64)
		// "12 0 R" is a reference.
		if save := p.i; float64(int(n)) == n && n >= 0 {
			p.skipSpace()
			gs := p.i
			for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
				p.i++
			}
			if p.i > gs {
				p.skipSpace()
				if p.i < len(p.b) && p.b[p.i] == 'R' && (p.i+1 == len(p.b) || isPDFSpace(p.b[p.i+1]) || isDelim(p.b[p.i+1])) {
					p.i++
					return pobj{kind: pRef, ref: int(n)}, true
				}
			}
			p.i = save
		}
		return pobj{kind: pNum, num: n}, true
	default:
		s := p.i
		for p.i < len(p.b) && !isPDFSpace(p.b[p.i]) && !isDelim(p.b[p.i]) {
			p.i++
		}
		if p.i == s {
			p.i++
		}
		switch w := string(p.b[s:p.i]); w {
		case "true", "false":
			v := 0.0
			if w == "true" {
				v = 1
			}
			return pobj{kind: pBool, num: v}, true
		case "null":
			return pobj{kind: pNull}, true
		}
		return pobj{kind: pOp, str: p.b[s:p.i]}, true
	}
}

func (p *pdfParser) literal() []byte {
	p.i++ // (
	var out []byte
	depth := 1
	for p.i < len(p.b) {
		c := p.b[p.i]
		p.i++
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return out
			}
		case '\\':
			if p.i >= len(p.b) {
				return out
			}
			e := p.b[p.i]
			p.i++
			switch e {
			case 'n':
				c = '\n'
			case 'r':
				c = '\r'
			case 't':
				c = '\t'
			case 'b':
				c = '\b'
			case 'f':
				c = '\f'
			case '\r':
				if p.i < len(p.b) && p.b[p.i] == '\n' {
					p.i++
				}
				continue
			case '\n':
				continue
			default:
				if e >= '0' && e <= '7' {
					v := int(e - '0')
					for k := 0; k < 2 && p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '7'; k++ {
						v = v*8 + int(p.b[p.i]-'0')
						p.i++
					}
					c = byte(v)
				} else {
					c = e
				}
			}
		}
		out = append(out, c)
	}
	return out
}

func unhashName(b []byte) []byte {
	if bytes.IndexByte(b, '#') < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] == '#' && i+2 < len(b) && isHex(b[i+1]) && isHex(b[i+2]) {
			v, _ := strconv.ParseUint(string(b[i+1:i+3]), 16, 8)
			out = append(out, byte(v))
			i += 2
			continue
		}
		out = append(out, b[i])
	}
	return out
}

// skipInlineImage moves past "ID <binary data> EI".
func (p *pdfParser) skipInlineImage() {
	id := bytes.Index(p.b[p.i:], []byte("ID"))
	if id < 0 {
		p.i = len(p.b)
		return
	}
	p.i += id + 2
	for p.i < len(p.b) {
		e := bytes.Index(p.b[p.i:], []byte("EI"))
		if e < 0 {
			p.i = len(p.b)
			return
		}
		at := p.i + e
		p.i = at + 2
		if at > 0 && isPDFSpace(p.b[at-1]) && (p.i >= len(p.b) || isPDFSpace(p.b[p.i])) {
			return
		}
	}
}
