package hephaestus

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"time"
)

// Chunking parameters for ScanReader. Consecutive chunks overlap by
// chunkOverlap bytes. A finding belongs to the chunk in which it starts at
// least contextLead bytes after the chunk's start, so it always has its
// left context, and no finding is reported twice. Matches up to
// chunkOverlap-contextLead bytes long are never cut by a chunk boundary.
const (
	chunkSize    = 1 << 20
	chunkOverlap = 16 << 10
	contextLead  = 256
)

// ScanReader scans content read from r.
//
// Text, including gzip-compressed text, is scanned in 1 MiB chunks, so
// memory stays flat however large the stream is, up to the budget's
// MaxStreamBytes. Offsets in the result are offsets into the decompressed
// stream. PDF, Office and zip files need random access, so they are read
// whole, up to MaxBytes, and scanned like Scan does.
func (e *Engine) ScanReader(ctx context.Context, r io.Reader, in Input) (Result, error) {
	start := time.Now()
	br := bufio.NewReaderSize(r, 4096)
	head, _ := br.Peek(512)
	var src io.Reader = br
	if len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return Result{}, newError(CodeInvalidInput, "read gzip stream", err)
		}
		defer zr.Close()
		src = zr
		head = nil
	}
	if head != nil && (bytes.HasPrefix(head, []byte("PK\x03\x04")) || bytes.Contains(head[:min(len(head), 64)], []byte("%PDF-")) || looksImage(head)) {
		buf, err := io.ReadAll(io.LimitReader(src, int64(e.cfg.budget.MaxBytes)+1))
		if err != nil {
			return Result{}, newError(CodeInvalidInput, "read content", err)
		}
		in.Content = buf
		return e.Scan(ctx, in)
	}

	res := Result{Trace: Trace{PolicyVersion: e.cfg.version}}
	s := e.newScanner(start)
	calls := e.judgeBudget()
	var found []Finding
	buf := make([]byte, 0, chunkSize)
	var base int64 // stream offset of buf[0]
	limit := e.cfg.budget.MaxStreamBytes
	lr := io.LimitReader(src, limit+1)
	for {
		n, err := io.ReadFull(lr, buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		last := err != nil
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return Result{}, newError(CodeInvalidInput, "read content", err)
		}
		if base+int64(len(buf)) > limit {
			buf = buf[:limit-base]
			res.Partial = true
			last = true
		}
		segs, err := e.segments(ctx, buf, in.MediaType, &res)
		if err != nil {
			return Result{}, err
		}
		segBase := s.segBase
		chunk, err := s.run(ctx, segs, &res)
		if err != nil {
			return Result{}, err
		}
		lo, hi := 0, len(buf) // this chunk owns findings starting in [lo, hi)
		if base > 0 {
			lo = contextLead
		}
		if !last {
			hi = len(buf) - chunkOverlap + contextLead
		}
		owned := chunk[:0]
		for _, f := range chunk {
			if f.Span.Start >= lo && f.Span.Start < hi {
				owned = append(owned, f)
			}
		}
		owned = dedupe(owned)
		e.review(ctx, owned, segs, segBase, in, calls, &res)
		for _, f := range owned {
			f.Span.Start += int(base)
			f.Span.End += int(base)
			if !f.Encoded {
				f.inner = f.Span
			}
			found = append(found, f)
		}
		res.Trace.Bytes = int(base) + len(buf)
		if last || res.Partial {
			break
		}
		// Keep the overlap and read the next chunk after it.
		keep := buf[len(buf)-chunkOverlap:]
		base += int64(len(buf) - chunkOverlap)
		buf = append(buf[:0], keep...)
	}
	e.decide(&res, dedupe(found), in)
	res.Trace.Duration = time.Since(start)
	return res, nil
}

func looksImage(b []byte) bool {
	return bytes.HasPrefix(b, []byte("\x89PNG")) || bytes.HasPrefix(b, []byte("\xff\xd8\xff")) ||
		bytes.HasPrefix(b, []byte("GIF8")) || bytes.HasPrefix(b, []byte("II*\x00")) || bytes.HasPrefix(b, []byte("MM\x00*")) ||
		len(b) > 12 && bytes.Equal(b[:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP"))
}
