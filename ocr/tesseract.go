// Package ocr connects hephaestus to OCR engines. It is a separate module
// because it runs external programs, which the core engine never does.
//
//	eng, err := hephaestus.Compile(p, hephaestus.WithOCR(ocr.Tesseract{}))
package ocr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"

	"github.com/gsoultan/hephaestus"
)

// Tesseract runs the tesseract command-line program
// (https://github.com/tesseract-ocr/tesseract), version 4 or later. The
// image is passed on standard input and never written to disk.
type Tesseract struct {
	// Path is the program to run. Empty means "tesseract" on PATH.
	Path string
	// Languages are tesseract language codes, such as "eng+ind". Empty
	// means tesseract's default.
	Languages string
	// Timeout bounds one image. Zero means 30 seconds.
	Timeout time.Duration
	// MaxOutput caps the text read back. Zero means 1 MiB.
	MaxOutput int
}

var _ hephaestus.OCR = Tesseract{}

// ErrNotInstalled is returned when the tesseract program cannot be found.
var ErrNotInstalled = errors.New("ocr: tesseract not found")

// Text implements hephaestus.OCR.
func (t Tesseract) Text(ctx context.Context, image []byte) ([]byte, error) {
	path := t.Path
	if path == "" {
		path = "tesseract"
	}
	bin, err := exec.LookPath(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotInstalled, err)
	}
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	limit := t.MaxOutput
	if limit <= 0 {
		limit = 1 << 20
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := []string{"stdin", "stdout"}
	if t.Languages != "" {
		args = append(args, "-l", t.Languages)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = bytes.NewReader(image)
	cmd.WaitDelay = time.Second // do not wait on children that hold the pipes after a kill
	out, errOut := &capped{limit: limit}, &capped{limit: 512}
	cmd.Stdout, cmd.Stderr = out, errOut
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("ocr: tesseract: %w", ctx.Err())
		}
		return nil, fmt.Errorf("ocr: tesseract: %w: %s", err, bytes.TrimSpace(errOut.buf.Bytes()))
	}
	return bytes.TrimSpace(out.buf.Bytes()), nil
}

// capped is a writer that keeps at most limit bytes and discards the rest.
type capped struct {
	limit int
	buf   bytes.Buffer
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.limit - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}
