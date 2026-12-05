package ocr

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/policy"
)

// fakeTesseract writes a script that behaves like tesseract: it checks its
// arguments and that an image arrived on stdin, then prints text.
func fakeTesseract(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tesseract")
	script := "#!/bin/sh\n[ \"$1\" = stdin ] && [ \"$2\" = stdout ] || exit 2\n" + body + "\n"
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTesseractScan(t *testing.T) {
	bin := fakeTesseract(t, `head -c 4 | grep -q PNG || exit 3; echo "Customer SSN 536-22-1874"`)
	eng, err := hephaestus.Compile(policy.Default(), hephaestus.WithOCR(Tesseract{Path: bin}))
	if err != nil {
		t.Fatal(err)
	}
	img, err := os.ReadFile("../extract/testdata/scan.png")
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.Scan(context.Background(), hephaestus.Input{Content: img})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Detector != "gov_id.us_ssn" || res.Findings[0].Location != "image" || res.Trace.Images != 1 {
		t.Fatalf("findings %+v trace %+v", res.Findings, res.Trace)
	}
}

func TestTesseractFailures(t *testing.T) {
	ctx := context.Background()
	if _, err := (Tesseract{Path: "/nonexistent/tesseract"}).Text(ctx, []byte("x")); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("missing binary: %v", err)
	}
	if _, err := (Tesseract{Path: fakeTesseract(t, "exit 1")}).Text(ctx, []byte("x")); err == nil {
		t.Error("failing binary: no error")
	}
	slow := Tesseract{Path: fakeTesseract(t, "sleep 5"), Timeout: 100 * time.Millisecond}
	start := time.Now()
	if _, err := slow.Text(ctx, []byte("x")); err == nil || time.Since(start) > 3*time.Second {
		t.Errorf("timeout: err %v after %s", err, time.Since(start))
	}
	big := Tesseract{Path: fakeTesseract(t, "yes SSN | head -c 100000"), MaxOutput: 1000}
	if out, err := big.Text(ctx, []byte("x")); err != nil || len(out) > 1000 || !strings.HasPrefix(string(out), "SSN") {
		t.Errorf("capped output: %d bytes, %v", len(out), err)
	}

	// A failing OCR does not fail the scan.
	eng, _ := hephaestus.Compile(policy.Default(), hephaestus.WithOCR(Tesseract{Path: "/nonexistent/tesseract"}))
	img, _ := os.ReadFile("../extract/testdata/scan.png")
	res, err := eng.Scan(ctx, hephaestus.Input{Content: img})
	if err != nil || res.Trace.ImageErrors != 1 {
		t.Errorf("scan with broken OCR: %+v %v", res.Trace, err)
	}
}
