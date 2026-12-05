package hephaestus_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
	"github.com/gsoultan/hephaestus/policy"
)

// Split so secret scanners do not flag this file; random, never valid.
const ghToken = "ghp_" + "f4VucSmEHgaKwVJ7faC9qEwjky40UVsWmflz"

func engine(t testing.TB, opts ...hephaestus.Option) *hephaestus.Engine {
	t.Helper()
	e, err := hephaestus.Compile(policy.Default(), opts...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestPromptWithSecretIsBlocked(t *testing.T) {
	e := engine(t)
	res, err := e.Scan(context.Background(), hephaestus.Input{
		Content: []byte("can you debug this? GITHUB_TOKEN=" + ghToken),
		Channel: hephaestus.ChannelPrompt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != hephaestus.Block {
		t.Fatalf("verdict %s, want block; findings %+v", res.Verdict, res.Findings)
	}
	if len(res.Findings) != 1 || res.Findings[0].Detector != "secret.github_token" {
		t.Errorf("findings %+v", res.Findings)
	}
	if res.Trace.DetectorsSkipped == 0 {
		t.Error("the prefilter should skip detectors whose anchors are absent")
	}
}

func TestRedactPrompt(t *testing.T) {
	e := engine(t, hephaestus.WithTokenKey([]byte("k")))
	in := hephaestus.Input{
		Content: []byte("Customer Dana, email dana.reed@acme-corp.io, card 4526 0181 5908 3012, SSN 536-22-1874."),
		Channel: hephaestus.ChannelPrompt,
	}
	res, err := e.Scan(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != hephaestus.Redact {
		t.Fatalf("verdict %s, want redact", res.Verdict)
	}
	out, err := e.Redact(in, res)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"dana.reed@acme-corp.io", "4526 0181 5908", "536-22-1874"} {
		if bytes.Contains(out, []byte(leak)) {
			t.Errorf("%q leaked: %s", leak, out)
		}
	}
	if !bytes.Contains(out, []byte("3012")) || !bytes.Contains(out, []byte("[TOKEN:pii.email:")) {
		t.Errorf("unexpected redaction: %s", out)
	}
}

func TestBase64EncodedSecretIsFound(t *testing.T) {
	e := engine(t)
	enc := base64.StdEncoding.EncodeToString([]byte("export GITHUB_TOKEN=" + ghToken + "\n"))
	res, err := e.Scan(context.Background(), hephaestus.Input{Content: []byte("data: " + enc), Channel: hephaestus.ChannelToolCall})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != hephaestus.Block || len(res.Findings) != 1 || !res.Findings[0].Encoded {
		t.Fatalf("verdict %s findings %+v", res.Verdict, res.Findings)
	}
	if f := res.Findings[0]; f.Span.Start != 6 || f.Span.End != 6+len(enc) {
		t.Errorf("span %+v should cover the base64 run", f.Span)
	}
}

func TestCleanTextIsAllowed(t *testing.T) {
	e := engine(t)
	res, err := e.Scan(context.Background(), hephaestus.Input{
		Content: []byte("Version 1.2.3.4 shipped on 2024-03-12; order 4526 0181 5908 3013 is a typo. See https://github.com/acme."),
		Channel: hephaestus.ChannelPrompt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != hephaestus.Allow || len(res.Findings) != 0 {
		t.Errorf("verdict %s findings %+v, want allow and none", res.Verdict, res.Findings)
	}
}

func TestUnsupportedMediaType(t *testing.T) {
	_, err := engine(t).Scan(context.Background(), hephaestus.Input{Content: []byte("\x89PNG"), MediaType: "image/png"})
	if hephaestus.CodeOf(err) != hephaestus.CodeUnsupportedMedia {
		t.Errorf("got %v, want code %s", err, hephaestus.CodeUnsupportedMedia)
	}
}

func TestInvalidPolicy(t *testing.T) {
	_, err := hephaestus.Compile(policy.Policy{Version: 9})
	if hephaestus.CodeOf(err) != hephaestus.CodeInvalidPolicy {
		t.Errorf("got %v, want code %s", err, hephaestus.CodeInvalidPolicy)
	}
}

func TestBudgetMaxBytes(t *testing.T) {
	e := engine(t, hephaestus.WithBudget(hephaestus.Budget{MaxBytes: 10}))
	res, err := e.Scan(context.Background(), hephaestus.Input{Content: []byte("0123456789 SSN 536-22-1874")})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Partial || len(res.Findings) != 0 || res.Trace.Bytes != 10 {
		t.Errorf("got partial=%v findings=%d bytes=%d", res.Partial, len(res.Findings), res.Trace.Bytes)
	}
}

func TestCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := engine(t).Scan(ctx, hephaestus.Input{Content: []byte("SSN 536-22-1874")})
	if hephaestus.CodeOf(err) != hephaestus.CodeCanceled {
		t.Errorf("got %v, want code %s", err, hephaestus.CodeCanceled)
	}
}

func TestCustomDetector(t *testing.T) {
	d := pattern.MustNew(pattern.Spec{
		ID: "custom.employee_id", Category: detect.CategoryCustom,
		Pattern: `\bEMP-\d{6}\b`, Anchors: []string{"EMP-"}, Base: 0.9,
	})
	p := policy.Policy{Version: 1, Rules: []policy.Rule{{
		ID: "block-employee-ids", Action: policy.Block,
		When: policy.Condition{Detectors: []string{"custom.*"}},
	}}}
	e, err := hephaestus.Compile(p, hephaestus.WithDetectors(d))
	if err != nil {
		t.Fatal(err)
	}
	res, _ := e.Scan(context.Background(), hephaestus.Input{Content: []byte("ticket for EMP-004211")})
	if res.Verdict != hephaestus.Block {
		t.Errorf("verdict %s, want block", res.Verdict)
	}
	if _, err := hephaestus.Compile(p, hephaestus.WithDetectors(d, d)); err == nil {
		t.Error("a detector registered twice should be an error")
	}
}

func TestPolicySelectsDetectors(t *testing.T) {
	p := policy.Default()
	p.Detectors = policy.Selection{Enable: []string{"category:secret"}}
	e, err := hephaestus.Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range e.Detectors() {
		if !strings.HasPrefix(string(id), "secret.") {
			t.Errorf("detector %s should be disabled", id)
		}
	}
}

func TestScanReader(t *testing.T) {
	e := engine(t)
	res, err := e.ScanReader(context.Background(), strings.NewReader("SSN 536-22-1874"), hephaestus.Input{Channel: hephaestus.ChannelEmail})
	if err != nil || res.Verdict != hephaestus.Redact {
		t.Errorf("verdict %s err %v, want redact", res.Verdict, err)
	}
}

func TestConcurrentScans(t *testing.T) {
	e := engine(t)
	in := hephaestus.Input{Content: []byte("card 4526 0181 5908 3012 token " + ghToken), Channel: hephaestus.ChannelPrompt}
	done := make(chan error, 16)
	for range 16 {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			res, err := e.Scan(ctx, in)
			if err == nil && len(res.Findings) != 2 {
				t.Errorf("got %d findings, want 2", len(res.Findings))
			}
			done <- err
		}()
	}
	for range 16 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

func BenchmarkScan64KB(b *testing.B) {
	e := engine(b)
	var sb strings.Builder
	for sb.Len() < 64<<10 {
		sb.WriteString("The quarterly report covers revenue, churn and hiring plans for the platform team. ")
		sb.WriteString("Contact dana.reed@acme-corp.io about invoice 88213; build 2024.11.3 passed all checks.\n")
	}
	in := hephaestus.Input{Content: []byte(sb.String()), Channel: hephaestus.ChannelPrompt}
	b.SetBytes(int64(len(in.Content)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := e.Scan(context.Background(), in); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkScanPrompt1KB(b *testing.B) {
	e := engine(b)
	text := strings.Repeat("Please summarise the attached notes for the customer call tomorrow. ", 15)
	in := hephaestus.Input{Content: []byte(text + " token " + ghToken), Channel: hephaestus.ChannelPrompt}
	b.SetBytes(int64(len(in.Content)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := e.Scan(context.Background(), in); err != nil {
			b.Fatal(err)
		}
	}
}

func TestScanDocuments(t *testing.T) {
	eng := engine(t)
	for _, c := range []struct{ file, where string }{
		{"refund.docx", "word/document.xml"},
		{"letter.pdf", "page 2"},
		{"customers.xlsx", "xl/worksheets/sheet1.xml"},
	} {
		data, err := os.ReadFile("extract/testdata/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		in := hephaestus.Input{Content: data, Channel: hephaestus.ChannelUpload}
		res, err := eng.Scan(context.Background(), in)
		if err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		found := map[string]string{}
		for _, f := range res.Findings {
			found[string(f.Detector)] = f.Location
		}
		if found["gov_id.us_ssn"] != c.where || found["pci.card_number"] == "" {
			t.Errorf("%s: findings %v, want SSN at %q and a card", c.file, found, c.where)
		}
		if res.Verdict != hephaestus.Redact {
			t.Errorf("%s: verdict %s", c.file, res.Verdict)
		}
		if _, err := eng.Redact(in, res); hephaestus.CodeOf(err) != hephaestus.CodeUnsupportedMedia {
			t.Errorf("%s: Redact err = %v, want unsupported media", c.file, err)
		}
	}
}
