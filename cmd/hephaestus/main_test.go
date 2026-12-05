package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = "Refund card 4526 0181 5908 3012 for SSN 536-22-1874\n"

func runCLI(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUsage(t *testing.T) {
	if code, _, _ := runCLI(t, ""); code != exitUsage {
		t.Errorf("no args: code %d, want %d", code, exitUsage)
	}
	if code, _, errs := runCLI(t, "", "nope"); code != exitUsage || !strings.Contains(errs, "unknown command") {
		t.Errorf("unknown command: code %d, stderr %q", code, errs)
	}
}

func TestScanStdinText(t *testing.T) {
	code, out, errs := runCLI(t, sample, "scan", "-channel", "prompt", "-fail-on", "redact", "-")
	if code != exitVerdict {
		t.Fatalf("code %d, want %d; stderr %s", code, exitVerdict, errs)
	}
	for _, want := range []string{"<stdin>: redact", "pci.card_number", "gov_id.us_ssn", "line 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "536-22-1874") {
		t.Errorf("text output leaked a value without -show-values:\n%s", out)
	}
}

func TestScanDirectoryJSON(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.txt", sample)
	write(t, dir, "sub/clean.txt", "nothing sensitive here\n")
	write(t, dir, "image.png", "\x89PNG not really")
	write(t, dir, ".git/config", sample) // skipped

	code, out, errs := runCLI(t, "", "scan", "-format", "json", dir)
	if code != exitOK {
		t.Fatalf("code %d; stderr %s", code, errs)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d JSON lines, want 2 (a.txt and clean.txt):\n%s", len(lines), out)
	}
	var r struct {
		Path     string `json:"path"`
		Verdict  string `json:"verdict"`
		Findings []struct {
			Detector string `json:"detector"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &r); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(r.Path, "a.txt") || r.Verdict != "redact" || len(r.Findings) != 2 {
		t.Errorf("first result = %+v", r)
	}
}

func TestScanYAMLPolicy(t *testing.T) {
	dir := t.TempDir()
	pol := write(t, dir, "policy.yaml", `
version: 1
name: ssn-only
detectors:
  enable: ["gov_id.us_ssn"]
rules:
  - id: block-ssn
    when:
      detectors: ["gov_id.us_ssn"]
    action: block
`)
	code, out, errs := runCLI(t, sample, "scan", "-policy", pol, "-fail-on", "block", "-")
	if code != exitVerdict {
		t.Fatalf("code %d; stderr %s", code, errs)
	}
	if !strings.Contains(out, "block (block-ssn)") || strings.Contains(out, "pci.card_number") {
		t.Errorf("output:\n%s", out)
	}

	bad := write(t, dir, "bad.yaml", "version: 1\nrulez: []\n")
	if code, _, errs := runCLI(t, sample, "scan", "-policy", bad, "-"); code != exitError || !strings.Contains(errs, "rulez") {
		t.Errorf("unknown field: code %d, stderr %q", code, errs)
	}
}

func TestRedact(t *testing.T) {
	code, out, errs := runCLI(t, sample, "redact", "-")
	if code != exitOK {
		t.Fatalf("code %d; stderr %s", code, errs)
	}
	want := "Refund card **** **** **** 3012 for SSN [REDACTED:gov_id.us_ssn]\n"
	if out != want {
		t.Errorf("got %q, want %q", out, want)
	}
}

func TestPolicyDefaultAndDetectors(t *testing.T) {
	code, out, _ := runCLI(t, "", "policy", "default")
	if code != exitOK || !json.Valid([]byte(out)) {
		t.Errorf("policy default: code %d, valid JSON %v", code, json.Valid([]byte(out)))
	}
	code, out, _ = runCLI(t, "", "detectors")
	if code != exitOK || strings.Count(out, "\n") < 40 || !strings.Contains(out, "secret.github_token") {
		t.Errorf("detectors: code %d, %d lines", code, strings.Count(out, "\n"))
	}
}

func TestPolicyTest(t *testing.T) {
	dir := t.TempDir()
	cases := write(t, dir, "cases.json", `[
  {"name": "card and ssn in a prompt", "text": "Refund card 4526 0181 5908 3012 for SSN 536-22-1874",
   "channel": "prompt", "verdict": "redact", "detectors": ["pci.card_number", "gov_id.us_ssn"], "rules": ["redact-cards"]},
  {"name": "clean", "text": "see you at lunch", "verdict": "allow"}
]`)
	code, out, errs := runCLI(t, "", "policy", "test", cases)
	if code != exitOK {
		t.Fatalf("code %d\n%s%s", code, out, errs)
	}
	if !strings.Contains(out, "2 of 2 cases passed") {
		t.Errorf("output:\n%s", out)
	}

	failing := write(t, dir, "failing.json", `[{"name": "wrong", "text": "see you at lunch", "verdict": "block"}]`)
	code, out, _ = runCLI(t, "", "policy", "test", failing)
	if code != exitError || !strings.Contains(out, "FAIL  wrong: verdict allow, want block") {
		t.Errorf("failing case: code %d\n%s", code, out)
	}
}

func TestBundleRoundTrip(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "k")
	if code, _, errs := runCLI(t, "", "bundle", "keygen", "-out", name); code != exitOK {
		t.Fatalf("keygen: %s", errs)
	}
	b := filepath.Join(dir, "policy.bundle")
	if code, _, errs := runCLI(t, "", "bundle", "build", "-key", name+".key", "-version", "v1", "-out", b); code != exitOK {
		t.Fatalf("build: %s", errs)
	}
	code, out, errs := runCLI(t, "", "bundle", "verify", "-pubkey", name+".pub", b)
	if code != exitOK || !strings.Contains(out, "ok: version v1") {
		t.Fatalf("verify: code %d %s %s", code, out, errs)
	}
	code, out, errs = runCLI(t, sample, "scan", "-bundle", b, "-pubkey", name+".pub", "-format", "json", "-")
	if code != exitOK || !strings.Contains(out, `"policy_version":"v1"`) {
		t.Errorf("scan with bundle: code %d %s %s", code, out, errs)
	}

	// A bundle signed by another key is rejected.
	other := filepath.Join(dir, "other")
	runCLI(t, "", "bundle", "keygen", "-out", other)
	if code, _, errs := runCLI(t, "", "bundle", "verify", "-pubkey", other+".pub", b); code != exitError || !strings.Contains(errs, "signature") {
		t.Errorf("wrong key: code %d, stderr %q", code, errs)
	}
}

func TestMaskValue(t *testing.T) {
	for in, want := range map[string]string{"abc": "***", "536-22-1874": "53*******74"} {
		if got := maskValue(in); got != want {
			t.Errorf("maskValue(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIndexesEndToEnd(t *testing.T) {
	dir := t.TempDir()
	csvPath := write(t, dir, "customers.csv", "name,email,account\nDana Reed,dana@northwind.example,7700-1234-5678\nArif Santoso,arif@contoso.example,7700-9999-0001\n")
	edmPath := filepath.Join(dir, "customers.edm")
	if code, out, errs := runCLI(t, "", "edm", "build", "-name", "customers", "-columns", "name:text,email:email,account:digits:primary", "-header", "-out", edmPath, csvPath); code != exitOK {
		t.Fatalf("edm build: %s %s", out, errs)
	}
	docs := filepath.Join(dir, "protected")
	write(t, docs, "falcon.txt", "We intend to acquire Northwind Logistics before the end of the second quarter, paying no more than 4.2 times trailing revenue.")
	fpPath := filepath.Join(dir, "deals.fp")
	if code, out, errs := runCLI(t, "", "fingerprint", "build", "-name", "deals", "-out", fpPath, docs); code != exitOK {
		t.Fatalf("fingerprint build: %s %s", out, errs)
	}

	pol := write(t, dir, "p.yaml", `
version: 1
name: idx
detectors: {enable: ["category:edm", "category:fingerprint"]}
rules:
  - {id: block-records, when: {detectors: ["category:edm"]}, action: block}
  - {id: block-deals, when: {detectors: ["category:fingerprint"]}, action: block}
`)
	input := "refund Dana Reed <dana@northwind.example>\nwe intend to acquire Northwind Logistics before the end of the second quarter, paying no more than 4.2 times trailing revenue\n"
	code, out, errs := runCLI(t, input, "scan", "-policy", pol, "-edm", edmPath, "-fingerprints", fpPath, "-fail-on", "block", "-")
	if code != exitVerdict || !strings.Contains(out, "edm.customers") || !strings.Contains(out, "fingerprint.deals") {
		t.Fatalf("scan: code %d\n%s%s", code, out, errs)
	}

	key := filepath.Join(dir, "k")
	runCLI(t, "", "bundle", "keygen", "-out", key)
	b := filepath.Join(dir, "idx.bundle")
	if code, _, errs := runCLI(t, "", "bundle", "build", "-policy", pol, "-key", key+".key", "-version", "v2", "-edm", edmPath, "-fingerprints", fpPath, "-out", b); code != exitOK {
		t.Fatalf("bundle build: %s", errs)
	}
	code, out, _ = runCLI(t, "", "bundle", "verify", "-pubkey", key+".pub", b)
	if code != exitOK || !strings.Contains(out, "1 edm and 1 fingerprint indexes") {
		t.Errorf("verify: %s", out)
	}
	code, out, _ = runCLI(t, input, "scan", "-bundle", b, "-pubkey", key+".pub", "-fail-on", "block", "-")
	if code != exitVerdict || !strings.Contains(out, "block-records") {
		t.Errorf("scan with bundle: code %d %s", code, out)
	}
}
