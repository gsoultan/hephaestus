package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/policy"
)

const sample = "Refund card 4526 0181 5908 3012 for SSN 536-22-1874"

func newTestServer(t *testing.T, token string) *httptest.Server {
	t.Helper()
	eng, err := hephaestus.Compile(policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	s := &server{token: token, maxBody: 1 << 20, started: time.Now()}
	s.engine.Store(eng)
	ts := httptest.NewServer(s.routes())
	t.Cleanup(ts.Close)
	return ts
}

func post(t *testing.T, url, token, body string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest("POST", url, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	buf.ReadFrom(resp.Body)
	return resp, buf.Bytes()
}

func TestScanAndRedact(t *testing.T) {
	ts := newTestServer(t, "")
	body, _ := json.Marshal(scanRequest{Content: sample, Channel: "prompt"})
	resp, out := post(t, ts.URL+"/v1/scan", "", string(body))
	var res hephaestus.Result
	if resp.StatusCode != 200 || json.Unmarshal(out, &res) != nil || res.Verdict != hephaestus.Redact || len(res.Findings) != 2 {
		t.Fatalf("scan: %d %s", resp.StatusCode, out)
	}
	if bytes.Contains(out, []byte("536-22-1874")) {
		t.Error("scan result echoes a value")
	}

	resp, out = post(t, ts.URL+"/v1/redact", "", string(body))
	var red redactResponse
	if resp.StatusCode != 200 || json.Unmarshal(out, &red) != nil || strings.Contains(red.Content, "536-22-1874") || !strings.Contains(red.Content, "3012") {
		t.Fatalf("redact: %d %s", resp.StatusCode, out)
	}

	resp, out = post(t, ts.URL+"/v1/scan/stream?channel=file", "", strings.Repeat("filler line\n", 200000)+sample)
	if resp.StatusCode != 200 || json.Unmarshal(out, &res) != nil || len(res.Findings) != 2 {
		t.Fatalf("stream: %d %.300s", resp.StatusCode, out)
	}

	pdf, err := os.ReadFile("../../extract/testdata/letter.pdf")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = json.Marshal(scanRequest{ContentBase64: base64.StdEncoding.EncodeToString(pdf), Channel: "upload"})
	resp, out = post(t, ts.URL+"/v1/scan", "", string(body))
	if resp.StatusCode != 200 || json.Unmarshal(out, &res) != nil || len(res.Findings) == 0 || res.Findings[0].Location == "" {
		t.Fatalf("pdf: %d %s", resp.StatusCode, out)
	}
}

func TestBadRequests(t *testing.T) {
	ts := newTestServer(t, "")
	for name, tc := range map[string]struct {
		body string
		code int
	}{
		"not json":      {"Refund card 4526 0181 5908 3012", 400},
		"unknown field": {`{"text": "x"}`, 400},
		"both contents": {`{"content": "x", "content_base64": "eA=="}`, 400},
		"bad base64":    {`{"content_base64": "%%%"}`, 400},
		"too large":     {`{"content": "` + strings.Repeat("a", 2<<20) + `"}`, 413},
		"unsupported":   {`{"content": "x", "media_type": "image/png"}`, 422},
	} {
		resp, out := post(t, ts.URL+"/v1/scan", "", tc.body)
		if resp.StatusCode != tc.code {
			t.Errorf("%s: %d, want %d: %s", name, resp.StatusCode, tc.code, out)
		}
		if bytes.Contains(out, []byte("4526")) {
			t.Errorf("%s: error echoes the body: %s", name, out)
		}
	}
}

func TestAuth(t *testing.T) {
	ts := newTestServer(t, "s3cret")
	body := `{"content": "hello"}`
	if resp, _ := post(t, ts.URL+"/v1/scan", "", body); resp.StatusCode != 401 {
		t.Errorf("no token: %d", resp.StatusCode)
	}
	if resp, _ := post(t, ts.URL+"/v1/scan", "wrong", body); resp.StatusCode != 401 {
		t.Errorf("wrong token: %d", resp.StatusCode)
	}
	if resp, _ := post(t, ts.URL+"/v1/scan", "s3cret", body); resp.StatusCode != 200 {
		t.Errorf("right token: %d", resp.StatusCode)
	}
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Errorf("healthz must not need a token: %v %v", err, resp.StatusCode)
	}
}
