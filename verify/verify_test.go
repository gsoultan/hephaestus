package verify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/policy"
)

// Split so that secret scanners do not flag this file; never valid.
var (
	liveToken = "ghp_" + "f4VucSmEHgaKwVJ7faC9qEwjky40UVsWmflz"
	deadToken = "ghp_" + "Zq81bLxW2mTe9RvK4sYc7NdHu3PjA6GfQo5i"
	slackTok  = "xoxb-" + "78666617603-137215901092-iG8XnBE3NnYJoQ9WmXeHH2fd"
)

func TestVerify(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/user":
			if r.Header.Get("Authorization") == "Bearer "+liveToken {
				w.Write([]byte(`{"login":"someone"}`))
				return
			}
			w.WriteHeader(401)
		case "/auth.test":
			w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
		default:
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	eps := Builtin()
	gh := eps["secret.github_token"]
	gh.URL = srv.URL + "/user"
	sl := eps["secret.slack_token"]
	sl.URL = srv.URL + "/auth.test"
	ai := eps["secret.anthropic_api_key"]
	ai.URL = srv.URL + "/broken"
	v := &Verifier{Endpoints: map[detect.ID]Endpoint{"secret.github_token": gh, "secret.slack_token": sl}}

	content := []byte("token: " + liveToken + "\nold: " + deadToken + "\nagain " + liveToken + "\nSLACK=" + slackTok + "\nSSN 536-22-1874")
	eng, _ := hephaestus.Compile(policy.Default())
	res, err := eng.Scan(context.Background(), hephaestus.Input{Content: content, Channel: hephaestus.ChannelPrompt})
	if err != nil {
		t.Fatal(err)
	}
	got := v.Verify(context.Background(), content, res)
	want := []Status{Live, Invalid, Live, Invalid}
	if len(got) != len(want) {
		t.Fatalf("got %d verifications: %+v", len(got), got)
	}
	for i, g := range got {
		if g.Status != want[i] {
			t.Errorf("verification %d (%s): %s, want %s (%s)", i, g.Detector, g.Status, want[i], g.Detail)
		}
		if strings.Contains(g.Detail, "ghp_") || strings.Contains(g.Detail, "xoxb") {
			t.Errorf("detail leaks the credential: %q", g.Detail)
		}
	}
	if n := calls.Load(); n != 3 {
		t.Errorf("%d requests, want 3 (the repeated token is checked once)", n)
	}

	// Unreachable and unexpected answers are Unknown, never Live.
	srv.Close()
	got = v.Verify(context.Background(), content, res)
	for _, g := range got {
		if g.Status != Unknown || strings.Contains(g.Detail, liveToken) {
			t.Errorf("server down: %+v", g)
		}
	}
}

func TestBuiltinEndpointsAreReadOnly(t *testing.T) {
	for id, ep := range Builtin() {
		if !strings.HasPrefix(ep.URL, "https://") || ep.Header == nil {
			t.Errorf("%s: %+v", id, ep)
		}
		if strings.Contains(ep.URL, "hooks.slack.com") {
			t.Errorf("%s: webhooks post messages and must not be called", id)
		}
	}
}
