// Package verify checks whether credentials found by a scan are live, by
// calling each provider's read-only "who am I" endpoint with them. A live
// credential in a prompt or a commit is an incident; a revoked one is noise.
//
// This is a separate, opt-in module because it sends the found credential
// over the network to the service that issued it. Nothing else is sent, and
// nothing is sent anywhere else. Endpoints that could have side effects,
// such as Slack webhooks, are never called.
package verify

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/detect"
)

// Status is the outcome of a check.
type Status string

const (
	// Live means the provider accepted the credential.
	Live Status = "live"
	// Invalid means the provider rejected it: revoked, expired or fake.
	Invalid Status = "invalid"
	// Unknown means the check could not decide: a network error, a rate
	// limit, or an unexpected answer.
	Unknown Status = "unknown"
)

// Verification is the result for one finding.
type Verification struct {
	// Finding is the index in Result.Findings.
	Finding  int
	Detector detect.ID
	Status   Status
	// Detail explains Unknown results. It never contains the credential.
	Detail string
}

// Endpoint describes how to check one kind of credential.
type Endpoint struct {
	Method string
	URL    string
	// Header sets the request headers for a credential.
	Header func(h http.Header, secret string)
	// Decide maps a response to a status. Nil means 2xx is Live and 401 or
	// 403 is Invalid.
	Decide func(status int, body []byte) Status
}

// Builtin returns the endpoints for the built-in secret detectors that can
// be checked safely.
func Builtin() map[detect.ID]Endpoint {
	bearer := func(h http.Header, s string) { h.Set("Authorization", "Bearer "+s) }
	return map[detect.ID]Endpoint{
		"secret.github_token":              {Method: "GET", URL: "https://api.github.com/user", Header: bearer},
		"secret.github_fine_grained_token": {Method: "GET", URL: "https://api.github.com/user", Header: bearer},
		"secret.gitlab_token": {Method: "GET", URL: "https://gitlab.com/api/v4/personal_access_tokens/self",
			Header: func(h http.Header, s string) { h.Set("PRIVATE-TOKEN", s) }},
		"secret.slack_token": {Method: "POST", URL: "https://slack.com/api/auth.test", Header: bearer, Decide: slackDecide},
		"secret.stripe_live_key": {Method: "GET", URL: "https://api.stripe.com/v1/balance",
			Header: func(h http.Header, s string) {
				h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(s+":")))
			},
			// A restricted key without balance access answers 403 but is live.
			Decide: func(code int, _ []byte) Status {
				switch {
				case code >= 200 && code < 300, code == 403:
					return Live
				case code == 401:
					return Invalid
				}
				return Unknown
			}},
		"secret.openai_api_key": {Method: "GET", URL: "https://api.openai.com/v1/models", Header: bearer},
		"secret.anthropic_api_key": {Method: "GET", URL: "https://api.anthropic.com/v1/models",
			Header: func(h http.Header, s string) { h.Set("x-api-key", s); h.Set("anthropic-version", "2023-06-01") }},
		"secret.npm_token":          {Method: "GET", URL: "https://registry.npmjs.org/-/whoami", Header: bearer},
		"secret.huggingface_token":  {Method: "GET", URL: "https://huggingface.co/api/whoami-v2", Header: bearer},
		"secret.sendgrid_api_key":   {Method: "GET", URL: "https://api.sendgrid.com/v3/scopes", Header: bearer},
		"secret.digitalocean_token": {Method: "GET", URL: "https://api.digitalocean.com/v2/account", Header: bearer},
	}
}

func slackDecide(code int, body []byte) Status {
	if code != 200 {
		return Unknown
	}
	var r struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &r) != nil {
		return Unknown
	}
	switch {
	case r.OK:
		return Live
	case r.Error == "invalid_auth", r.Error == "account_inactive", r.Error == "token_revoked", r.Error == "not_authed":
		return Invalid
	}
	return Unknown
}

// Verifier checks findings. The zero value is ready to use.
type Verifier struct {
	// Client makes the requests. Nil means a client with a 10 second
	// timeout.
	Client *http.Client
	// Endpoints maps detectors to checks. Nil means Builtin().
	Endpoints map[detect.ID]Endpoint
	// Concurrency is how many checks run at once. Zero means 4.
	Concurrency int
	// UserAgent identifies the checks to providers. Empty means
	// "hephaestus-verify".
	UserAgent string
}

// Verify checks each finding in res that has an endpoint and whose value
// can be read from content (findings inside decoded or extracted content
// are skipped). The same credential is checked once.
func (v *Verifier) Verify(ctx context.Context, content []byte, res hephaestus.Result) []Verification {
	eps := v.Endpoints
	if eps == nil {
		eps = Builtin()
	}
	client := v.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	workers := v.Concurrency
	if workers <= 0 {
		workers = 4
	}
	type job struct {
		ep     Endpoint
		secret string
	}
	jobs := map[string]job{} // keyed by detector + secret, so each is checked once
	var out []Verification
	keys := []string{}
	for i, f := range res.Findings {
		ep, ok := eps[f.Detector]
		if !ok || f.Encoded || f.Span.Start < 0 || f.Span.End > len(content) || f.Span.Start >= f.Span.End {
			continue
		}
		secret := string(content[f.Span.Start:f.Span.End])
		k := string(f.Detector) + "\x00" + secret
		if _, seen := jobs[k]; !seen {
			jobs[k] = job{ep, secret}
		}
		out = append(out, Verification{Finding: i, Detector: f.Detector})
		keys = append(keys, k)
	}
	results := map[string]Verification{}
	var mu sync.Mutex
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for k, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			st, detail := v.check(ctx, client, j.ep, j.secret)
			mu.Lock()
			results[k] = Verification{Status: st, Detail: detail}
			mu.Unlock()
		}()
	}
	wg.Wait()
	for i := range out {
		r := results[keys[i]]
		out[i].Status, out[i].Detail = r.Status, r.Detail
	}
	return out
}

func (v *Verifier) check(ctx context.Context, client *http.Client, ep Endpoint, secret string) (Status, string) {
	req, err := http.NewRequestWithContext(ctx, ep.Method, ep.URL, nil)
	if err != nil {
		return Unknown, "bad endpoint"
	}
	ua := v.UserAgent
	if ua == "" {
		ua = "hephaestus-verify"
	}
	req.Header.Set("User-Agent", ua)
	ep.Header(req.Header, secret)
	resp, err := client.Do(req)
	if err != nil {
		// Errors can quote the request URL but never headers, where the
		// credential is; strip anything after the host to be safe.
		return Unknown, "request failed: " + redactErr(err, ep.URL)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	decide := ep.Decide
	if decide == nil {
		decide = func(code int, _ []byte) Status {
			switch {
			case code >= 200 && code < 300:
				return Live
			case code == 401 || code == 403:
				return Invalid
			}
			return Unknown
		}
	}
	st := decide(resp.StatusCode, body)
	if st == Unknown {
		return st, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return st, ""
}

func redactErr(err error, url string) string {
	msg := err.Error()
	if i := strings.Index(msg, url); i >= 0 {
		msg = msg[:i] + "<endpoint>" + msg[i+len(url):]
	}
	return msg
}
