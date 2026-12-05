package main

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/gsoultan/hephaestus"
)

// server serves the engine over HTTP. The engine is swapped atomically on
// reload, so requests in flight finish on the engine they started with.
type server struct {
	engine  atomic.Pointer[hephaestus.Engine]
	token   string // bearer token; empty disables auth
	maxBody int64

	scans, errors, blocked atomic.Int64
	started                time.Time
}

// scanRequest is the JSON body of /v1/scan and /v1/redact. Content is
// UTF-8 text; ContentBase64 carries binary files such as PDFs.
type scanRequest struct {
	Content       string `json:"content"`
	ContentBase64 string `json:"content_base64"`
	MediaType     string `json:"media_type"`
	Channel       string `json:"channel"`
	Destination   string `json:"destination"`
}

type redactResponse struct {
	Content string            `json:"content"`
	Result  hephaestus.Result `json:"result"`
}

type errorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /v1/detectors", s.auth(s.detectors))
	mux.HandleFunc("POST /v1/scan", s.auth(s.scan))
	mux.HandleFunc("POST /v1/scan/stream", s.auth(s.scanStream))
	mux.HandleFunc("POST /v1/redact", s.auth(s.redact))
	mux.HandleFunc("GET /metrics", s.auth(s.metrics))
	return mux
}

func (s *server) auth(h http.HandlerFunc) http.HandlerFunc {
	if s.token == "" {
		return h
	}
	want := []byte("Bearer " + s.token)
	return func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "missing or wrong bearer token"})
			return
		}
		h(w, r)
	}
}

func (s *server) detectors(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.Load().Detectors())
}

func (s *server) input(w http.ResponseWriter, r *http.Request) (hephaestus.Input, bool) {
	var req scanRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, s.maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		status := http.StatusBadRequest
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			status = http.StatusRequestEntityTooLarge
		}
		// Decoder errors can quote a few bytes of the body, so they are
		// not echoed back.
		writeJSON(w, status, errorResponse{Error: "invalid request body"})
		return hephaestus.Input{}, false
	}
	content := []byte(req.Content)
	if req.ContentBase64 != "" {
		if req.Content != "" {
			writeJSON(w, http.StatusBadRequest, errorResponse{Error: "set content or content_base64, not both"})
			return hephaestus.Input{}, false
		}
		var err error
		if content, err = base64.StdEncoding.DecodeString(req.ContentBase64); err != nil {
			writeJSON(w, http.StatusBadRequest, errorResponse{Error: "content_base64 is not base64"})
			return hephaestus.Input{}, false
		}
	}
	return hephaestus.Input{
		Content:     content,
		MediaType:   req.MediaType,
		Channel:     hephaestus.Channel(req.Channel),
		Destination: hephaestus.Destination(req.Destination),
	}, true
}

func (s *server) scan(w http.ResponseWriter, r *http.Request) {
	in, ok := s.input(w, r)
	if !ok {
		return
	}
	res, err := s.engine.Load().Scan(r.Context(), in)
	s.finish(w, res, err, res)
}

// scanStream scans the raw request body as a stream, for large files.
// Channel, destination and media type come from the query string.
func (s *server) scanStream(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	in := hephaestus.Input{
		MediaType:   q.Get("media_type"),
		Channel:     hephaestus.Channel(q.Get("channel")),
		Destination: hephaestus.Destination(q.Get("destination")),
	}
	res, err := s.engine.Load().ScanReader(r.Context(), r.Body, in)
	s.finish(w, res, err, res)
}

func (s *server) redact(w http.ResponseWriter, r *http.Request) {
	in, ok := s.input(w, r)
	if !ok {
		return
	}
	eng := s.engine.Load()
	res, err := eng.Scan(r.Context(), in)
	if err != nil {
		s.finish(w, res, err, nil)
		return
	}
	out, err := eng.Redact(in, res)
	s.finish(w, res, err, redactResponse{Content: string(out), Result: res})
}

func (s *server) finish(w http.ResponseWriter, res hephaestus.Result, err error, body any) {
	s.scans.Add(1)
	if err != nil {
		s.errors.Add(1)
		status := http.StatusInternalServerError
		switch hephaestus.CodeOf(err) {
		case hephaestus.CodeUnsupportedMedia, hephaestus.CodeInvalidInput:
			status = http.StatusUnprocessableEntity
		case hephaestus.CodeCanceled:
			status = http.StatusServiceUnavailable
		}
		writeJSON(w, status, errorResponse{Error: err.Error(), Code: string(hephaestus.CodeOf(err))})
		return
	}
	if res.Verdict == hephaestus.Block {
		s.blocked.Add(1)
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *server) metrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "hephaestusd_scans_total %d\nhephaestusd_scan_errors_total %d\nhephaestusd_blocked_total %d\nhephaestusd_uptime_seconds %d\n",
		s.scans.Load(), s.errors.Load(), s.blocked.Load(), int(time.Since(s.started).Seconds()))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
