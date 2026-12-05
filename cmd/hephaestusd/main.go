// Command hephaestusd serves the hephaestus engine over HTTP, as a sidecar
// for gateways, proxies and servers that are not written in Go.
//
//	hephaestusd -addr 127.0.0.1:8765 -policy policy.json
//	hephaestusd -bundle policy.bundle -pubkey signer.pub   (SIGHUP reloads)
//
// Endpoints (JSON unless noted):
//
//	POST /v1/scan          {"content": "...", "channel": "prompt"} -> Result
//	POST /v1/scan/stream   raw body; ?channel=&destination=&media_type=
//	POST /v1/redact        same body as /v1/scan -> {"content", "result"}
//	GET  /v1/detectors     detector IDs
//	GET  /metrics          Prometheus text counters
//	GET  /healthz          liveness, never authenticated
//
// Set HEPHAESTUSD_TOKEN to require "Authorization: Bearer <token>". The
// daemon never logs request content.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/bundle"
	"github.com/gsoultan/hephaestus/policy"
)

type options struct {
	addr, policy, bundle, pubkey string
	maxBody                      int64
	token                        string
}

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "hephaestusd:", err)
		os.Exit(1)
	}
}

func run(args []string, stderr io.Writer) error {
	fl := flag.NewFlagSet("hephaestusd", flag.ContinueOnError)
	fl.SetOutput(stderr)
	var o options
	fl.StringVar(&o.addr, "addr", "127.0.0.1:8765", "listen address")
	fl.StringVar(&o.policy, "policy", "", "JSON policy file (default: the built-in policy)")
	fl.StringVar(&o.bundle, "bundle", "", "signed bundle file, instead of -policy")
	fl.StringVar(&o.pubkey, "pubkey", "", "public key file that signed -bundle")
	fl.Int64Var(&o.maxBody, "max-body", 32<<20, "largest JSON request body in bytes")
	if err := fl.Parse(args); err != nil {
		return err
	}
	o.token = os.Getenv("HEPHAESTUSD_TOKEN")
	log := slog.New(slog.NewJSONHandler(stderr, nil))

	eng, err := o.load()
	if err != nil {
		return err
	}
	s := &server{token: o.token, maxBody: o.maxBody, started: time.Now()}
	s.engine.Store(eng)

	ln, err := net.Listen("tcp", o.addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	if o.token == "" && !loopback(ln.Addr()) {
		log.Warn("listening on a non-loopback address without HEPHAESTUSD_TOKEN", "addr", ln.Addr().String())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			eng, err := o.load()
			if err != nil {
				log.Error("reload failed; keeping the current policy", "err", err)
				continue
			}
			s.engine.Store(eng)
			log.Info("reloaded")
		}
	}()

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	log.Info("listening", "addr", ln.Addr().String(), "detectors", len(eng.Detectors()))
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (o options) load() (*hephaestus.Engine, error) {
	if o.bundle != "" {
		if o.policy != "" {
			return nil, fmt.Errorf("use -policy or -bundle, not both")
		}
		data, err := os.ReadFile(o.pubkey)
		if err != nil {
			return nil, fmt.Errorf("-pubkey: %w", err)
		}
		pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("-pubkey: not a base64 Ed25519 public key")
		}
		raw, err := os.ReadFile(o.bundle)
		if err != nil {
			return nil, err
		}
		b, err := bundle.Open(raw, ed25519.PublicKey(pub))
		if err != nil {
			return nil, err
		}
		return hephaestus.CompileBundle(b)
	}
	p := policy.Default()
	if o.policy != "" {
		data, err := os.ReadFile(o.policy)
		if err != nil {
			return nil, err
		}
		if p, err = policy.Parse(data); err != nil {
			return nil, fmt.Errorf("%s: %w", o.policy, err)
		}
	}
	return hephaestus.Compile(p)
}

func loopback(a net.Addr) bool {
	t, ok := a.(*net.TCPAddr)
	return ok && t.IP.IsLoopback()
}
