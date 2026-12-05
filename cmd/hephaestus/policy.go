package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/bundle"
	"github.com/gsoultan/hephaestus/detectors"
	"github.com/gsoultan/hephaestus/policy"
)

func cmdPolicy(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: hephaestus policy default | test -policy P CASES.json")
		return exitUsage
	}
	switch args[0] {
	case "default":
		stdout.Write(policy.DefaultJSON())
		return exitOK
	case "test":
		return cmdPolicyTest(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "hephaestus policy: unknown subcommand %q\n", args[0])
	return exitUsage
}

// policyCase is one golden case: an input and the verdict and detectors the
// policy must produce for it.
type policyCase struct {
	Name        string   `json:"name"`
	Text        string   `json:"text"`
	Channel     string   `json:"channel"`
	Destination string   `json:"destination,omitempty"`
	Verdict     string   `json:"verdict"`
	Detectors   []string `json:"detectors,omitempty"` // must all be found
	Rules       []string `json:"rules,omitempty"`     // must all fire
}

func cmdPolicyTest(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("policy test", flag.ContinueOnError)
	fl.SetOutput(stderr)
	path := fl.String("policy", "", "policy file, JSON or YAML (default: the built-in policy)")
	if err := fl.Parse(args); err != nil {
		return exitUsage
	}
	if fl.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: hephaestus policy test [-policy P] CASES.json")
		return exitUsage
	}
	p, err := loadPolicy(*path)
	if err != nil {
		return errorf(stderr, "%v", err)
	}
	eng, err := hephaestus.Compile(p)
	if err != nil {
		return errorf(stderr, "%v", err)
	}
	data, err := os.ReadFile(fl.Arg(0))
	if err != nil {
		return errorf(stderr, "%v", err)
	}
	var cases []policyCase
	if err := json.Unmarshal(data, &cases); err != nil {
		return errorf(stderr, "%s: %v", fl.Arg(0), err)
	}
	failed := 0
	for i, c := range cases {
		name := c.Name
		if name == "" {
			name = fmt.Sprintf("case %d", i+1)
		}
		ch := c.Channel
		if ch == "" {
			ch = string(hephaestus.ChannelPrompt)
		}
		res, err := eng.Scan(context.Background(), hephaestus.Input{
			Content:     []byte(c.Text),
			Channel:     hephaestus.Channel(ch),
			Destination: hephaestus.Destination(c.Destination),
		})
		if err != nil {
			return errorf(stderr, "%s: %v", name, err)
		}
		var problems []string
		if string(res.Verdict) != c.Verdict {
			problems = append(problems, fmt.Sprintf("verdict %s, want %s", res.Verdict, c.Verdict))
		}
		found := make([]string, len(res.Findings))
		for i, f := range res.Findings {
			found[i] = string(f.Detector)
		}
		for _, d := range c.Detectors {
			if !slices.Contains(found, d) {
				problems = append(problems, fmt.Sprintf("detector %s not found (found %v)", d, found))
			}
		}
		for _, r := range c.Rules {
			if !slices.Contains(res.Rules, r) {
				problems = append(problems, fmt.Sprintf("rule %s did not fire (fired %v)", r, res.Rules))
			}
		}
		if len(problems) == 0 {
			fmt.Fprintf(stdout, "ok    %s\n", name)
			continue
		}
		failed++
		for _, pr := range problems {
			fmt.Fprintf(stdout, "FAIL  %s: %s\n", name, pr)
		}
	}
	fmt.Fprintf(stdout, "%d of %d cases passed\n", len(cases)-failed, len(cases))
	if failed > 0 {
		return exitError
	}
	return exitOK
}

func cmdDetectors(stdout io.Writer) int {
	for _, d := range detectors.All() {
		fmt.Fprintf(stdout, "%-38s %s\n", d.ID(), d.Category())
	}
	return exitOK
}

func cmdBundle(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: hephaestus bundle keygen | build | verify")
		return exitUsage
	}
	switch args[0] {
	case "keygen":
		fl := flag.NewFlagSet("bundle keygen", flag.ContinueOnError)
		fl.SetOutput(stderr)
		out := fl.String("out", "hephaestus", "writes OUT.key (private) and OUT.pub (public)")
		if err := fl.Parse(args[1:]); err != nil {
			return exitUsage
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return errorf(stderr, "%v", err)
		}
		if err := os.WriteFile(*out+".key", []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600); err != nil {
			return errorf(stderr, "%v", err)
		}
		if err := os.WriteFile(*out+".pub", []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
			return errorf(stderr, "%v", err)
		}
		fmt.Fprintf(stdout, "wrote %s.key and %s.pub (key id %s)\n", *out, *out, bundle.KeyID(pub))
		return exitOK

	case "build":
		fl := flag.NewFlagSet("bundle build", flag.ContinueOnError)
		fl.SetOutput(stderr)
		path := fl.String("policy", "", "policy file, JSON or YAML (default: the built-in policy)")
		keyPath := fl.String("key", "", "private key file from bundle keygen")
		version := fl.String("version", "", "bundle version, such as a commit hash (required)")
		out := fl.String("out", "", "output file (default: stdout)")
		var edmFiles, fpFiles listFlag
		fl.Var(&edmFiles, "edm", "exact data match index to include (repeatable)")
		fl.Var(&fpFiles, "fingerprints", "fingerprint index to include (repeatable)")
		if err := fl.Parse(args[1:]); err != nil {
			return exitUsage
		}
		if *version == "" {
			fmt.Fprintln(stderr, "hephaestus bundle build: -version is required")
			return exitUsage
		}
		p, err := loadPolicy(*path)
		if err != nil {
			return errorf(stderr, "%v", err)
		}
		if _, err := policy.Compile(p); err != nil {
			return errorf(stderr, "%v", err)
		}
		key, err := readKey(*keyPath, ed25519.PrivateKeySize)
		if err != nil {
			return errorf(stderr, "-key: %v", err)
		}
		b := bundle.Bundle{Version: *version, Created: time.Now().UTC(), Policy: p}
		for _, f := range edmFiles {
			d, err := os.ReadFile(f)
			if err != nil {
				return errorf(stderr, "%v", err)
			}
			b.EDM = append(b.EDM, bundle.EDMIndex{Data: d})
		}
		for _, f := range fpFiles {
			d, err := os.ReadFile(f)
			if err != nil {
				return errorf(stderr, "%v", err)
			}
			b.Fingerprints = append(b.Fingerprints, bundle.FingerprintIndex{Data: d})
		}
		if _, err := hephaestus.CompileBundle(b); err != nil {
			return errorf(stderr, "%v", err)
		}
		data, err := bundle.Seal(b, ed25519.PrivateKey(key))
		if err != nil {
			return errorf(stderr, "%v", err)
		}
		if *out == "" {
			stdout.Write(append(data, '\n'))
			return exitOK
		}
		if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
			return errorf(stderr, "%v", err)
		}
		return exitOK

	case "verify":
		fl := flag.NewFlagSet("bundle verify", flag.ContinueOnError)
		fl.SetOutput(stderr)
		pubPath := fl.String("pubkey", "", "public key file from bundle keygen")
		if err := fl.Parse(args[1:]); err != nil {
			return exitUsage
		}
		if fl.NArg() != 1 {
			fmt.Fprintln(stderr, "usage: hephaestus bundle verify -pubkey NAME.pub FILE")
			return exitUsage
		}
		pub, err := readKey(*pubPath, ed25519.PublicKeySize)
		if err != nil {
			return errorf(stderr, "-pubkey: %v", err)
		}
		data, err := os.ReadFile(fl.Arg(0))
		if err != nil {
			return errorf(stderr, "%v", err)
		}
		b, err := bundle.Open(data, ed25519.PublicKey(pub))
		if err != nil {
			return errorf(stderr, "%v", err)
		}
		if _, err := hephaestus.CompileBundle(b); err != nil {
			return errorf(stderr, "%v", err)
		}
		fmt.Fprintf(stdout, "ok: version %s, policy %q, %d rules, %d edm and %d fingerprint indexes, created %s\n",
			b.Version, b.Policy.Name, len(b.Policy.Rules), len(b.EDM), len(b.Fingerprints), b.Created.Format(time.RFC3339))
		return exitOK
	}
	fmt.Fprintf(stderr, "hephaestus bundle: unknown subcommand %q\n", args[0])
	return exitUsage
}
