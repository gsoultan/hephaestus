package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/bundle"
	"github.com/gsoultan/hephaestus/policy"
	"gopkg.in/yaml.v3"
)

// engineFlags are the flags every command that builds an engine shares.
type engineFlags struct {
	policy, bundle, pubkey string
	channel, destination   string
	tokenKey               string
	edm, fingerprints      listFlag
}

func (f *engineFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.policy, "policy", "", "policy file, JSON or YAML (default: the built-in policy)")
	fs.StringVar(&f.bundle, "bundle", "", "signed bundle file, instead of -policy")
	fs.StringVar(&f.pubkey, "pubkey", "", "public key file that signed -bundle")
	fs.StringVar(&f.channel, "channel", "file", "channel: prompt, response, tool_call, upload, paste, email, message, file, code")
	fs.StringVar(&f.destination, "destination", "", "destination name, such as chatgpt.com or mcp:github")
	fs.StringVar(&f.tokenKey, "token-key", "", "key for token masks (default: random per run)")
	fs.Var(&f.edm, "edm", "exact data match index from \"edm build\" (repeatable)")
	fs.Var(&f.fingerprints, "fingerprints", "fingerprint index from \"fingerprint build\" (repeatable)")
}

func (f *engineFlags) engine() (*hephaestus.Engine, error) {
	var opts []hephaestus.Option
	if f.tokenKey != "" {
		opts = append(opts, hephaestus.WithTokenKey([]byte(f.tokenKey)))
	}
	idx, err := indexOptions(f.edm, f.fingerprints)
	if err != nil {
		return nil, err
	}
	opts = append(opts, idx...)
	if f.bundle != "" {
		if f.policy != "" {
			return nil, fmt.Errorf("use -policy or -bundle, not both")
		}
		pub, err := readKey(f.pubkey, ed25519.PublicKeySize)
		if err != nil {
			return nil, fmt.Errorf("-pubkey: %w", err)
		}
		data, err := os.ReadFile(f.bundle)
		if err != nil {
			return nil, err
		}
		b, err := bundle.Open(data, ed25519.PublicKey(pub))
		if err != nil {
			return nil, err
		}
		return hephaestus.CompileBundle(b, opts...)
	}
	p, err := loadPolicy(f.policy)
	if err != nil {
		return nil, err
	}
	return hephaestus.Compile(p, opts...)
}

// loadPolicy reads a JSON or YAML policy, or returns the default for "".
func loadPolicy(path string) (policy.Policy, error) {
	if path == "" {
		return policy.Default(), nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return policy.Policy{}, err
	}
	if ext := strings.ToLower(filepath.Ext(path)); ext == ".yaml" || ext == ".yml" {
		var v any
		if err := yaml.Unmarshal(data, &v); err != nil {
			return policy.Policy{}, fmt.Errorf("%s: %w", path, err)
		}
		if data, err = json.Marshal(v); err != nil {
			return policy.Policy{}, fmt.Errorf("%s: %w", path, err)
		}
	}
	p, err := policy.Parse(data)
	if err != nil {
		return policy.Policy{}, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

func readKey(path string, size int) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("no key file given")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(key) != size {
		return nil, fmt.Errorf("%s: key is %d bytes, want %d", path, len(key), size)
	}
	return key, nil
}

type fileResult struct {
	Path string `json:"path"`
	hephaestus.Result
}

func cmdScan(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("scan", flag.ContinueOnError)
	fl.SetOutput(stderr)
	var ef engineFlags
	ef.register(fl)
	format := fl.String("format", "text", "output format: text or json (one JSON object per line)")
	failOn := fl.String("fail-on", "", "exit with status 3 if any verdict is at least this: coach, redact or block")
	showValues := fl.Bool("show-values", false, "print matched values in text output (they are masked by default)")
	if err := fl.Parse(args); err != nil {
		return exitUsage
	}
	if fl.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: hephaestus scan [flags] PATH...  (\"-\" reads stdin)")
		return exitUsage
	}
	threshold := -1
	if *failOn != "" {
		a := policy.Action(*failOn)
		if a.Rank() == 0 {
			return errorf(stderr, "-fail-on must be coach, redact or block")
		}
		threshold = a.Rank()
	}
	eng, err := ef.engine()
	if err != nil {
		return errorf(stderr, "%v", err)
	}
	ctx := context.Background()
	worst := 0
	scanOne := func(path string, content []byte) error {
		in := hephaestus.Input{
			Content:     content,
			Channel:     hephaestus.Channel(ef.channel),
			Destination: hephaestus.Destination(ef.destination),
			MediaType:   mediaType(path),
		}
		res, err := eng.Scan(ctx, in)
		if err != nil {
			if hephaestus.CodeOf(err) == hephaestus.CodeUnsupportedMedia {
				return nil // skip binary formats this version cannot read
			}
			return fmt.Errorf("%s: %w", path, err)
		}
		worst = max(worst, res.Verdict.Rank())
		if *format == "json" {
			return json.NewEncoder(stdout).Encode(fileResult{Path: path, Result: res})
		}
		printText(stdout, path, content, res, *showValues)
		return nil
	}
	for _, arg := range fl.Args() {
		if arg == "-" {
			content, err := io.ReadAll(stdin)
			if err != nil {
				return errorf(stderr, "stdin: %v", err)
			}
			if err := scanOne("<stdin>", content); err != nil {
				return errorf(stderr, "%v", err)
			}
			continue
		}
		err := filepath.WalkDir(arg, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if p != arg && (d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "vendor") {
					return filepath.SkipDir
				}
				return nil
			}
			content, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return scanOne(p, content)
		})
		if err != nil {
			return errorf(stderr, "%v", err)
		}
	}
	if threshold > 0 && worst >= threshold {
		return exitVerdict
	}
	return exitOK
}

func printText(w io.Writer, path string, content []byte, res hephaestus.Result, showValues bool) {
	if len(res.Findings) == 0 {
		return
	}
	fmt.Fprintf(w, "%s: %s", path, res.Verdict)
	if len(res.Rules) > 0 {
		fmt.Fprintf(w, " (%s)", strings.Join(res.Rules, ", "))
	}
	fmt.Fprintln(w)
	for _, f := range res.Findings {
		if f.Encoded {
			where := f.Location
			if where == "" {
				where = fmt.Sprintf("encoded data at bytes %d-%d", f.Span.Start, f.Span.End)
			}
			fmt.Fprintf(w, "  %-12s %-34s %.2f\n", where, f.Detector, f.Confidence)
			continue
		}
		line := 1 + strings.Count(string(content[:f.Span.Start]), "\n")
		val := maskValue(string(content[f.Span.Start:f.Span.End]))
		if showValues {
			val = string(content[f.Span.Start:f.Span.End])
		}
		fmt.Fprintf(w, "  line %-7d %-34s %.2f  %s\n", line, f.Detector, f.Confidence, val)
	}
}

// maskValue shows enough of a value to find it, not enough to leak it.
func maskValue(s string) string {
	if len(s) > 60 {
		s = s[:60]
	}
	if len(s) <= 6 {
		return strings.Repeat("*", len(s))
	}
	return s[:2] + strings.Repeat("*", len(s)-4) + s[len(s)-2:]
}

// mediaType returns the media type to declare for a file. Text, PDF,
// Office and zip files are recognised from their content, so only formats
// the engine cannot read are named, which makes the scan skip them.
func mediaType(path string) string {
	switch ext := strings.ToLower(filepath.Ext(path)); ext {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff":
		return "image/" + strings.TrimPrefix(ext, ".")
	case ".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".a", ".class", ".wasm", ".doc", ".xls", ".ppt":
		return "application/octet-stream"
	}
	return ""
}

func cmdRedact(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("redact", flag.ContinueOnError)
	fl.SetOutput(stderr)
	var ef engineFlags
	ef.register(fl)
	if err := fl.Parse(args); err != nil {
		return exitUsage
	}
	if fl.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: hephaestus redact [flags] PATH  (\"-\" reads stdin)")
		return exitUsage
	}
	eng, err := ef.engine()
	if err != nil {
		return errorf(stderr, "%v", err)
	}
	var content []byte
	if p := fl.Arg(0); p == "-" {
		content, err = io.ReadAll(stdin)
	} else {
		content, err = os.ReadFile(p)
	}
	if err != nil {
		return errorf(stderr, "%v", err)
	}
	in := hephaestus.Input{Content: content, Channel: hephaestus.Channel(ef.channel), Destination: hephaestus.Destination(ef.destination)}
	res, err := eng.Scan(context.Background(), in)
	if err != nil {
		return errorf(stderr, "%v", err)
	}
	out, err := eng.Redact(in, res)
	if err != nil {
		return errorf(stderr, "%v", err)
	}
	stdout.Write(out)
	if res.Verdict == hephaestus.Block {
		fmt.Fprintf(stderr, "hephaestus: verdict is block (%s); masked output printed anyway\n", strings.Join(res.Rules, ", "))
	}
	return exitOK
}
