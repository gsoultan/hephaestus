package main

import (
	"encoding/csv"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/detect/edm"
	"github.com/gsoultan/hephaestus/detect/fingerprint"
)

// listFlag collects a repeated flag.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// indexOptions turns -edm and -fingerprints files into engine options.
func indexOptions(edmFiles, fpFiles []string) ([]hephaestus.Option, error) {
	var opts []hephaestus.Option
	for _, p := range edmFiles {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		x, err := edm.UnmarshalBinary(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		opts = append(opts, hephaestus.WithDetectors(edm.NewDetector(x, edm.Options{})))
	}
	for _, p := range fpFiles {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		x, err := fingerprint.UnmarshalBinary(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		opts = append(opts, hephaestus.WithDetectors(fingerprint.NewDetector(x, fingerprint.Options{})))
	}
	return opts, nil
}

// parseColumns reads "name:text,email:email,account:digits:primary".
func parseColumns(spec string) ([]edm.Column, error) {
	var cols []edm.Column
	for _, part := range strings.Split(spec, ",") {
		f := strings.Split(strings.TrimSpace(part), ":")
		if len(f) < 2 || len(f) > 3 || f[0] == "" {
			return nil, fmt.Errorf("column %q: want name:kind or name:kind:primary", part)
		}
		c := edm.Column{Name: f[0], Kind: edm.Kind(f[1])}
		if len(f) == 3 {
			if f[2] != "primary" {
				return nil, fmt.Errorf("column %q: third part must be \"primary\"", part)
			}
			c.Primary = true
		}
		cols = append(cols, c)
	}
	return cols, nil
}

func cmdEDM(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "build" {
		fmt.Fprintln(stderr, "usage: hephaestus edm build -name N -columns SPEC [-header] -out FILE.edm RECORDS.csv")
		return exitUsage
	}
	fl := flag.NewFlagSet("edm build", flag.ContinueOnError)
	fl.SetOutput(stderr)
	name := fl.String("name", "", "index name; the detector is edm.NAME (required)")
	spec := fl.String("columns", "", `columns in CSV order, such as "name:text,email:email,account:digits:primary"; kinds are text, email, digits, token`)
	header := fl.Bool("header", false, "the first CSV row is a header; skip it")
	out := fl.String("out", "", "output file (required)")
	if err := fl.Parse(args[1:]); err != nil {
		return exitUsage
	}
	if *name == "" || *spec == "" || *out == "" || fl.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: hephaestus edm build -name N -columns SPEC [-header] -out FILE.edm RECORDS.csv")
		return exitUsage
	}
	cols, err := parseColumns(*spec)
	if err != nil {
		return errorf(stderr, "%v", err)
	}
	f, err := os.Open(fl.Arg(0))
	if err != nil {
		return errorf(stderr, "%v", err)
	}
	defer f.Close()
	cr := csv.NewReader(f)
	cr.FieldsPerRecord = len(cols)
	rows, err := cr.ReadAll()
	if err != nil {
		return errorf(stderr, "%s: %v", fl.Arg(0), err)
	}
	if *header && len(rows) > 0 {
		rows = rows[1:]
	}
	x, err := edm.Build(*name, cols, rows, nil)
	if err != nil {
		return errorf(stderr, "%v", err)
	}
	data, _ := x.MarshalBinary()
	if err := os.WriteFile(*out, data, 0o600); err != nil {
		return errorf(stderr, "%v", err)
	}
	fmt.Fprintf(stdout, "wrote %s: %d records, %d values (keep this file as private as the records)\n", *out, x.Rows(), x.Entries())
	return exitOK
}

func cmdFingerprint(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "build" {
		fmt.Fprintln(stderr, "usage: hephaestus fingerprint build -name N [-mode prose|code] -out FILE.fp PATH...")
		return exitUsage
	}
	fl := flag.NewFlagSet("fingerprint build", flag.ContinueOnError)
	fl.SetOutput(stderr)
	name := fl.String("name", "", "index name; the detector is fingerprint.NAME (required)")
	mode := fl.String("mode", "prose", "prose for documents, code for source files")
	out := fl.String("out", "", "output file (required)")
	if err := fl.Parse(args[1:]); err != nil {
		return exitUsage
	}
	if *name == "" || *out == "" || fl.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: hephaestus fingerprint build -name N [-mode prose|code] -out FILE.fp PATH...")
		return exitUsage
	}
	var docs []fingerprint.Doc
	for _, root := range fl.Args() {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			docs = append(docs, fingerprint.Doc{Name: p, Text: data})
			return nil
		})
		if err != nil {
			return errorf(stderr, "%v", err)
		}
	}
	x, err := fingerprint.Build(*name, fingerprint.Mode(*mode), fingerprint.Params{}, docs, nil)
	if err != nil {
		return errorf(stderr, "%v", err)
	}
	data, _ := x.MarshalBinary()
	if err := os.WriteFile(*out, data, 0o600); err != nil {
		return errorf(stderr, "%v", err)
	}
	fmt.Fprintf(stdout, "wrote %s: %d documents\n", *out, len(x.Docs()))
	return exitOK
}
