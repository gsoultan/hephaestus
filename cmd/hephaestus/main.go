// Command hephaestus scans files and text for sensitive data, redacts it,
// tests policies against golden cases, and builds signed policy bundles.
//
//	hephaestus scan [flags] PATH...      scan files or directories ("-" is stdin)
//	hephaestus redact [flags] PATH       print PATH with findings masked
//	hephaestus policy default            print the built-in policy
//	hephaestus policy test -policy P CASES
//	hephaestus detectors                 list built-in detectors
//	hephaestus bundle keygen -out NAME
//	hephaestus bundle build -policy P -key NAME.key -version V -out FILE
//	hephaestus bundle verify -pubkey NAME.pub FILE
//	hephaestus edm build -name N -columns SPEC -out FILE.edm RECORDS.csv
//	hephaestus fingerprint build -name N -out FILE.fp PATH...
package main

import (
	"fmt"
	"io"
	"os"
)

// Exit codes.
const (
	exitOK      = 0
	exitError   = 1
	exitUsage   = 2
	exitVerdict = 3 // scan found content at or above -fail-on
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "scan":
		return cmdScan(args[1:], stdin, stdout, stderr)
	case "redact":
		return cmdRedact(args[1:], stdin, stdout, stderr)
	case "policy":
		return cmdPolicy(args[1:], stdout, stderr)
	case "detectors":
		return cmdDetectors(stdout)
	case "bundle":
		return cmdBundle(args[1:], stdout, stderr)
	case "edm":
		return cmdEDM(args[1:], stdout, stderr)
	case "fingerprint":
		return cmdFingerprint(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return exitOK
	}
	fmt.Fprintf(stderr, "hephaestus: unknown command %q\n\n", args[0])
	usage(stderr)
	return exitUsage
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage: hephaestus <command> [flags]

commands:
  scan       scan files, directories or stdin ("-") and report findings
  redact     print a file with its findings masked
  policy     "default" prints the built-in policy; "test" runs golden cases
  detectors  list the built-in detectors
  bundle     "keygen", "build" and "verify" signed policy bundles
  edm        "build" an exact data match index from a CSV of records
  fingerprint "build" a fingerprint index of protected documents or code

Run "hephaestus <command> -h" for a command's flags.
`)
}

func errorf(w io.Writer, format string, a ...any) int {
	fmt.Fprintf(w, "hephaestus: "+format+"\n", a...)
	return exitError
}
