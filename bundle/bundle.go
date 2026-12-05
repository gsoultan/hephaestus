// Package bundle is the file format the server uses to ship policies and
// indexes to engines: a versioned JSON envelope holding the policy, exact
// data match indexes and fingerprint indexes, signed with Ed25519. The
// engine only opens and verifies bundles; it never needs the private key.
//
// Format version 1 is frozen. docs/bundle-format.md specifies it, and a
// golden file in testdata must keep opening. Any change to what a reader
// must understand needs a new FormatVersion.
package bundle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/gsoultan/hephaestus/policy"
)

// FormatVersion is the bundle format this package writes and reads.
const FormatVersion = 1

// ErrSignature is returned when a bundle's signature does not verify.
var ErrSignature = errors.New("bundle: signature does not verify")

// Bundle is the content of a bundle file.
type Bundle struct {
	// Version identifies this bundle's content, for example a Git commit or
	// a server-side revision. It is reported with every scan result.
	Version string        `json:"version"`
	Created time.Time     `json:"created"`
	Policy  policy.Policy `json:"policy"`
	// EDM holds exact data match indexes, each the output of
	// edm.Index.MarshalBinary. Each becomes a detector "edm.<name>".
	EDM []EDMIndex `json:"edm,omitempty"`
	// Fingerprints holds fingerprint indexes, each the output of
	// fingerprint.Index.MarshalBinary. Each becomes a detector
	// "fingerprint.<name>".
	Fingerprints []FingerprintIndex `json:"fingerprints,omitempty"`
}

// EDMIndex is an exact data match index and its matching options.
type EDMIndex struct {
	Data       []byte `json:"data"`
	MinColumns int    `json:"min_columns,omitempty"`
	Window     int    `json:"window,omitempty"`
}

// FingerprintIndex is a fingerprint index and its matching options.
type FingerprintIndex struct {
	Data       []byte `json:"data"`
	MinMatches int    `json:"min_matches,omitempty"`
}

type envelope struct {
	Format    int    `json:"format"`
	KeyID     string `json:"key_id"`
	Payload   string `json:"payload"`   // base64 of the Bundle JSON
	Signature string `json:"signature"` // base64 Ed25519 signature of the payload bytes
}

// KeyID derives a short identifier from a public key, so a reader can tell
// which key signed a bundle.
func KeyID(pub ed25519.PublicKey) string {
	return base64.RawURLEncoding.EncodeToString(pub[:8])
}

// Seal serializes and signs b.
func Seal(b Bundle, priv ed25519.PrivateKey) ([]byte, error) {
	payload, err := json.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	env := envelope{
		Format:    FormatVersion,
		KeyID:     KeyID(priv.Public().(ed25519.PublicKey)),
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload)),
	}
	return json.MarshalIndent(env, "", "  ")
}

// Open verifies data against any of the trusted public keys and returns the
// bundle. The policy inside is parsed but not compiled.
func Open(data []byte, trusted ...ed25519.PublicKey) (Bundle, error) {
	var env envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return Bundle{}, fmt.Errorf("bundle: %w", err)
	}
	if env.Format != FormatVersion {
		return Bundle{}, fmt.Errorf("bundle: format %d, want %d", env.Format, FormatVersion)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return Bundle{}, fmt.Errorf("bundle: payload: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil {
		return Bundle{}, fmt.Errorf("bundle: signature: %w", err)
	}
	ok := false
	for _, k := range trusted {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, payload, sig) {
			ok = true
			break
		}
	}
	if !ok {
		return Bundle{}, ErrSignature
	}
	// Unknown fields are an error: a field this reader would ignore could
	// be one that tightens the policy.
	var b Bundle
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return Bundle{}, fmt.Errorf("bundle: payload: %w", err)
	}
	return b, nil
}
