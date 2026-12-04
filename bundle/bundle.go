// Package bundle is the file format the server uses to ship policies to
// engines: a versioned JSON envelope holding the policy, signed with
// Ed25519. The engine only opens and verifies bundles; it never needs the
// private key.
package bundle

import (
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
	var b Bundle
	if err := json.Unmarshal(payload, &b); err != nil {
		return Bundle{}, fmt.Errorf("bundle: payload: %w", err)
	}
	return b, nil
}
