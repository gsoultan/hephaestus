package bundle

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/gsoultan/hephaestus/policy"
)

func TestSealOpen(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	b := Bundle{Version: "rev-42", Created: time.Unix(1700000000, 0).UTC(), Policy: policy.Default()}
	data, err := Seal(b, priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(data, pub)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != "rev-42" || got.Policy.Name != "default" || len(got.Policy.Rules) != len(b.Policy.Rules) {
		t.Errorf("round trip lost data: %+v", got)
	}
}

func TestOpenRejectsWrongKeyAndTampering(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	other, _, _ := ed25519.GenerateKey(nil)
	data, _ := Seal(Bundle{Version: "1", Policy: policy.Default()}, priv)
	if _, err := Open(data, other); !errors.Is(err, ErrSignature) {
		t.Errorf("wrong key: got %v, want ErrSignature", err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	// Change one character inside the signed payload. (The key_id field
	// is an unsigned hint, so tampering there must not matter.)
	tampered := append([]byte(nil), data...)
	at := bytes.Index(tampered, []byte(`"payload": "`)) + len(`"payload": "`) + 40
	if tampered[at] == 'A' {
		tampered[at] = 'B'
	} else {
		tampered[at] = 'A'
	}
	if _, err := Open(tampered, pub); err == nil {
		t.Error("tampered bundle opened without error")
	}
}

// TestGoldenV1 opens a bundle written when format 1 was frozen. If this
// test fails, the change breaks engines in the field: bump FormatVersion
// and keep reading version 1 instead.
func TestGoldenV1(t *testing.T) {
	data, err := os.ReadFile("testdata/v1.bundle")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile("testdata/v1.pub")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(data, ed25519.PublicKey(pub))
	if err != nil {
		t.Fatal(err)
	}
	if b.Version != "golden-v1" || b.Policy.Name != "golden" || len(b.Policy.Rules) != 1 ||
		len(b.EDM) != 1 || string(b.EDM[0].Data) != "HEDM-placeholder" || b.EDM[0].MinColumns != 2 ||
		len(b.Fingerprints) != 1 || b.Fingerprints[0].MinMatches != 3 ||
		!b.Created.Equal(time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("golden bundle decoded as %+v", b)
	}
	if KeyID(ed25519.PublicKey(pub)) != "A6EHv_POEL4" {
		t.Errorf("key id derivation changed: %s", KeyID(ed25519.PublicKey(pub)))
	}
}

func TestUnknownPayloadFieldRejected(t *testing.T) {
	// A payload field this reader does not know must fail, not be ignored.
	_, priv, _ := ed25519.GenerateKey(nil)
	payload := []byte(`{"version":"x","created":"2026-12-05T00:00:00Z","policy":{"version":1,"name":"p","detectors":{},"rules":[]},"quarantine":true}`)
	env, _ := json.Marshal(envelope{Format: FormatVersion, KeyID: "k", Payload: base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))})
	if _, err := Open(env, priv.Public().(ed25519.PublicKey)); err == nil {
		t.Error("unknown field accepted")
	}
}
