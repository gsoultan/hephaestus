package bundle

import (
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
	tampered := append([]byte(nil), data...)
	for i := range tampered {
		if tampered[i] == 'A' {
			tampered[i] = 'B'
			break
		}
	}
	if _, err := Open(tampered, pub); err == nil {
		t.Error("tampered bundle opened without error")
	}
}
