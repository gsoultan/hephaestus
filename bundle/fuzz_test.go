package bundle

import (
	"crypto/ed25519"
	"os"
	"testing"
)

func FuzzOpen(f *testing.F) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if data, err := os.ReadFile("testdata/v1.bundle"); err == nil {
		f.Add(data)
	}
	f.Add([]byte(`{"format":1,"payload":"e30=","signature":"AA=="}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		Open(data, pub) // must not panic
	})
}
