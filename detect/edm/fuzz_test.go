package edm

import (
	"context"
	"testing"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
)

func FuzzUnmarshal(f *testing.F) {
	x, err := Build("c", []Column{{Name: "name", Kind: Text}, {Name: "email", Kind: Email}}, [][]string{{"Dana Reed", "dana@northwind.example"}}, []byte("k"))
	if err != nil {
		f.Fatal(err)
	}
	data, _ := x.MarshalBinary()
	f.Add(data)
	f.Fuzz(func(t *testing.T, data []byte) {
		x, err := UnmarshalBinary(data)
		if err != nil {
			return
		}
		// An index that loads must also scan without panicking.
		d := NewDetector(x, Options{})
		text := []byte("Dana Reed dana@northwind.example")
		d.Detect(context.Background(), &detect.Document{Text: text, Lower: pattern.Lower(nil, text)}, func(detect.Candidate) {})
	})
}
