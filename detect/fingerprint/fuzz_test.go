package fingerprint

import (
	"context"
	"testing"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
)

func FuzzUnmarshal(f *testing.F) {
	x, err := Build("d", Prose, Params{}, []Doc{{Name: "a", Text: []byte("we intend to acquire northwind logistics before the end of the second quarter")}}, []byte("k"))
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
		d := NewDetector(x, Options{})
		text := []byte("we intend to acquire northwind logistics before the end of the second quarter")
		d.Detect(context.Background(), &detect.Document{Text: text, Lower: pattern.Lower(nil, text)}, func(detect.Candidate) {})
	})
}
