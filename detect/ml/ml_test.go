package ml_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/detect/ml"
	"github.com/gsoultan/hephaestus/policy"
)

// fakeModel labels a fixed word, standing in for a real model.
type fakeModel struct {
	word string
	err  error
}

func (f fakeModel) Entities(_ context.Context, text []byte) ([]ml.Entity, error) {
	if f.err != nil {
		return nil, f.err
	}
	var out []ml.Entity
	for off := 0; ; {
		i := bytes.Index(text[off:], []byte(f.word))
		if i < 0 {
			return out, nil
		}
		out = append(out, ml.Entity{Start: off + i, End: off + i + len(f.word), Label: "PERSON", Score: 0.8},
			ml.Entity{Start: off + i, End: off + i + len(f.word), Label: "ORG", Score: 0.9})
		off += i + len(f.word)
	}
}

func TestModelDetector(t *testing.T) {
	d, err := ml.NewDetector(fakeModel{word: "Ngozi Okafor"}, ml.Options{Name: "ner", Label: "PERSON", Support: []string{"patient"}})
	if err != nil {
		t.Fatal(err)
	}
	p := policy.Default()
	eng, err := hephaestus.Compile(p, hephaestus.WithDetectors(d))
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.Scan(context.Background(), hephaestus.Input{Content: []byte("patient Ngozi Okafor, room 12"), Channel: hephaestus.ChannelPrompt})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Detector != "ml.ner.PERSON" || res.Findings[0].Confidence < 0.85 {
		t.Fatalf("findings = %+v", res.Findings)
	}

	broken, _ := ml.NewDetector(fakeModel{err: errors.New("model down")}, ml.Options{Name: "ner", Label: "PERSON"})
	eng, _ = hephaestus.Compile(p, hephaestus.WithDetectors(broken))
	res, err = eng.Scan(context.Background(), hephaestus.Input{Content: []byte("card 4526 0181 5908 3012"), Channel: hephaestus.ChannelPrompt})
	if err != nil || len(res.Findings) != 1 {
		t.Fatalf("a model error must not stop the scan: %v %+v", err, res.Findings)
	}
	if _, err := ml.NewDetector(nil, ml.Options{Name: "x", Label: "y"}); err == nil {
		t.Error("nil model accepted")
	}
}
