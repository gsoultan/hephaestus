package hephaestus_test

import (
	"context"
	"crypto/ed25519"
	"testing"

	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/bundle"
	"github.com/gsoultan/hephaestus/detect/edm"
	"github.com/gsoultan/hephaestus/detect/fingerprint"
	"github.com/gsoultan/hephaestus/policy"
)

func TestBundleWithIndexes(t *testing.T) {
	x, err := edm.Build("customers", []edm.Column{
		{Name: "name", Kind: edm.Text},
		{Name: "email", Kind: edm.Email},
		{Name: "account", Kind: edm.Digits, Primary: true},
	}, [][]string{
		{"Dana Reed", "dana@northwind.example", "7700-1234-5678"},
		{"Arif Santoso", "arif@contoso.example", "7700-9999-0001"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	edmData, _ := x.MarshalBinary()
	fp, err := fingerprint.Build("deals", fingerprint.Prose, fingerprint.Params{}, []fingerprint.Doc{{
		Name: "falcon.docx",
		Text: []byte("We intend to acquire Northwind Logistics before the end of the second quarter, paying no more than 4.2 times trailing revenue, with a ceiling of 310 million dollars approved by the board."),
	}}, []byte("fixed test key"))
	if err != nil {
		t.Fatal(err)
	}
	fpData, _ := fp.MarshalBinary()

	p := policy.Policy{Version: 1, Name: "indexes", Detectors: policy.Selection{Enable: []string{"category:edm", "category:fingerprint"}},
		Rules: []policy.Rule{
			{ID: "block-customer-records", When: policy.Condition{Detectors: []string{"edm.customers"}}, Action: policy.Block},
			{ID: "block-deal-docs", When: policy.Condition{Detectors: []string{"category:fingerprint"}}, Action: policy.Block},
		}}
	pub, priv, _ := ed25519.GenerateKey(nil)
	sealed, err := bundle.Seal(bundle.Bundle{Version: "v7", Policy: p,
		EDM:          []bundle.EDMIndex{{Data: edmData}},
		Fingerprints: []bundle.FingerprintIndex{{Data: fpData, MinMatches: 2}},
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	b, err := bundle.Open(sealed, pub)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := hephaestus.CompileBundle(b)
	if err != nil {
		t.Fatal(err)
	}
	if ids := eng.Detectors(); len(ids) != 2 {
		t.Fatalf("detectors %v, want the two index detectors", ids)
	}
	for _, c := range []struct {
		text, rule string
	}{
		{"Please refund Dana Reed (dana@northwind.example).", "block-customer-records"},
		{"Account 7700 1234 5678 is overdue.", "block-customer-records"},
		{"summarise: we intend to acquire Northwind Logistics before the end of the second quarter, paying no more than 4.2 times trailing revenue, with a ceiling of 310 million dollars approved by the board", "block-deal-docs"},
		{"Dana is out today.", ""},
	} {
		res, err := eng.Scan(context.Background(), hephaestus.Input{Content: []byte(c.text), Channel: hephaestus.ChannelPrompt})
		if err != nil {
			t.Fatal(err)
		}
		if c.rule == "" && res.Verdict != hephaestus.Allow || c.rule != "" && (len(res.Rules) != 1 || res.Rules[0] != c.rule) {
			t.Errorf("%q: verdict %s rules %v, want %q", c.text, res.Verdict, res.Rules, c.rule)
		}
	}

	bad := b
	bad.EDM = []bundle.EDMIndex{{Data: []byte("nope")}}
	if _, err := hephaestus.CompileBundle(bad); hephaestus.CodeOf(err) != hephaestus.CodeInvalidBundle {
		t.Errorf("corrupt index: err %v", err)
	}
}
