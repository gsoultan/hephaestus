package fingerprint

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/gsoultan/hephaestus/detect"
)

const strategy = `Project Falcon: acquisition strategy for fiscal 2027.
We intend to acquire Northwind Logistics before the end of the second quarter,
paying no more than 4.2 times trailing revenue. The board approved a ceiling of
310 million dollars on March 3. Negotiations are led by the corporate
development team and must not be discussed outside the deal room. If the
target's warehouse leases cannot be assigned, we walk away. Integration starts
with the routing software, then the Rotterdam and Singapore hubs, and finally
the customer contracts, which renew in batches every January.`

const handler = `func (s *Server) chargeCard(ctx context.Context, req *ChargeRequest) (*Receipt, error) {
	if req.Amount <= 0 || req.Amount > s.limits.MaxCharge {
		return nil, errInvalidAmount
	}
	token, err := s.vault.Tokenize(ctx, req.CardNumber)
	if err != nil {
		return nil, fmt.Errorf("tokenize: %w", err)
	}
	return s.gateway.Charge(ctx, token, req.Amount, req.Currency)
}`

func detectAll(d *Detector, text string) []detect.Candidate {
	var out []detect.Candidate
	d.Detect(context.Background(), &detect.Document{Text: []byte(text)}, func(c detect.Candidate) { out = append(out, c) })
	return out
}

func TestProseExcerpt(t *testing.T) {
	x, err := Build("deals", Prose, Params{}, []Doc{{Name: "falcon.docx", Text: []byte(strategy)}, {Name: "other.txt", Text: []byte(handler)}}, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	d := NewDetector(x, Options{})
	// An excerpt, re-wrapped, re-cased and with different punctuation,
	// pasted into a chat message.
	excerpt := "hey can you summarise this for me: " +
		strings.ToUpper("paying no more than 4.2 times trailing revenue") + " -- the board approved a ceiling of 310 million dollars on March 3; " +
		"negotiations are led by the\ncorporate development team and must not be discussed outside the deal room. thanks!"
	got := detectAll(d, excerpt)
	if len(got) != 1 {
		t.Fatalf("got %d candidates, want 1", len(got))
	}
	c := got[0]
	passage := excerpt[c.Start:c.End]
	if !strings.Contains(passage, "ceiling of 310 million") || strings.Contains(passage, "summarise") {
		t.Errorf("passage %q", passage)
	}
	if !strings.Contains(c.Evidence[0].Signal, "doc:falcon.docx") || d.ID() != "fingerprint.deals" {
		t.Errorf("evidence %+v id %s", c.Evidence, d.ID())
	}

	for _, miss := range []string{
		"We intend to acquire a new coffee machine for the office before the end of the quarter.",
		"the board approved a ceiling", // too short
		"",
	} {
		if got := detectAll(d, miss); len(got) != 0 {
			t.Errorf("%q: got %d candidates", miss, len(got))
		}
	}
}

func TestCodeReformatted(t *testing.T) {
	x, err := Build("payments", Code, Params{}, []Doc{{Name: "server/charge.go", Text: []byte(handler)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDetector(x, Options{})
	reformatted := "// pasted from the repo\n" + strings.Join(strings.Fields(handler), " ")
	if got := detectAll(d, reformatted); len(got) == 0 {
		t.Error("reformatted code not detected")
	}
	if got := detectAll(d, "func main() { fmt.Println(\"hello\") }"); len(got) != 0 {
		t.Errorf("unrelated code: %d candidates", len(got))
	}
}

func TestRoundTrip(t *testing.T) {
	x, _ := Build("deals", Prose, Params{K: 6, W: 4}, []Doc{{Name: "falcon", Text: []byte(strategy)}}, nil)
	data, _ := x.MarshalBinary()
	y, err := UnmarshalBinary(data)
	if err != nil {
		t.Fatal(err)
	}
	if y.Name() != "deals" || len(y.Docs()) != 1 || len(detectAll(NewDetector(y, Options{}), strategy)) == 0 {
		t.Fatal("round trip lost data")
	}
	for i := range data {
		if _, err := UnmarshalBinary(data[:i]); err == nil {
			t.Fatalf("truncated to %d bytes: no error", i)
		}
	}
}

func BenchmarkDetect64KB(b *testing.B) {
	var docs []Doc
	for i := range 1000 {
		docs = append(docs, Doc{Name: "doc", Text: []byte(strings.Repeat(strategy, 1) + strings.Repeat(" filler", i%50))})
	}
	x, _ := Build("deals", Prose, Params{}, docs, nil)
	d := NewDetector(x, Options{})
	var sb strings.Builder
	for sb.Len() < 64<<10 {
		sb.WriteString("The quarterly review went well and the team shipped the export button on time. ")
	}
	doc := &detect.Document{Text: []byte(sb.String())}
	b.SetBytes(int64(len(doc.Text)))
	for b.Loop() {
		d.Detect(context.Background(), doc, func(detect.Candidate) {})
	}
}

// TestFormatIsStable pins tokenizing, hashing, winnowing and encoding;
// see the matching test in package edm.
func TestFormatIsStable(t *testing.T) {
	x, _ := Build("deals", Prose, Params{}, []Doc{{Name: "falcon", Text: []byte(strategy)}}, []byte("golden key"))
	data, _ := x.MarshalBinary()
	if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != goldenFP {
		t.Errorf("index encoding changed: sha256 %s", got)
	}
}

const goldenFP = "0500f80ae77128a4100ca4d9a2b02ad640324732c39bcb8a3350e5d2bd817eb1"
