package edm

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
)

var cols = []Column{
	{Name: "name", Kind: Text},
	{Name: "email", Kind: Email},
	{Name: "phone", Kind: Digits},
	{Name: "account", Kind: Digits, Primary: true},
	{Name: "member_id", Kind: Token},
}

func customers(n int) [][]string {
	first := []string{"Dana", "Arif", "Mei", "Lucas", "Sofia", "Kenji", "Amara", "Jonas"}
	last := []string{"Reed", "Santoso", "Chen", "Moreau", "Rossi", "Tanaka", "Okafor", "Berg"}
	rows := make([][]string, n)
	for i := range rows {
		f, l := first[i%len(first)], last[(i/len(first))%len(last)]
		rows[i] = []string{
			f + " " + l,
			fmt.Sprintf("%s.%s%d@example-mail.net", strings.ToLower(f), strings.ToLower(l), i),
			fmt.Sprintf("+1 (415) 555-%04d", i),
			fmt.Sprintf("7700-%04d-%04d", i/7, i*37%10000),
			fmt.Sprintf("MBR-%06X", i*7919),
		}
	}
	return rows
}

func scan(d *Detector, text string) []detect.Candidate {
	b := []byte(text)
	doc := detect.Document{Text: b, Lower: pattern.Lower(nil, b), Regions: pattern.Regions(nil, b), RegionsReady: true}
	var out []detect.Candidate
	d.Detect(context.Background(), &doc, func(c detect.Candidate) { out = append(out, c) })
	return out
}

func values(text string, cs []detect.Candidate) []string {
	var v []string
	for _, c := range cs {
		v = append(v, text[c.Start:c.End])
	}
	return v
}

func TestMatching(t *testing.T) {
	rows := customers(1000)
	x, err := Build("customers", cols, rows, []byte("test key"))
	if err != nil {
		t.Fatal(err)
	}
	d := NewDetector(x, Options{})
	r := rows[17] // Sofia Moreau? whatever row 17 is
	cases := []struct {
		name, text string
		want       int
	}{
		{"name and email", "Ticket from " + r[0] + " <" + r[1] + "> about a refund.", 2},
		{"email and phone, reformatted", "reach " + strings.ToUpper(r[1]) + " or 1-415-555-" + r[2][len(r[2])-4:], 2},
		{"primary column alone", "account " + strings.ReplaceAll(r[3], "-", " ") + " is overdue", 1},
		{"member id and name", r[4] + " belongs to " + strings.ToLower(r[0]), 2},
		{"name alone", "Meeting with " + r[0] + " tomorrow.", 0},
		{"values from two records", rows[18][0] + " wrote from " + r[1], 0},
		{"same record, too far apart", r[0] + strings.Repeat(" filler", 100) + " " + r[1], 0},
		{"unrelated", "nothing to see here, 415 555 0000 is the front desk", 0},
	}
	for _, c := range cases {
		got := scan(d, c.text)
		if len(got) != c.want {
			t.Errorf("%s: got %d %q, want %d", c.name, len(got), values(c.text, got), c.want)
		}
	}
	if d.ID() != "edm.customers" || d.Category() != detect.CategoryEDM {
		t.Errorf("id %s category %s", d.ID(), d.Category())
	}
}

func TestMarshalRoundTrip(t *testing.T) {
	rows := customers(200)
	x, _ := Build("crm", cols, rows, nil)
	data, err := x.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	y, err := UnmarshalBinary(data)
	if err != nil {
		t.Fatal(err)
	}
	if y.Name() != "crm" || y.Rows() != 200 || y.Entries() != x.Entries() || len(y.Columns()) != len(cols) {
		t.Fatalf("round trip changed the index")
	}
	text := rows[5][0] + " " + rows[5][1]
	if len(scan(NewDetector(y, Options{}), text)) != 2 {
		t.Error("decoded index does not match")
	}
	for i := range data {
		if _, err := UnmarshalBinary(data[:i]); err == nil {
			t.Fatalf("truncated to %d bytes: no error", i)
		}
	}
}

func TestBuildErrors(t *testing.T) {
	if _, err := Build("bad name", cols, nil, nil); err == nil {
		t.Error("name with a space accepted")
	}
	if _, err := Build("x", []Column{{Name: "a", Kind: "nope"}}, nil, nil); err == nil {
		t.Error("unknown kind accepted")
	}
	if _, err := Build("x", cols, [][]string{{"only one"}}, nil); err == nil {
		t.Error("short row accepted")
	}
}

func BenchmarkDetect64KB(b *testing.B) {
	rows := customers(100000)
	x, _ := Build("customers", cols, rows, nil)
	d := NewDetector(x, Options{})
	var sb strings.Builder
	for sb.Len() < 64<<10 {
		sb.WriteString("The quarterly review went well and the team shipped the export button. Call 415 555 0100 for help. ")
	}
	text := []byte(sb.String())
	doc := detect.Document{Text: text, Lower: pattern.Lower(nil, text), Regions: pattern.Regions(nil, text), RegionsReady: true}
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		d.Detect(context.Background(), &doc, func(detect.Candidate) {})
	}
}

// TestFormatIsStable pins the hashing, normalization and encoding. Indexes
// built by a server must keep matching in engines of any later version, so
// a change here needs a new format version.
func TestFormatIsStable(t *testing.T) {
	x, _ := Build("customers", cols, customers(20), []byte("golden key"))
	data, _ := x.MarshalBinary()
	if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != goldenEDM {
		t.Errorf("index encoding changed: sha256 %s", got)
	}
}

const goldenEDM = "bc2ed36b9a8d381172ea5a5d0170720415d441d0450b2273fcba12b19a1a12bf"
