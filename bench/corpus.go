// Package bench scores the built-in detectors on a labeled corpus. The corpus
// is generated deterministically from a seed at run time, so no real or
// secret-shaped values are committed to the repository. Each document mixes
// filler prose, labeled sensitive values in realistic context, and near-miss
// values that a sloppy detector would flag: failed checksums, documentation
// placeholders, private IP addresses, test card numbers and the like.
package bench

import (
	"fmt"
	"math/rand/v2"
	"strings"
)

// Label marks a sensitive value the engine must find.
type Label struct {
	Detector   string
	Start, End int
}

// Doc is one corpus document.
type Doc struct {
	Text   string
	Labels []Label
}

// gen produces one positive in context, or one near miss.
type gen struct {
	detector string
	pos      func(r *rand.Rand) (prefix, value, suffix string)
	neg      func(r *rand.Rand) string
}

// Generate returns n documents built from seed. The same seed always gives
// the same corpus.
func Generate(seed uint64, n int) []Doc {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	docs := make([]Doc, 0, n)
	for range n {
		var b strings.Builder
		var labels []Label
		parts := 3 + r.IntN(6)
		for range parts {
			b.WriteString(filler[r.IntN(len(filler))])
			b.WriteString(" ")
			g := gens[r.IntN(len(gens))]
			if r.IntN(3) == 0 && g.neg != nil {
				b.WriteString(g.neg(r))
			} else {
				pre, val, suf := g.pos(r)
				b.WriteString(pre)
				start := b.Len()
				b.WriteString(val)
				labels = append(labels, Label{Detector: g.detector, Start: start, End: b.Len()})
				b.WriteString(suf)
			}
			b.WriteString(".\n")
		}
		docs = append(docs, Doc{Text: b.String(), Labels: labels})
	}
	return docs
}

// Detectors lists the detectors the corpus covers.
func Detectors() []string {
	out := make([]string, len(gens))
	for i, g := range gens {
		out[i] = g.detector
	}
	return out
}

var filler = []string{
	"Thanks for the quick turnaround on the quarterly review",
	"Please find the notes from Tuesday's planning meeting below",
	"The deploy finished at 14:05 and the dashboards look normal",
	"Version 2.4.1 ships with the new export button",
	"Order 88231 was delivered on 2024-03-12 to the warehouse",
	"Our support line is open from 9 to 5 on weekdays",
	"I pasted the error into the chat and it suggested a fix",
	"Ticket 4471 is waiting on the vendor",
	"The build on commit 9f3c2e1 is green again",
	"Lunch is at noon in room 3B",
}

const (
	upper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lower  = "abcdefghijklmnopqrstuvwxyz"
	digits = "0123456789"
	alnum  = upper + lower + digits
	hexLow = "0123456789abcdef"
	b32    = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
)

func pick(r *rand.Rand, set string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = set[r.IntN(len(set))]
	}
	return string(b)
}

func one(r *rand.Rand, xs ...string) string { return xs[r.IntN(len(xs))] }

// luhnComplete appends the Luhn check digit to body.
func luhnComplete(body string) string {
	sum := 0
	for i := len(body) - 1; i >= 0; i-- {
		d := int(body[i] - '0')
		if (len(body)-1-i)%2 == 0 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return body + string(rune('0'+(10-sum%10)%10))
}

func card(r *rand.Rand) string {
	switch r.IntN(3) {
	case 0:
		return luhnComplete("4" + pick(r, digits, 14))
	case 1:
		return luhnComplete(fmt.Sprint(51+r.IntN(5)) + pick(r, digits, 13))
	}
	return luhnComplete(one(r, "34", "37") + pick(r, digits, 12))
}

func groupCard(r *rand.Rand, c string) string {
	if len(c) != 16 || r.IntN(2) == 0 {
		return c
	}
	sep := one(r, " ", "-")
	return c[:4] + sep + c[4:8] + sep + c[8:12] + sep + c[12:]
}

func flipLast(s string) string {
	last := s[len(s)-1]
	return s[:len(s)-1] + string(rune('0'+(int(last-'0')+1)%10))
}

func ssn(r *rand.Rand) string {
	area := 1 + r.IntN(665)
	for area == 666 || area == 78 || area == 123 {
		area = 1 + r.IntN(665)
	}
	return fmt.Sprintf("%03d-%02d-%04d", area, 1+r.IntN(99), 1+r.IntN(9999))
}

// iban builds a German IBAN with valid mod-97 check digits.
func iban(r *rand.Rand) string {
	bban := pick(r, digits, 18)
	// Move "DE00" to the end, letters as numbers: D=13, E=14.
	num := bban + "131400"
	rem := 0
	for _, c := range num {
		rem = (rem*10 + int(c-'0')) % 97
	}
	return fmt.Sprintf("DE%02d%s", 98-rem, bban)
}

// aba builds a routing number with a Federal Reserve prefix and a valid
// 3-7-1 checksum.
func aba(r *rand.Rand) string {
	d := one(r, "02", "03", "04", "05", "06", "07", "08", "09", "11", "12", "21", "22", "26", "31", "32") + pick(r, digits, 6)
	w := []int{3, 7, 1, 3, 7, 1, 3, 7}
	sum := 0
	for i, c := range d {
		sum += w[i] * int(c-'0')
	}
	return d + string(rune('0'+(10-sum%10)%10))
}

func cpf(r *rand.Rand) string {
	for {
		d := pick(r, digits, 9)
		if strings.Count(d, d[:1]) == 9 {
			continue
		}
		calc := func(s string) byte {
			sum := 0
			for i, c := range s {
				sum += int(c-'0') * (len(s) + 1 - i)
			}
			v := sum * 10 % 11
			if v == 10 {
				v = 0
			}
			return byte('0' + v)
		}
		d1 := d + string(calc(d))
		full := d1 + string(calc(d1))
		return full[:3] + "." + full[3:6] + "." + full[6:9] + "-" + full[9:]
	}
}

func publicIP(r *rand.Rand) string {
	return fmt.Sprintf("%d.%d.%d.%d", one4(r, 34, 52, 104, 151), 1+r.IntN(250), r.IntN(256), 1+r.IntN(254))
}

func one4(r *rand.Rand, xs ...int) int { return xs[r.IntN(len(xs))] }

func email(r *rand.Rand) string {
	return pick(r, lower, 3+r.IntN(6)) + one(r, ".", "_", "") + pick(r, lower, 2+r.IntN(6)) +
		"@" + pick(r, lower, 4+r.IntN(6)) + one(r, ".com", ".io", ".co.uk", ".net")
}

// kv wraps a value as a config assignment or a sentence.
func kv(r *rand.Rand, name, value string) (string, string, string) {
	if r.IntN(2) == 0 {
		return name + "=", value, ""
	}
	return "here is the " + strings.ToLower(strings.ReplaceAll(name, "_", " ")) + ": ", value, " please keep it safe"
}

var gens = []gen{
	{"pii.street_address",
		func(r *rand.Rand) (string, string, string) {
			return one(r, "ship to ", "billing address: ", "she lives at ", "alamat: "),
				one(r,
					fmt.Sprintf("%d %s %s", 1+r.IntN(9800), one(r, "Evergreen", "Maple", "Harbor View", "Oak Hill", "Church"), one(r, "Street", "Road", "Ave", "Lane", "Drive")),
					fmt.Sprintf("%d %s Street, London %s", 1+r.IntN(300), one(r, "Baker", "Fleet", "Regent"), one(r, "NW1 6XE", "EC4A 2BB", "W1B 4DY")),
					fmt.Sprintf("Jl. %s No. %d", one(r, "Sudirman", "Gatot Subroto", "Merdeka Barat"), 1+r.IntN(200)),
					fmt.Sprintf("%sstraße %d, %d Berlin", one(r, "Haupt", "Linden", "Garten"), 1+r.IntN(120), 10115+r.IntN(900))),
				""
		},
		func(r *rand.Rand) string {
			return one(r, fmt.Sprintf("we drove %d miles on the highway", 10+r.IntN(500)),
				fmt.Sprintf("Section %d of the road map", 1+r.IntN(9)), "jalan-jalan ke mall")
		}},
	{"health.condition",
		func(r *rand.Rand) (string, string, string) {
			return one(r, "patient diagnosed with ", "history of ", "she is being treated for "),
				one(r, "type 2 diabetes", "HIV", "bipolar disorder", "breast cancer", "epilepsy", "major depressive disorder"), ""
		},
		func(r *rand.Rand) string {
			return one(r, "a stroke of luck for the team", "the cancer of bureaucracy", "diabetes awareness week starts")
		}},
	{"health.icd10_code",
		func(r *rand.Rand) (string, string, string) {
			return one(r, "diagnosis ", "ICD-10 ", "dx "), one(r, "E11.9", "F32.1", "J45.909", "I10", "C50.912", "G40.909"), ""
		},
		func(r *rand.Rand) string {
			return one(r, "room E11 on floor 2", "flight F32 delayed", "seat C50 by the window")
		}},
	{"pci.card_number",
		func(r *rand.Rand) (string, string, string) {
			return one(r, "Card: ", "paid with card ", "visa ", "charge the card "), groupCard(r, card(r)), one(r, " exp 09/28", "", " for the refund")
		},
		func(r *rand.Rand) string {
			return one(r, "order number ", "invoice ") + flipLast(card(r)) +
				one(r, "", " (test card 4111 1111 1111 1111)")
		}},
	{"gov_id.us_ssn",
		func(r *rand.Rand) (string, string, string) {
			return one(r, "SSN ", "social security number: ", "her SSN is "), ssn(r), ""
		},
		func(r *rand.Rand) string {
			return "SSN " + one(r, "000", "666", "9"+pick(r, digits, 2)) + "-" + pick(r, "123456789", 2) + "-" + pick(r, "123456789", 4)
		}},
	{"financial.iban",
		func(r *rand.Rand) (string, string, string) { return one(r, "IBAN ", "wire it to "), iban(r), "" },
		func(r *rand.Rand) string { return "reference " + flipLast(iban(r)) }},
	{"financial.us_routing_number",
		func(r *rand.Rand) (string, string, string) { return one(r, "routing number ", "ABA: "), aba(r), "" },
		func(r *rand.Rand) string { return "tracking " + aba(r) + " shipped" }},
	{"gov_id.br_cpf",
		func(r *rand.Rand) (string, string, string) { return "CPF ", cpf(r), "" },
		func(r *rand.Rand) string { return "CPF " + flipLast(cpf(r)) }},
	{"pii.email",
		func(r *rand.Rand) (string, string, string) {
			return one(r, "contact ", "email me at ", "cc: "), email(r), one(r, " today", "")
		},
		func(r *rand.Rand) string {
			return one(r, "user@example.com", "import lodash@4.17.21", "icon@2x.png", "noreply@example.org")
		}},
	{"network.ipv4_address",
		func(r *rand.Rand) (string, string, string) {
			return one(r, "server ip ", "remote addr: "), publicIP(r), ""
		},
		func(r *rand.Rand) string {
			return one(r, "ip 127.0.0.1", "bind 0.0.0.0", fmt.Sprintf("multicast %d.1.2.3", 224+r.IntN(16)))
		}},
	{"secret.aws_access_key_id",
		func(r *rand.Rand) (string, string, string) {
			return kv(r, "AWS_ACCESS_KEY_ID", one(r, "AKIA", "ASIA")+pick(r, b32, 16))
		},
		func(r *rand.Rand) string { return "AKIA" + "IOSFODNN7EXAMPLE in the docs" }},
	{"secret.github_token",
		func(r *rand.Rand) (string, string, string) { return kv(r, "GITHUB_TOKEN", "ghp_"+pick(r, alnum, 36)) },
		func(r *rand.Rand) string { return "GITHUB_TOKEN=ghp_" + strings.Repeat("x", 36) }},
	{"secret.gitlab_token",
		func(r *rand.Rand) (string, string, string) { return kv(r, "GITLAB_TOKEN", "glpat-"+pick(r, alnum, 20)) },
		func(r *rand.Rand) string { return "GITLAB_TOKEN=glpat-" + "your-token-goes-here" }},
	{"secret.slack_token",
		func(r *rand.Rand) (string, string, string) {
			return kv(r, "SLACK_BOT_TOKEN", "xoxb-"+pick(r, digits, 11)+"-"+pick(r, digits, 12)+"-"+pick(r, alnum, 24))
		},
		func(r *rand.Rand) string { return "SLACK_BOT_TOKEN=xoxb-" + "your-token-here" }},
	{"secret.stripe_live_key",
		func(r *rand.Rand) (string, string, string) {
			return kv(r, "STRIPE_KEY", "sk_"+"live_"+pick(r, alnum, 24))
		},
		func(r *rand.Rand) string { return "STRIPE_KEY=sk_" + "test_" + pick(r, alnum, 24) }},
	{"secret.google_api_key",
		func(r *rand.Rand) (string, string, string) {
			return kv(r, "GOOGLE_API_KEY", "AIza"+pick(r, alnum+"_-", 35))
		},
		nil},
	{"secret.openai_api_key",
		func(r *rand.Rand) (string, string, string) {
			return kv(r, "OPENAI_API_KEY", "sk-"+"proj-"+pick(r, alnum, 64))
		},
		func(r *rand.Rand) string { return "OPENAI_API_KEY=sk-" + "proj-" + strings.Repeat("x", 48) }},
	{"secret.anthropic_api_key",
		func(r *rand.Rand) (string, string, string) {
			return kv(r, "ANTHROPIC_API_KEY", "sk-"+"ant-api03-"+pick(r, alnum+"_-", 95))
		},
		nil},
	{"secret.npm_token",
		func(r *rand.Rand) (string, string, string) { return kv(r, "NPM_TOKEN", "npm_"+pick(r, alnum, 36)) },
		nil},
	{"secret.connection_string",
		func(r *rand.Rand) (string, string, string) {
			return "DATABASE_URL=", one(r, "postgres", "mysql", "mongodb") + "://app:" + pick(r, alnum, 14) + "@db.internal:5432/orders", ""
		},
		func(r *rand.Rand) string {
			return one(r, "postgres://user:password@localhost/db", "postgres://app:${DB_PASS}@db/orders", "see https://github.com/acme/repo")
		}},
	{"secret.generic_assignment",
		func(r *rand.Rand) (string, string, string) {
			return one(r, `password = "`, `"client_secret": "`, `api_key: "`), pick(r, alnum+"@#%", 18), `"`
		},
		func(r *rand.Rand) string {
			return one(r, `password = "changeme123"`, `password = "<your-password>"`, `api_key: "xxxxxxxxxxxx"`)
		}},
}
