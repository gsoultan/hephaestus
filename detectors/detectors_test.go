package detectors

import (
	"context"
	"strings"
	"testing"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
)

// Secret-shaped test values are split with + so that secret scanners,
// including GitHub push protection, do not flag this file. They are random
// and were never valid credentials.
const (
	ghToken     = "ghp_" + "f4VucSmEHgaKwVJ7faC9qEwjky40UVsWmflz"
	awsKeyID    = "AKIA" + "5EFR6EDT4SYWB5WK"
	awsSecret   = "O+HbkQfyy+KV5zjR3j1t" + "wdTKWTddB/XhkAS1voQG"
	slackToken  = "xoxb-" + "78666617603-137215901092-iG8XnBE3NnYJoQ9WmXeHH2fd"
	stripeKey   = "sk_" + "live_eeTFJGvVvQe1sKhBN88hXJsi"
	googleKey   = "AIza" + "DmLhuVtcqcYezdZ-tDDj8hYs5suKcNd8Zra"
	openaiKey   = "sk-" + "proj-9A9sKPxZ9W3qLy7zKUVQDT7S8sTQCBNR3YbDgbleph1QHt61QTC4XATWS8PHp9NH"
	anthropic   = "sk-" + "ant-api03-fYjFM5DI4pZj59fhZ5R1Py4oJe2JbmPTuSgR7cMy_UcU3zr1ZtoLuCr64CxqlIOdNKhiFXiQ2hzT-pLjHX2JiCLhKcIhP6B"
	sendgrid    = "SG." + "r1iQFeOUhGXZnnal5WisCg.EBCY8f5N3-ynbdrZRzsGQBJg3UHKwkflF6XUi5Ahuqp"
	npmToken    = "npm_" + "PC94TNWLAVYFeRgpMPgxAFQ0FJZlCZBTToOF"
	gitlabToken = "glpat-" + "l9h2wJq5ty4mYwUufJSu"
	hfToken     = "hf_" + "npJCtgobuszgIhwgkzBrlztrspOFBCIoXG"
	twilioKey   = "SK" + "ce107f80e222f828767efc2f91624a89"
	vaultToken  = "hvs." + "nkIAeDfRrGsNrfSthSdddxH5jMTF"
	tgToken     = "704718746:" + "AAaaJLShuQjOud-_yDUA_5zmS1swoPqApry"
	jwtToken    = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "eyJzdWIiOiI0MjQyIiwibmFtZSI6IkRhbmEgUmVlZCJ9.PZBlgvIyxJu2jGjNGkTfi3oYv2DzaKG05Rk_GQV81rk"
	doToken     = "dop_" + "v1_988c79fc35526f7eaed46725a2a7b860dcd6c8a1f8b46287cced9041dff02cee"
	shopify     = "shpat_" + "737443e210471948d33296c87009e8a7"
	mailgunKey  = "key-" + "f770d9106fd287db7f1adbc60926f696"
	azureKey    = "d7chlN/Xc+1HSyGbDS1GHXy5oOKVqYX7Enwvq4VNAKjKs1Pawtn3LG8Zv5Ypu8D0fzFwE7IHgYIruiqFhojmAI=="
	ghFineGrain = "github_" + "pat_c3j27xdcg2lMLzgeonyLGcTJFiz4soCm_Z9cpvnpKnA1hEDCM4PmBxdUcl1MhOoSfAqFdpRaj71FtQUwOg"
	pypiToken   = "pypi-" + "AgEIcHlwaS5vcmckDINzNlxICAbaG8wy1JZirLnqB0PRfMBH7_WY5YQ1xOy1bAimCaXyMFSb4hBqlxJJLafBv"
	squareToken = "sq0atp-" + "v6Q9RxXTndfYUZx9K1GNNE"
	slackHook   = "https://hooks.slack.com/" + "services/T6QPZQ05S7L/BEIO49ERNNB/ERacPDCLSXhkIFXI5cVqushl"
	pemHeader   = "-----BEGIN " + "RSA PRIVATE KEY-----"
	pemFooter   = "-----END " + "RSA PRIVATE KEY-----"
	pemBody     = "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\nVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK\n"
)

type golden struct {
	id   detect.ID
	hit  []string // each must produce exactly one finding from id
	miss []string // none may produce a finding from id
}

var goldens = []golden{
	{"pci.card_number",
		[]string{"Card: 4526 0181 5908 3012 exp 09/28", "visa 4526018159083012", "amex 3799-603082-46287", "paid with 5366131860913904"},
		[]string{"order 4526 0181 5908 3013", "test card 4111 1111 1111 1111", "stripe test 4242424242424242", "invoice 1234567812345678", "uuid 9e3b6c1d-5a7f"}},
	{"financial.iban",
		[]string{"IBAN DE89 3704 0044 0532 0130 00", "send to DE89370400440532013000"},
		[]string{"DE89370400440532013001", "ref XX12345678901234567"}},
	{"financial.us_routing_number",
		[]string{"routing number 021000021", "ABA: 021000021"},
		[]string{"order 021000021 shipped", "routing number 021000022"}},
	{"financial.swift_bic",
		[]string{"SWIFT: DEUTDEFF500", "bic code COBADEFFXXX"},
		[]string{"DEUTDEFF500 is a word", "swift response OK"}},
	{"pii.email",
		[]string{"contact dana.reed@acme-corp.io today", "Mail: j.doe+ops@mail.co.uk"},
		[]string{"user@example.com", "import lodash@4.17.21", "icon@2x.png", "no at sign here"}},
	{"pii.person_name",
		[]string{"Patient name: Dana Reed, ward 4", "Full name:\nMaria Lopez", "Dear Budi Santoso,", "Customer: Maria del Carmen"},
		[]string{"Grace Period ends Friday", "name:\n\nnotes\nDana Reed", "name: Build Server", "Dana Reed wrote the book"}},
	{"pii.street_address",
		[]string{"Ship to 742 Evergreen Terrace, Springfield", "address: 1600 Pennsylvania Ave NW, Washington, DC 20500",
			"221B Baker Street, London NW1 6XE", "Alamat: Jl. Jend. Sudirman No. 52, RT 03/RW 05",
			"Adresse: Hauptstraße 12, 10115 Berlin", "domicile 12 rue de la Paix, 75002 Paris",
			"Dirección: Calle Mayor, 5", "indirizzo Via Roma 10", "Keizersgracht 123"},
		[]string{"Section 3 of the road map", "we drove 200 miles on the highway", "Calle is a nice word",
			"Release 2 Way Forward", "jalan-jalan ke mall"}},
	{"health.condition",
		[]string{"Patient diagnosed with type 2 diabetes in 2019", "history of HIV, on treatment",
			"Pasien menderita hipertensi", "tested positive for Hepatitis C"},
		[]string{"the cancer of corruption spreads", "a stroke of luck", "network depression in the morning", "diabetes awareness week"}},
	{"health.icd10_code",
		[]string{"Diagnosis: E11.9", "ICD-10 F32.1 recorded", "dx J45"},
		[]string{"room E11 on floor 2", "flight F32 delayed", "U07.1 diagnosis"}},
	{"health.medical_record_number",
		[]string{"MRN: 00482913", "Patient ID RS-7734120", "No. RM 123456"},
		[]string{"order 00482913 shipped", "chart version 2"}},
	{"health.us_npi",
		[]string{"Provider NPI 1234567893"},
		[]string{"NPI 1234567890", "invoice 1234567893"}},
	{"pii.phone_number",
		[]string{"call me at +1 415-555-0172", "phone: (021) 5550-1234", "WhatsApp +62 812 3456 7890"},
		[]string{"build 415-555-0172 failed", "phone 123-456-7890"}},
	{"pii.date_of_birth",
		[]string{"DOB: 1984-03-12", "born 12/03/1984 in Leeds"},
		[]string{"released 2024-03-12", "meeting 12/03/2024"}},
	{"pii.passport_number",
		[]string{"passport no. X1234567", "Passport: AB7654321"},
		[]string{"part X1234567 in stock"}},
	{"network.ipv4_address",
		[]string{"server ip 34.120.18.9", "remote addr: 203.0.113.77"},
		[]string{"version 1.2.3.4", "ip 127.0.0.1", "ip 0.0.0.0"}},
	{"gov_id.us_ssn",
		[]string{"SSN 536-22-1874", "social security: 536 22 1874"},
		[]string{"SSN 000-22-1874", "SSN 666-22-1874", "SSN 078-05-1120", "SSN 123-45-6789"}},
	{"gov_id.us_itin",
		[]string{"ITIN 912-70-1234"},
		[]string{"code 912-70-1234", "ITIN 912-40-1234"}},
	{"gov_id.uk_nino",
		[]string{"National Insurance JG 10 37 59 A", "NINO: JG103759A"},
		[]string{"NINO: BG103759A", "NINO: JG103759E"}},
	{"gov_id.ca_sin",
		[]string{"SIN 119 482 198", "social insurance number 119-482-198"},
		[]string{"SIN 119 482 199", "ticket 119 482 198"}},
	{"gov_id.in_aadhaar",
		[]string{"Aadhaar 7935 1819 0935", "UIDAI no 793518190935"},
		[]string{"Aadhaar 7935 1819 0936", "account 7935 1819 0935"}},
	{"gov_id.br_cpf",
		[]string{"CPF 786.579.754-08"},
		[]string{"CPF 786.579.754-09", "CPF 111.111.111-11"}},
	{"gov_id.sg_nric",
		[]string{"NRIC S3231948C"},
		[]string{"NRIC S3231948D", "code X3231948C"}},
	{"gov_id.es_dni",
		[]string{"DNI 12345678Z", "NIE: X-1234567-L"},
		[]string{"DNI 12345678A", "DNI 00000000A"}},
	{"gov_id.nl_bsn",
		[]string{"BSN 111222333", "burgerservicenummer: 1112.22.333"},
		[]string{"BSN 111222334", "order 111222333"}},
	{"gov_id.it_codice_fiscale",
		[]string{"codice fiscale RSSMRA85T10A562S", "CF: rssmra85t10a562s"},
		[]string{"codice fiscale RSSMRA85T10A562T"}},
	{"gov_id.fr_nir",
		[]string{"numéro de sécurité sociale 1 85 05 78 006 084 91", "NIR 185057800608491"},
		[]string{"NIR 185057800608492", "NIR 385057800608491"}},
	{"gov_id.de_tax_id",
		[]string{"Steuer-ID 86095742719", "Steuerliche Identifikationsnummer: 86 095 742 719"},
		[]string{"Steuer-ID 86095742718", "invoice 86095742719"}},
	{"gov_id.au_tfn",
		[]string{"TFN 123 456 782", "tax file number: 123456782"},
		[]string{"TFN 123 456 783", "order 123456782"}},
	{"gov_id.id_nik",
		[]string{"NIK 3171014509900001", "No. KTP: 3171014509900001"},
		[]string{"NIK 3171014513900001", "account 3171014509900001"}},
	{"gov_id.jp_my_number",
		[]string{"my number 1234 5678 9018", "マイナンバー 123456789018"},
		[]string{"my number 1234 5678 9017", "order 123456789018"}},
	{"gov_id.mx_curp",
		[]string{"CURP HEGG560427MVZRRL04", "curp: hegg560427mvzrrl04"},
		[]string{"CURP HEGG560427MVZRRL05"}},
	{"gov_id.za_id",
		[]string{"ID number 8001015009087", "South African ID: 800101 5009 087"},
		[]string{"ID number 8001015009088", "invoice 8001015009087"}},
	{"gov_id.kr_rrn",
		[]string{"주민등록번호 850315-1234566", "RRN 850315-1234566"},
		[]string{"RRN 850315-1234567", "RRN 851315-1234566"}},
	{"secret.aws_access_key_id",
		[]string{"aws_access_key_id = " + awsKeyID},
		[]string{"AKIA" + "IOSFODNN7EXAMPLE", "AKIA12345"}},
	{"secret.aws_secret_access_key",
		[]string{"aws_secret_access_key = " + awsSecret, `"SecretAccessKey": "` + awsSecret + `"`},
		[]string{"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY"}},
	{"secret.github_token", []string{"token: " + ghToken}, []string{"ghp_" + "short"}},
	{"secret.gitlab_token", []string{"GITLAB_TOKEN=" + gitlabToken}, []string{"glpat-" + "xxxxxxxxxxxxxxxxxxxx"}},
	{"secret.slack_token", []string{"SLACK_BOT_TOKEN=" + slackToken}, []string{"xoxb-" + "your-token-here"}},
	{"secret.stripe_live_key", []string{"STRIPE_KEY=" + stripeKey}, []string{"sk_" + "test_eeTFJGvVvQe1sKhBN88hXJsi"}},
	{"secret.google_api_key", []string{"key=" + googleKey}, []string{"AIza" + "short"}},
	{"secret.jwt", []string{"Authorization: Bearer " + jwtToken}, []string{"eyJ" + "hbGci"}},
	{"secret.openai_api_key", []string{"OPENAI_API_KEY=" + openaiKey}, []string{"sk-" + "proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}},
	{"secret.anthropic_api_key", []string{"ANTHROPIC_API_KEY=" + anthropic}, []string{"sk-" + "ant-api03-short"}},
	{"secret.sendgrid_api_key", []string{"SENDGRID=" + sendgrid}, nil},
	{"secret.npm_token", []string{"//registry.npmjs.org/:_authToken=" + npmToken}, nil},
	{"secret.huggingface_token", []string{"HF_TOKEN=" + hfToken}, nil},
	{"secret.vault_token", []string{"VAULT_TOKEN=" + vaultToken}, nil},
	{"secret.telegram_bot_token", []string{"bot " + tgToken}, nil},
	{"secret.digitalocean_token", []string{"DO_TOKEN=" + doToken}, nil},
	{"secret.shopify_token", []string{"SHOPIFY=" + shopify}, nil},
	{"secret.azure_storage_key", []string{"DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=" + azureKey + ";EndpointSuffix=core.windows.net"}, nil},
	{"secret.twilio_api_key", []string{"twilio api key " + twilioKey}, []string{"hash " + twilioKey}},
	{"secret.mailgun_api_key", []string{"MAILGUN_KEY=" + mailgunKey}, []string{"cache " + mailgunKey}},
	{"secret.github_fine_grained_token", []string{"GH_TOKEN=" + ghFineGrain}, nil},
	{"secret.pypi_token", []string{"password = " + pypiToken}, nil},
	{"secret.square_token", []string{"SQUARE_ACCESS_TOKEN=" + squareToken}, nil},
	{"secret.slack_webhook", []string{"webhook: " + slackHook}, []string{"https://hooks.slack.com/services/" + "T000/B000/XXXX"}},
	{"secret.private_key", []string{pemHeader + "\n" + pemBody + pemFooter}, []string{pemHeader + "\n...\n" + pemFooter}},
	{"secret.connection_string",
		[]string{"DATABASE_URL=postgres://app:Xk29fq7LmZ@db.internal:5432/orders"},
		[]string{"postgres://user:password@localhost/db", "postgres://app:${DB_PASS}@db/orders", "https://github.com/acme/repo"}},
	{"secret.generic_assignment",
		[]string{`password = "DdN87xg3@Q@XBmTe"`, `"client_secret": "8fJq2LxW9pTz4Rv"`},
		[]string{`password = "changeme123"`, `password = "<your-password>"`, `password: "aaaaaaaaaa"`}},
}

func scan(t *testing.T, d detect.Detector, text string) []detect.Candidate {
	t.Helper()
	b := []byte(text)
	doc := detect.Document{Text: b, Lower: pattern.Lower(nil, b)}
	var out []detect.Candidate
	d.Detect(context.Background(), &doc, func(c detect.Candidate) { out = append(out, c) })
	return out
}

func TestGolden(t *testing.T) {
	covered := map[detect.ID]bool{}
	for _, g := range goldens {
		d, ok := ByID(g.id)
		if !ok {
			t.Errorf("no detector %q", g.id)
			continue
		}
		covered[g.id] = true
		for _, s := range g.hit {
			if got := scan(t, d, s); len(got) != 1 {
				t.Errorf("%s: want 1 finding in %q, got %d", g.id, s, len(got))
			} else if a, ok := d.(detect.Anchored); ok && len(a.Anchors()) > 0 {
				found := false
				for _, an := range a.Anchors() {
					found = found || strings.Contains(strings.ToLower(s), strings.ToLower(an))
				}
				if !found {
					t.Errorf("%s: hit %q contains none of the anchors, so the engine's prefilter would skip it", g.id, s)
				}
			}
		}
		for _, s := range g.miss {
			if got := scan(t, d, s); len(got) != 0 {
				t.Errorf("%s: want no finding in %q, got %+v", g.id, s, got)
			}
		}
	}
	for _, d := range All() {
		if !covered[d.ID()] {
			t.Errorf("detector %s has no golden cases", d.ID())
		}
	}
}

func TestAgainstWordsLowerConfidence(t *testing.T) {
	d, _ := ByID("pci.card_number")
	real := scan(t, d, "visa card 4526018159083012")
	fake := scan(t, d, "example card 4526018159083012")
	if len(real) != 1 || len(fake) != 1 {
		t.Fatalf("want one finding each, got %d and %d", len(real), len(fake))
	}
	if fake[0].Confidence >= real[0].Confidence {
		t.Errorf("an 'example' nearby should lower confidence: real %.2f, example %.2f", real[0].Confidence, fake[0].Confidence)
	}
}

func TestByIDAndSorted(t *testing.T) {
	ds := All()
	if len(ds) < 40 {
		t.Errorf("want at least 40 built-in detectors, got %d", len(ds))
	}
	for i := 1; i < len(ds); i++ {
		if ds[i-1].ID() >= ds[i].ID() {
			t.Fatalf("detectors not sorted or duplicated at %s", ds[i].ID())
		}
	}
	if _, ok := ByID("nope"); ok {
		t.Error("ByID found a detector that does not exist")
	}
}
