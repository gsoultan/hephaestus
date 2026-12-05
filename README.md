# hephaestus

A data loss prevention engine for Go. It finds sensitive data in text
(personal data, payment cards, government IDs, bank details and credentials)
and decides from a policy whether to **allow**, **coach**, **redact** or
**block** it. It is built for the places data leaks today: AI prompts, agent
tool calls, uploads and pastes.

hephaestus is a library. It never logs content, opens a network connection or
writes to disk. The server that distributes policies and collects events is a
separate project; `hephaestusd` serves the engine over HTTP for callers that
are not written in Go.

- Standard library only in the core module, no CGO, no `any` in exported APIs.
- 60 built-in detectors, each with golden hit and miss tests, plus exact
  data match against your own records and fingerprints of your own
  documents and code.
- Reads Word, Excel, PowerPoint, OpenDocument, PDF, zip, gzip and base64;
  images and scanned PDFs through an OCR hook.
- Every finding explains its confidence (regex, checksum, nearby words,
  model, reviewer).
- Hooks for an ML model, an LLM reviewer for uncertain findings, and live
  checks of found credentials, each opt-in.
- p99 under 10 ms for 64 KiB of typical text on one core
  ([performance](docs/performance.md)). Fuzzed parsers.
- Stable API from v1.0 ([what is covered](docs/api-stability.md)).

## Quick start

```go
import (
	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/policy"
)

eng, err := hephaestus.Compile(policy.Default())
if err != nil {
	return err
}
in := hephaestus.Input{
	Content: []byte("Refund card 4526 0181 5908 3012 for SSN 536-22-1874"),
	Channel: hephaestus.ChannelPrompt,
}
res, err := eng.Scan(ctx, in)
if err != nil {
	return err
}
if res.Verdict == hephaestus.Redact {
	out, _ := eng.Redact(in, res)
	fmt.Println(string(out))
	// Refund card **** **** **** 3012 for SSN [REDACTED:gov_id.us_ssn]
}
```

An `Engine` is immutable and safe for concurrent use. To change the policy,
compile a new one and swap it in, for example with `atomic.Pointer`.

## Command line

```sh
go install github.com/gsoultan/hephaestus/cmd/hephaestus@latest

hephaestus scan ./docs                         # scan a folder with the built-in policy
hephaestus scan -policy examples/policy.yaml -channel prompt -fail-on block notes.txt
cat prompt.txt | hephaestus redact -channel prompt -
hephaestus policy test -policy examples/policy.yaml examples/cases.json
hephaestus detectors
hephaestus bundle keygen -out team
hephaestus bundle build -policy examples/policy.yaml -key team.key -version v1 -out policy.bundle
hephaestus scan -bundle policy.bundle -pubkey team.pub ./docs
hephaestus edm build -name customers -columns "name:text,email:email,account:digits:primary" -header -out customers.edm customers.csv
hephaestus fingerprint build -name deals -out deals.fp ./protected
hephaestus scan -edm customers.edm -fingerprints deals.fp ./outbox
```

As a sidecar:

```sh
go install github.com/gsoultan/hephaestus/cmd/hephaestusd@latest
HEPHAESTUSD_TOKEN=... hephaestusd -addr 127.0.0.1:8765 -bundle policy.bundle -pubkey team.pub
curl -s -H "Authorization: Bearer $HEPHAESTUSD_TOKEN" localhost:8765/v1/scan \
  -d '{"content": "card 4526 0181 5908 3012", "channel": "prompt"}'
```

`scan` exits with status 3 when a verdict reaches `-fail-on`, so it works as a
pre-commit hook or CI gate. Text output masks matched values unless you pass
`-show-values`.

## Policies

Policies are JSON or YAML. A rule fires when all of its conditions hold, and
the strongest action wins (allow < coach < redact < block).

```yaml
version: 1
name: ai-assistants
detectors:
  enable: ["*"]
  disable: ["network.ipv4_address"]
rules:
  - id: block-credentials
    when:
      detectors: ["category:secret"]
      channels: [prompt, tool_call, upload, paste]
      min_confidence: 0.7
    action: block
  - id: tokenize-customer-pii
    when:
      detectors: ["pii.email", "pii.phone_number"]
      channels: [prompt, tool_call]
    action: redact
    mask: token          # full, partial (keeps last 4) or token (stable HMAC)
```

Detector selections accept `*`, an ID, a prefix such as `secret.*`, or
`category:<name>`. Unknown fields are an error, so a typo cannot silently turn
a rule off. See [`examples/policy.yaml`](examples/policy.yaml) and the
built-in policy in [`policy/default.json`](policy/default.json).

Policies can be shipped as **signed bundles** (Ed25519). An endpoint that
only trusts your public key cannot be handed a weaker policy.

## How detection works

1. **Prefilter.** One Aho-Corasick pass over the text finds anchor keywords
   (`ghp_`, `AKIA`, `@`, `iban`…) and picks which detectors can possibly
   match. Most detectors are skipped on most text.
2. **Pattern.** RE2 regexes find candidates. Numeric detectors only look at
   digit runs; token detectors only look at tokens containing their anchor.
3. **Validate.** Checksums and structure rules confirm candidates: Luhn,
   IBAN mod-97, ABA, Verhoeff, SSN area rules, CPF, NRIC, Shannon entropy,
   placeholder and test-value lists.
4. **Context.** Words on the same line raise confidence ("ssn", "card") or
   lower it ("test", "example").
5. **Decide.** Overlapping findings are merged (a match inside a larger match
   belongs to it), then the policy picks the verdict and masks.

Content wrapped in gzip or base64 is unwrapped and scanned too, within a byte
budget.

## Detectors

- **pci**: `pci.card_number`
- **financial**: `financial.iban`, `financial.swift_bic`, `financial.us_routing_number`
- **gov_id**: `gov_id.au_tfn`, `gov_id.br_cpf`, `gov_id.ca_sin`, `gov_id.de_tax_id`, `gov_id.es_dni`, `gov_id.fr_nir`, `gov_id.id_nik`, `gov_id.in_aadhaar`, `gov_id.it_codice_fiscale`, `gov_id.jp_my_number`, `gov_id.kr_rrn`, `gov_id.mx_curp`, `gov_id.nl_bsn`, `gov_id.sg_nric`, `gov_id.uk_nino`, `gov_id.us_itin`, `gov_id.us_ssn`, `gov_id.za_id`
- **pii**: `pii.date_of_birth`, `pii.email`, `pii.passport_number`, `pii.person_name`, `pii.phone_number`, `pii.street_address` (English-speaking countries, Indonesia, Germany, the Netherlands, France, Spain, Italy)
- **health**: `health.condition` (sensitive diagnoses next to clinical words), `health.icd10_code`, `health.medical_record_number`, `health.us_npi`
- **network**: `network.ipv4_address`
- **secret**: `secret.anthropic_api_key`, `secret.aws_access_key_id`, `secret.aws_secret_access_key`, `secret.azure_storage_key`, `secret.connection_string`, `secret.digitalocean_token`, `secret.generic_assignment`, `secret.github_fine_grained_token`, `secret.github_token`, `secret.gitlab_token`, `secret.google_api_key`, `secret.huggingface_token`, `secret.jwt`, `secret.mailgun_api_key`, `secret.npm_token`, `secret.openai_api_key`, `secret.private_key`, `secret.pypi_token`, `secret.sendgrid_api_key`, `secret.shopify_token`, `secret.slack_token`, `secret.slack_webhook`, `secret.square_token`, `secret.stripe_live_key`, `secret.telegram_bot_token`, `secret.twilio_api_key`, `secret.vault_token`

Beyond the built-ins:

- **Exact data match**: `hephaestus edm build` turns a CSV of records into
  a keyed-hash index (`edm.<name>`); a match needs several fields of one
  record close together.
- **Fingerprints**: `hephaestus fingerprint build` indexes protected
  documents or source code (`fingerprint.<name>`) and finds copied
  excerpts, even reformatted.
- **Models**: `detect/ml` adapts any named-entity model
  (`ml.<model>.<label>`). No model ships with the engine.

Indexes travel inside signed bundles ([format](docs/bundle-format.md)).

Add your own with `hephaestus.WithDetectors`, using `detect/pattern.Spec` for
regex-plus-validator detectors or the `detect.Detector` interface for
anything else. `hephaestustest.AssertHits` helps test them.

## Benchmarks

The `bench` module generates a labeled corpus from a seed at run time, with
real-looking values and near misses (failed checksums, documentation
placeholders, private IPs, test card numbers), and scores every covered
detector. CI fails if any detector drops below 0.95 precision or recall.

```sh
cd bench && go test -v -run Quality      # precision / recall table
cd bench && go test -bench .             # throughput on the corpus
```

On 2,000 generated documents (1.1 MB, 7,924 labeled values, 19 detectors)
v0.1 scores precision 1.000 and recall 1.000. That is a regression gate, not
a claim about real-world accuracy: the corpus is synthetic and the detectors
were tuned against it. A corpus of real, consented documents is on the
roadmap.

Latency percentiles by input size are in
[docs/performance.md](docs/performance.md); CI prints them on every run.

## Layout

| path | what it is |
|---|---|
| `/` | `Engine`, `Compile`, `Scan`, `Redact`, public types |
| `detect/` | the `Detector` interface and building blocks: `pattern` (Aho-Corasick, regex specs), `validate` (checksums), `proximity` (context words) |
| `detectors/` | the built-in detector pack |
| `extract/` | turns content into text segments: plain, gzip, base64, zip, Office, OpenDocument, PDF, images through OCR |
| `detect/edm`, `detect/fingerprint`, `detect/ml` | exact data match, document fingerprinting, model adapter |
| `policy/` | policy format, parser, compiler and evaluator, plus the default policy |
| `redact/` | masking |
| `bundle/` | signed policy bundles |
| `hephaestustest/` | helpers for testing custom detectors |
| `cmd/hephaestus/` | the CLI (own module, uses `yaml.v3`) |
| `bench/` | corpus generator, scoring and latency report (own module) |
| `cmd/hephaestusd/` | HTTP sidecar (own module) |
| `ocr/` | Tesseract adapter for the OCR hook (own module) |
| `verify/` | live checks of found credentials; makes network calls (own module) |
| `docs/` | bundle format, performance, API stability |

The plan had separate `ir/` and `compile/` packages; for v0.1 both live in
`policy/` because the policy format is the IR. They split out when a second
front end (such as a Rego or CEL importer) arrives.

## Roadmap

v0.1 to v1.0 of the engine plan are done: detection, documents, streaming,
exact data match, fingerprinting, frozen bundle format, OCR, ML and LLM
hooks, secret verification, the HTTP sidecar, fuzzing and the speed
targets. Next:

- A trained name and address model, in its own module.
- A corpus of real, consented documents for accuracy numbers that are not
  synthetic.
- gRPC for `hephaestusd`, possibly on kakarot, alongside the server.

## License

Apache License 2.0. See [LICENSE](LICENSE).
