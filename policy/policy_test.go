package policy

import (
	"strings"
	"testing"

	"github.com/gsoultan/hephaestus/detect"
)

func TestDefaultCompiles(t *testing.T) {
	if _, err := Compile(Default()); err != nil {
		t.Fatal(err)
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	_, err := Parse([]byte(`{"version":1,"rules":[{"id":"a","acton":"block"}]}`))
	if err == nil || !strings.Contains(err.Error(), "acton") {
		t.Fatalf("want an error naming the unknown field, got %v", err)
	}
}

func TestCompileErrors(t *testing.T) {
	tests := []struct {
		name string
		p    Policy
		want string
	}{
		{"version", Policy{Version: 2}, "version"},
		{"bad action", Policy{Version: 1, Rules: []Rule{{ID: "r", Action: "delete"}}}, `rule "r": action`},
		{"duplicate", Policy{Version: 1, Rules: []Rule{{ID: "r", Action: Block}, {ID: "r", Action: Block}}}, "duplicate"},
		{"channel", Policy{Version: 1, Rules: []Rule{{ID: "r", Action: Block, When: Condition{Channels: []Channel{"fax"}}}}}, "unknown channel"},
		{"selector", Policy{Version: 1, Rules: []Rule{{ID: "r", Action: Block, When: Condition{Detectors: []string{"se*cret"}}}}}, "not"},
		{"mask", Policy{Version: 1, Rules: []Rule{{ID: "r", Action: Redact, Mask: "blur"}}}, "mask"},
		{"missing id", Policy{Version: 1, Rules: []Rule{{Action: Block}}}, "id is required"},
	}
	for _, tt := range tests {
		_, err := Compile(tt.p)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want an error containing %q", tt.name, err, tt.want)
		}
	}
}

func TestEvaluate(t *testing.T) {
	prog, err := Compile(Default())
	if err != nil {
		t.Fatal(err)
	}
	secret := Hit{Detector: "secret.github_token", Category: detect.CategorySecret, Confidence: 0.95}
	card := Hit{Detector: "pci.card_number", Category: detect.CategoryPCI, Confidence: 0.8}
	email := Hit{Detector: "pii.email", Category: detect.CategoryPII, Confidence: 0.9}
	weak := Hit{Detector: "pii.email", Category: detect.CategoryPII, Confidence: 0.3}

	d := prog.Evaluate(Request{Channel: ChannelPrompt}, []Hit{secret, card})
	if d.Action != Block {
		t.Errorf("secret in a prompt: got %s, want block", d.Action)
	}
	if d.Masks[0] != MaskFull || d.Masks[1] != MaskPartial {
		t.Errorf("masks = %v, want [full partial]", d.Masks)
	}

	d = prog.Evaluate(Request{Channel: ChannelFile}, []Hit{secret})
	if d.Action != Allow {
		t.Errorf("secret at rest: got %s, want allow (the default policy only blocks outbound channels)", d.Action)
	}

	d = prog.Evaluate(Request{Channel: ChannelPrompt}, []Hit{email, weak})
	if d.Action != Redact || d.Masks[0] != MaskToken {
		t.Errorf("email in a prompt: got %s %v, want redact with token", d.Action, d.Masks)
	}
	if d.Keep[1] {
		t.Error("a hit below min_confidence should be dropped")
	}
}

func TestSelectors(t *testing.T) {
	s, err := newSelector([]string{"secret.*", "category:pci", "pii.email"}, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id   detect.ID
		cat  detect.Category
		want bool
	}{
		{"secret.jwt", detect.CategorySecret, true},
		{"pci.card_number", detect.CategoryPCI, true},
		{"pii.email", detect.CategoryPII, true},
		{"pii.phone_number", detect.CategoryPII, false},
	} {
		if got := s.match(c.id, c.cat); got != c.want {
			t.Errorf("%s: got %v, want %v", c.id, got, c.want)
		}
	}
}

func TestDestinations(t *testing.T) {
	prog, err := Compile(Policy{Version: 1, Rules: []Rule{{
		ID: "mcp", Action: Block, When: Condition{Destinations: []string{"mcp:*"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	h := []Hit{{Detector: "pii.email", Category: detect.CategoryPII, Confidence: 0.9}}
	if d := prog.Evaluate(Request{Destination: "mcp:github"}, h); d.Action != Block {
		t.Errorf("mcp destination: got %s, want block", d.Action)
	}
	if d := prog.Evaluate(Request{Destination: "chatgpt.com"}, h); d.Action != Allow {
		t.Errorf("other destination: got %s, want allow", d.Action)
	}
}
