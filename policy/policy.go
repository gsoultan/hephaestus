// Package policy defines the rule format, parses it, and compiles it into a
// Program that turns findings into a verdict. Policies are data: the server
// stores and versions them, the engine only compiles and evaluates them.
//
// The wire format is JSON. Tools may accept YAML and convert it, but the
// engine's core stays on the standard library.
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/gsoultan/hephaestus/detect"
)

// FormatVersion is the policy format this package reads.
const FormatVersion = 1

// Action is what to do with content. Actions are ordered: when several rules
// fire, the strongest wins.
type Action string

// The actions, weakest first.
const (
	Allow  Action = "allow"
	Coach  Action = "coach"  // let it through and tell the user why it is risky
	Redact Action = "redact" // mask the findings, then let it through
	Block  Action = "block"
)

// Rank orders actions; a higher rank is stronger.
func (a Action) Rank() int {
	switch a {
	case Coach:
		return 1
	case Redact:
		return 2
	case Block:
		return 3
	}
	return 0
}

func (a Action) valid() bool { return a == Allow || a == Coach || a == Redact || a == Block }

// Channel is where content is going or coming from.
type Channel string

// The channels the engine knows.
const (
	ChannelAny      Channel = ""
	ChannelPrompt   Channel = "prompt"    // text sent to an AI model
	ChannelResponse Channel = "response"  // text an AI model returned
	ChannelToolCall Channel = "tool_call" // arguments or results of an agent tool or MCP call
	ChannelUpload   Channel = "upload"
	ChannelPaste    Channel = "paste"
	ChannelEmail    Channel = "email"
	ChannelMessage  Channel = "message" // chat apps such as Slack
	ChannelFile     Channel = "file"    // data at rest
	ChannelCode     Channel = "code"    // commits and source files
)

var knownChannels = map[Channel]bool{
	ChannelPrompt: true, ChannelResponse: true, ChannelToolCall: true, ChannelUpload: true,
	ChannelPaste: true, ChannelEmail: true, ChannelMessage: true, ChannelFile: true, ChannelCode: true,
}

// Mask is how a redact rule hides a finding.
type Mask string

// The masks.
const (
	MaskFull    Mask = "full"    // replace with a label like [REDACTED:pci.card_number]
	MaskPartial Mask = "partial" // keep the last 4 characters
	MaskToken   Mask = "token"   // replace with a stable keyed token, same input same token
)

// Policy is a parsed policy document.
type Policy struct {
	Version int    `json:"version"`
	Name    string `json:"name"`
	// Detectors selects which detectors run. Empty Enable means all.
	Detectors Selection `json:"detectors"`
	// MinConfidence drops findings below it before rules see them.
	// Zero means 0.5.
	MinConfidence float32 `json:"min_confidence,omitempty"`
	Rules         []Rule  `json:"rules"`
	// DefaultAction applies when no rule fires. Empty means allow.
	DefaultAction Action `json:"default_action,omitempty"`
}

// Selection picks detectors. Each entry is "*", a detector ID, a prefix
// glob such as "secret.*", or "category:<name>".
type Selection struct {
	Enable  []string `json:"enable,omitempty"`
	Disable []string `json:"disable,omitempty"`
}

// Rule fires when its condition holds and asks for an action.
type Rule struct {
	ID          string    `json:"id"`
	Description string    `json:"description,omitempty"`
	When        Condition `json:"when"`
	Action      Action    `json:"action"`
	// Mask applies to redact rules. Empty means full.
	Mask Mask `json:"mask,omitempty"`
}

// Condition is a conjunction: every non-empty field must match.
type Condition struct {
	// Detectors selects findings, with the same syntax as Selection. Empty
	// means any finding.
	Detectors []string `json:"detectors,omitempty"`
	// Channels limits the rule to these channels. Empty means any.
	Channels []Channel `json:"channels,omitempty"`
	// Destinations limits the rule to destinations matching these globs,
	// such as "chatgpt.com" or "mcp:*". Empty means any.
	Destinations []string `json:"destinations,omitempty"`
	// MinConfidence ignores findings below it. Zero means the policy's.
	MinConfidence float32 `json:"min_confidence,omitempty"`
	// MinCount fires only when at least this many findings match. Zero
	// means 1.
	MinCount int `json:"min_count,omitempty"`
}

// Parse reads a policy from JSON. Unknown fields are an error, so a typo in
// a rule cannot silently disable it.
func Parse(data []byte) (Policy, error) {
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("policy: %w", err)
	}
	return p, nil
}

// Hit is what a rule sees of a finding.
type Hit struct {
	Detector   detect.ID
	Category   detect.Category
	Confidence float32
}

// Request is the context a program evaluates hits against.
type Request struct {
	Channel     Channel
	Destination string
}

// Decision is the outcome of evaluating a program.
type Decision struct {
	Action Action
	// Rules are the IDs of the rules that fired, in policy order.
	Rules []string
	// Masks has one entry per hit: the mask to apply, or "" to leave it.
	Masks []Mask
	// Keep has one entry per hit: false if the hit fell below the policy's
	// minimum confidence and should be dropped from the result.
	Keep []bool
}

// Program is a compiled policy. It is immutable and safe for concurrent use.
type Program struct {
	name          string
	enable        selector
	disable       selector
	minConfidence float32
	rules         []compiledRule
	defaultAction Action
}

type compiledRule struct {
	id           string
	action       Action
	mask         Mask
	detectors    selector
	channels     map[Channel]bool
	destinations []string
	minConf      float32
	minCount     int
}

// Compile validates p and compiles it. Errors name the rule and field.
func Compile(p Policy) (*Program, error) {
	if p.Version != FormatVersion {
		return nil, fmt.Errorf("policy: version is %d, want %d", p.Version, FormatVersion)
	}
	prog := &Program{
		name:          p.Name,
		minConfidence: p.MinConfidence,
		defaultAction: p.DefaultAction,
	}
	if prog.minConfidence == 0 {
		prog.minConfidence = 0.5
	}
	if prog.minConfidence < 0 || prog.minConfidence > 1 {
		return nil, fmt.Errorf("policy: min_confidence %v is outside 0 to 1", p.MinConfidence)
	}
	if prog.defaultAction == "" {
		prog.defaultAction = Allow
	}
	if !prog.defaultAction.valid() {
		return nil, fmt.Errorf("policy: default_action %q is not one of allow, coach, redact, block", p.DefaultAction)
	}
	var err error
	if prog.enable, err = newSelector(p.Detectors.Enable, true); err != nil {
		return nil, fmt.Errorf("policy: detectors.enable: %w", err)
	}
	if prog.disable, err = newSelector(p.Detectors.Disable, false); err != nil {
		return nil, fmt.Errorf("policy: detectors.disable: %w", err)
	}
	seen := map[string]bool{}
	for i, r := range p.Rules {
		where := fmt.Sprintf("rules[%d]", i)
		if r.ID == "" {
			return nil, fmt.Errorf("policy: %s: id is required", where)
		}
		where = fmt.Sprintf("rule %q", r.ID)
		if seen[r.ID] {
			return nil, fmt.Errorf("policy: %s: duplicate id", where)
		}
		seen[r.ID] = true
		if !r.Action.valid() {
			return nil, fmt.Errorf("policy: %s: action %q is not one of allow, coach, redact, block", where, r.Action)
		}
		cr := compiledRule{id: r.ID, action: r.Action, mask: r.Mask, minConf: r.When.MinConfidence, minCount: r.When.MinCount}
		if cr.action == Redact && cr.mask == "" {
			cr.mask = MaskFull
		}
		switch cr.mask {
		case "", MaskFull, MaskPartial, MaskToken:
		default:
			return nil, fmt.Errorf("policy: %s: mask %q is not one of full, partial, token", where, r.Mask)
		}
		if cr.minCount == 0 {
			cr.minCount = 1
		}
		if cr.minCount < 0 || cr.minConf < 0 || cr.minConf > 1 {
			return nil, fmt.Errorf("policy: %s: min_count must be positive and min_confidence within 0 to 1", where)
		}
		if cr.detectors, err = newSelector(r.When.Detectors, true); err != nil {
			return nil, fmt.Errorf("policy: %s: when.detectors: %w", where, err)
		}
		if len(r.When.Channels) > 0 {
			cr.channels = map[Channel]bool{}
			for _, c := range r.When.Channels {
				if !knownChannels[c] {
					return nil, fmt.Errorf("policy: %s: unknown channel %q", where, c)
				}
				cr.channels[c] = true
			}
		}
		for _, d := range r.When.Destinations {
			if _, err := path.Match(d, ""); err != nil {
				return nil, fmt.Errorf("policy: %s: destination %q: %w", where, d, err)
			}
		}
		cr.destinations = r.When.Destinations
		prog.rules = append(prog.rules, cr)
	}
	return prog, nil
}

// Name returns the policy's name.
func (p *Program) Name() string { return p.name }

// Enabled reports whether the policy runs the detector.
func (p *Program) Enabled(id detect.ID, c detect.Category) bool {
	return p.enable.match(id, c) && !p.disable.match(id, c)
}

// Evaluate decides what to do with content that produced hits.
func (p *Program) Evaluate(req Request, hits []Hit) Decision {
	d := Decision{
		Action: p.defaultAction,
		Masks:  make([]Mask, len(hits)),
		Keep:   make([]bool, len(hits)),
	}
	for i, h := range hits {
		d.Keep[i] = h.Confidence >= p.minConfidence
	}
	for _, r := range p.rules {
		if r.channels != nil && !r.channels[req.Channel] {
			continue
		}
		if len(r.destinations) > 0 && !matchAny(r.destinations, req.Destination) {
			continue
		}
		n := 0
		for i, h := range hits {
			if d.Keep[i] && h.Confidence >= r.minConf && r.detectors.match(h.Detector, h.Category) {
				n++
			}
		}
		if n < r.minCount {
			continue
		}
		d.Rules = append(d.Rules, r.id)
		if r.action.Rank() > d.Action.Rank() {
			d.Action = r.action
		}
		if r.action == Redact || r.action == Block {
			mask := r.mask
			if mask == "" {
				mask = MaskFull
			}
			for i, h := range hits {
				if d.Keep[i] && h.Confidence >= r.minConf && r.detectors.match(h.Detector, h.Category) && d.Masks[i] == "" {
					d.Masks[i] = mask
				}
			}
		}
	}
	return d
}

func matchAny(globs []string, s string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, s); ok {
			return true
		}
	}
	return false
}

// selector matches detectors by "*", exact ID, "prefix.*" or
// "category:<name>".
type selector struct {
	all        bool
	ids        map[detect.ID]bool
	prefixes   []string
	categories map[detect.Category]bool
}

func newSelector(entries []string, emptyMeansAll bool) (selector, error) {
	s := selector{all: emptyMeansAll && len(entries) == 0}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		switch {
		case e == "*":
			s.all = true
		case strings.HasPrefix(e, "category:"):
			if s.categories == nil {
				s.categories = map[detect.Category]bool{}
			}
			s.categories[detect.Category(strings.TrimPrefix(e, "category:"))] = true
		case strings.HasSuffix(e, ".*"):
			s.prefixes = append(s.prefixes, strings.TrimSuffix(e, "*"))
		case e == "" || strings.ContainsAny(e, " *?["):
			return selector{}, fmt.Errorf("%q is not \"*\", a detector ID, a \"prefix.*\" glob or \"category:<name>\"", e)
		default:
			if s.ids == nil {
				s.ids = map[detect.ID]bool{}
			}
			s.ids[detect.ID(e)] = true
		}
	}
	return s, nil
}

func (s selector) match(id detect.ID, c detect.Category) bool {
	if s.all || s.ids[id] || s.categories[c] {
		return true
	}
	for _, p := range s.prefixes {
		if strings.HasPrefix(string(id), p) {
			return true
		}
	}
	return false
}
