package hephaestus

import (
	"time"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/policy"
)

// Channel is where content is going or coming from. See the policy package
// for the values.
type Channel = policy.Channel

// Verdict is what the engine decided: allow, coach, redact or block.
type Verdict = policy.Action

// The channels and verdicts, re-exported so callers need one import.
const (
	ChannelPrompt   = policy.ChannelPrompt
	ChannelResponse = policy.ChannelResponse
	ChannelToolCall = policy.ChannelToolCall
	ChannelUpload   = policy.ChannelUpload
	ChannelPaste    = policy.ChannelPaste
	ChannelEmail    = policy.ChannelEmail
	ChannelMessage  = policy.ChannelMessage
	ChannelFile     = policy.ChannelFile
	ChannelCode     = policy.ChannelCode

	Allow  = policy.Allow
	Coach  = policy.Coach
	Redact = policy.Redact
	Block  = policy.Block
)

// Subject is who, or which agent, produced the content.
type Subject struct {
	ID     string   `json:"id,omitempty"`
	Agent  bool     `json:"agent,omitempty"` // true when an AI agent, not a person, acted
	Groups []string `json:"groups,omitempty"`
}

// Destination is where content is going, such as "chatgpt.com" or
// "mcp:github". Policies match it with globs.
type Destination string

// Label is a provenance label already attached to the content, such as
// "source:hr-drive". v0.1 carries labels through; policies on labels come
// later.
type Label string

// Input is one piece of content to scan.
type Input struct {
	Content     []byte      `json:"-"`
	MediaType   string      `json:"media_type,omitempty"` // empty means text
	Channel     Channel     `json:"channel,omitempty"`
	Subject     Subject     `json:"subject,omitzero"`
	Destination Destination `json:"destination,omitempty"`
	Labels      []Label     `json:"labels,omitempty"`
}

// Span is a byte range [Start, End) in Input.Content.
type Span struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// Finding is one thing the engine found.
type Finding struct {
	Detector   detect.ID       `json:"detector"`
	Category   detect.Category `json:"category"`
	Span       Span            `json:"span"`
	Confidence float32         `json:"confidence"`
	// Encoded is true when the value was found inside decoded or extracted
	// content, such as a base64 run or a page of a PDF; Span then covers the
	// whole run or file.
	Encoded bool `json:"encoded,omitempty"`
	// Location says where in a container the value was found, such as
	// "page 2" or "word/document.xml". It is empty for plain text.
	Location string            `json:"location,omitempty"`
	Evidence []detect.Evidence `json:"evidence"`
	// Mask is how the verdict hides this finding, or empty if it does not.
	Mask policy.Mask `json:"mask,omitempty"`

	seg   int  // index of the segment it came from; -1 for direct text
	inner Span // offsets within that segment's text
}

// Result is what a scan returns.
type Result struct {
	Verdict  Verdict   `json:"verdict"`
	Findings []Finding `json:"findings"`
	// Rules are the policy rules that fired.
	Rules []string `json:"rules,omitempty"`
	// Partial is true when the scan stopped at its budget; findings so far
	// are still reported.
	Partial bool  `json:"partial,omitempty"`
	Trace   Trace `json:"trace"`
}

// Trace reports what the scan did, for tuning and for the benchmark.
type Trace struct {
	Bytes             int           `json:"bytes"`
	Segments          int           `json:"segments"`
	DetectorsRun      int           `json:"detectors_run"`
	DetectorsSkipped  int           `json:"detectors_skipped"`
	CandidatesDropped int           `json:"candidates_dropped"`
	JudgeCalls        int           `json:"judge_calls,omitempty"`
	JudgeErrors       int           `json:"judge_errors,omitempty"`
	Images            int           `json:"images,omitempty"`
	ImageErrors       int           `json:"image_errors,omitempty"`
	Duration          time.Duration `json:"duration_ns"`
	PolicyVersion     string        `json:"policy_version,omitempty"`
}
