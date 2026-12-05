// Package detect defines the contract between the engine and its detectors:
// the Detector interface, the Document a detector reads and the Candidate it
// emits. It imports the standard library only.
package detect

import "context"

// ID names a detector, for example "secret.aws_access_key". IDs are stable:
// policies, golden tests and benchmark reports refer to them.
type ID string

// Category groups detectors so that a policy can name many at once.
type Category string

// The categories the built-in detectors use.
const (
	CategoryPII     Category = "pii"
	CategoryPCI     Category = "pci"
	CategoryFinance Category = "financial"
	CategorySecret  Category = "secret"
	CategoryGovID   Category = "gov_id"
	CategoryNetwork Category = "network"
	CategoryHealth  Category = "health"
	CategoryCustom  Category = "custom"
	// CategoryEDM is for exact data match detectors, which find values from
	// an organisation's own records.
	CategoryEDM Category = "edm"
	// CategoryFingerprint is for detectors that recognise copies or excerpts
	// of protected documents.
	CategoryFingerprint Category = "fingerprint"
)

// Layer names the stage of the detection cascade that produced a signal.
type Layer string

// The layers of the cascade, cheapest first.
const (
	LayerPattern     Layer = "pattern"
	LayerValidator   Layer = "validator"
	LayerContext     Layer = "context"
	LayerEDM         Layer = "edm"
	LayerFingerprint Layer = "fingerprint"
	LayerML          Layer = "ml"
	LayerJudge       Layer = "judge"
)

// Evidence is one signal that contributed to a candidate's confidence.
type Evidence struct {
	Layer  Layer   `json:"layer"`
	Signal string  `json:"signal"`
	Score  float32 `json:"score"`
}

// Document is the text a detector reads. Text is a view into memory the
// engine owns; a detector must not keep it after Detect returns.
type Document struct {
	// Text is the content to inspect.
	Text []byte
	// Lower is Text with ASCII letters folded to lower case, the same length
	// as Text, for case-insensitive keyword checks without new allocations.
	Lower []byte
	// Regions are the ranges of Text that hold digits, as computed by
	// pattern.Regions. Detectors for numeric shapes scan only these. When
	// RegionsReady is false a detector that needs them computes its own.
	Regions      [][2]int
	RegionsReady bool
}

// Candidate is a possible finding. Start and End are byte offsets into
// Document.Text.
type Candidate struct {
	Detector   ID
	Category   Category
	Start, End int
	Confidence float32
	Evidence   []Evidence
}

// Detector finds candidates in a document. Implementations must be safe for
// concurrent use and must not allocate per call more than the candidates they
// emit.
type Detector interface {
	ID() ID
	Category() Category
	Detect(ctx context.Context, doc *Document, emit func(Candidate))
}

// Anchored is implemented by detectors that can only match when the text
// contains one of a few literal strings. The engine skips such a detector
// unless its keyword prefilter saw at least one anchor, which is what keeps a
// scan with hundreds of detectors fast.
type Anchored interface {
	// Anchors returns literal strings, matched without regard to ASCII case.
	Anchors() []string
}
