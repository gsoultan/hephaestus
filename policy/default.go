package policy

import _ "embed"

//go:embed default.json
var defaultJSON []byte

// Default returns the built-in policy: block secrets in AI and outbound
// channels, mask cards, government IDs and bank details everywhere, and
// tokenize personal data sent to AI models.
func Default() Policy {
	p, err := Parse(defaultJSON)
	if err != nil {
		panic("policy: built-in default.json is invalid: " + err.Error())
	}
	return p
}

// DefaultJSON returns the built-in policy's source, as a starting point for
// a custom one.
func DefaultJSON() []byte { return append([]byte(nil), defaultJSON...) }
