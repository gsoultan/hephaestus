// Package detectors is the built-in detector pack: personal data, payment
// cards, bank details, government IDs and secrets. Every detector here has
// golden positive and negative cases in detectors_test.go and is scored by
// the benchmark corpus in the bench module.
package detectors

import (
	"bytes"
	"slices"
	"sync"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
	"github.com/gsoultan/hephaestus/detect/proximity"
	"github.com/gsoultan/hephaestus/detect/validate"
)

// All returns every built-in detector, sorted by ID. The slice is shared:
// do not modify it.
func All() []detect.Detector { return all() }

// ByID returns the built-in detector with the given ID.
func ByID(id detect.ID) (detect.Detector, bool) {
	ds := all()
	i, ok := slices.BinarySearchFunc(ds, id, func(d detect.Detector, id detect.ID) int {
		switch {
		case d.ID() < id:
			return -1
		case d.ID() > id:
			return 1
		}
		return 0
	})
	if !ok {
		return nil, false
	}
	return ds[i], true
}

var all = sync.OnceValue(func() []detect.Detector {
	var specs []pattern.Spec
	specs = append(specs, pciSpecs()...)
	specs = append(specs, financeSpecs()...)
	specs = append(specs, piiSpecs()...)
	specs = append(specs, nameSpecs()...)
	specs = append(specs, addressSpecs()...)
	specs = append(specs, healthSpecs()...)
	specs = append(specs, govIDSpecs()...)
	specs = append(specs, secretSpecs()...)
	out := make([]detect.Detector, 0, len(specs))
	for _, s := range specs {
		out = append(out, pattern.MustNew(s))
	}
	slices.SortFunc(out, func(a, b detect.Detector) int {
		switch {
		case a.ID() < b.ID():
			return -1
		case a.ID() > b.ID():
			return 1
		}
		return 0
	})
	return out
})

// against are words near a match that suggest test or sample data.
var against = []string{"test", "example", "sample", "dummy", "fake", "placeholder", "lorem", "mock"}

func hint(support ...string) proximity.Hint {
	return proximity.Hint{Support: support, Against: against}
}

// digitsThen returns a validator that strips separators and applies check.
func digitsThen(check func([]byte) bool) func([]byte) bool {
	return func(m []byte) bool {
		var buf [32]byte
		d := validate.Digits(buf[:0], m)
		return d != nil && !validate.Sequential(d) && check(d)
	}
}

// alnumThen returns a validator that drops separators, upper-cases letters
// and applies check.
func alnumThen(check func([]byte) bool) func([]byte) bool {
	return func(m []byte) bool {
		var buf [32]byte
		out := buf[:0]
		for _, c := range m {
			switch {
			case c >= 'a' && c <= 'z':
				out = append(out, c-'a'+'A')
			case c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
				out = append(out, c)
			}
			if len(out) == cap(buf) {
				return false
			}
		}
		return check(out)
	}
}

var placeholders = [][]byte{
	[]byte("example"), []byte("xxxx"), []byte("****"), []byte("${"), []byte("{{"),
	[]byte("<"), []byte("your_"), []byte("your-"), []byte("changeme"), []byte("placeholder"),
	[]byte("redacted"), []byte("dummy"), []byte("1234567"), []byte("abcdef"),
}

// notPlaceholder rejects values that are obviously not real secrets.
func notPlaceholder(m []byte) bool {
	var buf [256]byte
	l := pattern.Lower(buf[:0], m)
	for _, p := range placeholders {
		if bytes.Contains(l, p) {
			return false
		}
	}
	return true
}
