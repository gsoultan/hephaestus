package policy

import "testing"

func FuzzParse(f *testing.F) {
	f.Add(DefaultJSON())
	f.Add([]byte(`{"version":1,"rules":[{"id":"r","when":{"detectors":["category:pii"],"min_count":2},"action":"block"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data)
		if err != nil {
			return
		}
		Compile(p) // must not panic, whatever it returns
	})
}
