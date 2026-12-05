// Package hephaestus is a data loss prevention engine: it finds sensitive
// data in content (personal data, payment cards, government IDs, bank
// details, credentials) and decides, from a policy, whether to allow, coach,
// redact or block it.
//
// The engine is a library. It never logs content, opens a network
// connection or writes to disk. Compile a policy once, then call Scan from
// as many goroutines as you like:
//
//	eng, err := hephaestus.Compile(policy.Default())
//	if err != nil { ... }
//	res, err := eng.Scan(ctx, hephaestus.Input{
//		Content: prompt,
//		Channel: hephaestus.ChannelPrompt,
//	})
//	if res.Verdict == hephaestus.Redact {
//		prompt, _ = eng.Redact(in, res)
//	}
//
// Detection is a cascade: a keyword prefilter picks which detectors can
// match, regexes find candidates, validators (Luhn, IBAN mod-97, national ID
// checksums) confirm them, and nearby words raise or lower confidence. Every
// finding carries the evidence for its confidence.
package hephaestus
