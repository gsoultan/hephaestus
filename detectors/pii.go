package detectors

import (
	"bytes"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
	"github.com/gsoultan/hephaestus/detect/validate"
)

var reservedEmailDomains = [][]byte{
	[]byte("@example.com"), []byte("@example.org"), []byte("@example.net"),
	[]byte(".example"), []byte(".test"), []byte(".invalid"), []byte(".localhost"),
	[]byte("@localhost"), []byte("@test.com"), []byte("@domain.com"), []byte("@email.com"),
}

func realEmail(m []byte) bool {
	var buf [320]byte
	l := pattern.Lower(buf[:0], m)
	for _, s := range reservedEmailDomains {
		if bytes.Contains(l, s) {
			return false
		}
	}
	// Package and image references like "lib@2.1.0" or "icon@2x.png".
	at := bytes.IndexByte(l, '@')
	if at < 0 {
		return false
	}
	domain := l[at+1:]
	return !bytes.HasSuffix(domain, []byte(".png")) && !bytes.HasSuffix(domain, []byte(".jpg")) &&
		!bytes.HasSuffix(domain, []byte(".svg")) && !bytes.HasSuffix(domain, []byte(".js"))
}

func phoneNumber(m []byte) bool {
	var buf [32]byte
	d := validate.Digits(buf[:0], bytes.Map(func(r rune) rune {
		if r == '+' || r == '(' || r == ')' {
			return -1
		}
		return r
	}, m))
	return len(d) >= 8 && len(d) <= 15 && !validate.Sequential(d)
}

func publicIPv4(m []byte) bool {
	var oct [4]int
	i := 0
	for _, c := range m {
		if c == '.' {
			i++
			continue
		}
		oct[i] = oct[i]*10 + int(c-'0')
	}
	switch {
	case oct[0] == 0, oct[0] == 127, oct[0] >= 224:
		return false
	case oct[0] == 255:
		return false
	}
	return true
}

func piiSpecs() []pattern.Spec {
	return []pattern.Spec{{
		ID:          "pii.email",
		Category:    detect.CategoryPII,
		Pattern:     `\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}\b`,
		Anchors:     []string{"@"},
		Validate:    realEmail,
		Hint:        hint("email", "e-mail", "mail", "contact"),
		Base:        0.7,
		TokenScoped: true,
	}, {
		ID:             "pii.phone_number",
		Category:       detect.CategoryPII,
		Pattern:        `(?:\+\d{1,3}[ .-]?)?(?:\(\d{1,4}\)[ .-]?)?\b\d{2,4}[ .-]?\d{3,4}(?:[ .-]?\d{3,4})?\b`,
		Validate:       phoneNumber,
		Hint:           hint("phone", "tel", "mobile", "cell", "call", "whatsapp", "contact", "fax", "telp", "hp"),
		RequireSupport: true,
		Base:           0.55,
		DigitScoped:    true,
	}, {
		ID:             "pii.date_of_birth",
		Category:       detect.CategoryPII,
		Pattern:        `\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}[/.-]\d{1,2}[/.-](?:19|20)\d{2})\b`,
		Hint:           hint("dob", "birth", "born", "birthday", "lahir"),
		RequireSupport: true,
		Base:           0.6,
		DigitScoped:    true,
	}, {
		ID:             "pii.passport_number",
		Category:       detect.CategoryPII,
		Pattern:        `\b[A-Z]{1,2}\d{6,8}\b`,
		Hint:           hint("passport", "paspor"),
		RequireSupport: true,
		Base:           0.6,
		DigitScoped:    true,
	}, {
		ID:             "network.ipv4_address",
		Category:       detect.CategoryNetwork,
		Pattern:        `\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`,
		Validate:       publicIPv4,
		Hint:           hint("ip", "address", "host", "server", "client", "remote", "addr"),
		RequireSupport: true,
		Base:           0.5,
		DigitScoped:    true,
	}}
}
