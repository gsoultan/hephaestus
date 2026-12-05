package detectors

import (
	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
	"github.com/gsoultan/hephaestus/detect/validate"
)

// testCards are published test numbers from card networks and payment
// processors. They pass Luhn but are never real cards.
var testCards = map[string]bool{
	"4111111111111111": true, "4242424242424242": true, "4012888888881881": true,
	"4000056655665556": true, "4222222222222": true, "5555555555554444": true,
	"5105105105105100": true, "5200828282828210": true, "2223003122003222": true,
	"378282246310005": true, "371449635398431": true, "378734493671000": true,
	"6011111111111117": true, "6011000990139424": true, "3530111333300000": true,
	"3566002020360505": true, "30569309025904": true, "38520000023237": true,
	"6200000000000005": true,
}

func cardNumber(m []byte) bool {
	var buf [32]byte
	d := validate.Digits(buf[:0], m)
	if len(d) < 13 || len(d) > 19 || !validate.Luhn(d) || validate.Sequential(d) {
		return false
	}
	var s [19]byte
	for i, v := range d {
		s[i] = '0' + v
	}
	if testCards[string(s[:len(d)])] {
		return false
	}
	return knownIssuer(d)
}

// knownIssuer checks the leading digits against the major card networks.
func knownIssuer(d []byte) bool {
	n := func(k int) int {
		v := 0
		for _, x := range d[:k] {
			v = v*10 + int(x)
		}
		return v
	}
	l := len(d)
	switch {
	case d[0] == 4: // Visa
		return l == 13 || l == 16 || l == 19
	case n(2) >= 51 && n(2) <= 55, n(4) >= 2221 && n(4) <= 2720: // Mastercard
		return l == 16
	case n(2) == 34 || n(2) == 37: // American Express
		return l == 15
	case n(4) == 6011, n(2) == 65, n(3) >= 644 && n(3) <= 649: // Discover
		return l >= 16
	case n(2) == 35: // JCB
		return l >= 16
	case n(2) == 36 || n(2) == 38 || n(3) >= 300 && n(3) <= 305: // Diners
		return l >= 14
	case n(2) == 62: // UnionPay
		return l >= 16
	}
	return false
}

func pciSpecs() []pattern.Spec {
	return []pattern.Spec{{
		ID:          "pci.card_number",
		Category:    detect.CategoryPCI,
		Pattern:     `\b(?:\d[ -]?){12,18}\d\b`,
		Validate:    cardNumber,
		Hint:        hint("card", "credit", "debit", "visa", "mastercard", "amex", "cc", "pan", "payment", "kartu"),
		Base:        0.65,
		DigitScoped: true,
	}}
}

func financeSpecs() []pattern.Spec {
	return []pattern.Spec{{
		ID:          "financial.iban",
		Category:    detect.CategoryFinance,
		Pattern:     `\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`,
		Validate:    validate.IBAN,
		Hint:        hint("iban", "account", "bank", "transfer", "rekening"),
		Base:        0.7,
		DigitScoped: true,
	}, {
		ID:             "financial.us_routing_number",
		Category:       detect.CategoryFinance,
		Pattern:        `\b\d{9}\b`,
		Validate:       digitsThen(validate.ABARouting),
		Hint:           hint("routing", "aba", "rtn", "ach", "wire"),
		RequireSupport: true,
		Base:           0.55,
		DigitScoped:    true,
	}, {
		ID:             "financial.swift_bic",
		Category:       detect.CategoryFinance,
		Pattern:        `\b[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b`,
		Hint:           hint("swift", "bic"),
		RequireSupport: true,
		SupportScoped:  true,
		Base:           0.55,
	}}
}
