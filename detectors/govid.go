package detectors

import (
	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
	"github.com/gsoultan/hephaestus/detect/validate"
)

var badNINOPrefixes = map[string]bool{"BG": true, "GB": true, "NK": true, "KN": true, "TN": true, "NT": true, "ZZ": true}

func ukNINO(m []byte) bool {
	return len(m) >= 2 && !badNINOPrefixes[string([]byte{m[0], m[1]})]
}

func govIDSpecs() []pattern.Spec {
	return []pattern.Spec{{
		ID:          "gov_id.us_ssn",
		Category:    detect.CategoryGovID,
		Pattern:     `\b\d{3}[- ]\d{2}[- ]\d{4}\b`,
		Validate:    digitsThen(validate.USSSN),
		Hint:        hint("ssn", "social security", "social sec"),
		Base:        0.6,
		DigitScoped: true,
	}, {
		ID:             "gov_id.us_itin",
		Category:       detect.CategoryGovID,
		Pattern:        `\b9\d{2}[- ](?:5\d|6[0-5]|7\d|8[0-8]|9[0-24-9])[- ]\d{4}\b`,
		Hint:           hint("itin", "taxpayer", "tax id", "tin"),
		RequireSupport: true,
		Base:           0.65,
		DigitScoped:    true,
	}, {
		ID:          "gov_id.uk_nino",
		Category:    detect.CategoryGovID,
		Pattern:     `\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b`,
		Validate:    ukNINO,
		Hint:        hint("national insurance", "nino", "ni number", "ni no"),
		Base:        0.55,
		DigitScoped: true,
	}, {
		ID:             "gov_id.ca_sin",
		Category:       detect.CategoryGovID,
		Pattern:        `\b\d{3}[ -]?\d{3}[ -]?\d{3}\b`,
		Validate:       digitsThen(validate.Luhn),
		Hint:           hint("sin", "social insurance", "nas"),
		RequireSupport: true,
		Base:           0.6,
		DigitScoped:    true,
	}, {
		ID:             "gov_id.in_aadhaar",
		Category:       detect.CategoryGovID,
		Pattern:        `\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b`,
		Validate:       digitsThen(validate.Verhoeff),
		Hint:           hint("aadhaar", "aadhar", "uidai", "uid"),
		RequireSupport: true,
		Base:           0.5,
		DigitScoped:    true,
	}, {
		ID:          "gov_id.br_cpf",
		Category:    detect.CategoryGovID,
		Pattern:     `\b\d{3}\.\d{3}\.\d{3}-\d{2}\b`,
		Validate:    digitsThen(validate.BrazilCPF),
		Hint:        hint("cpf", "contribuinte"),
		Base:        0.6,
		DigitScoped: true,
	}, {
		ID:          "gov_id.sg_nric",
		Category:    detect.CategoryGovID,
		Pattern:     `\b[STFGstfg]\d{7}[A-Za-z]\b`,
		Validate:    validate.SingaporeNRIC,
		Hint:        hint("nric", "fin", "ic number", "identity card"),
		Base:        0.7,
		DigitScoped: true,
	}}
}
