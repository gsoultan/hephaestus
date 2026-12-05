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
	}, {
		ID:          "gov_id.es_dni",
		Category:    detect.CategoryGovID,
		Pattern:     `\b(?:\d{8}|[XYZxyz][- ]?\d{7})[- ]?[A-Za-z]\b`,
		Validate:    alnumThen(validate.SpainDNI),
		Hint:        hint("dni", "nie", "documento", "nif", "identidad"),
		Base:        0.65,
		DigitScoped: true,
	}, {
		ID:             "gov_id.nl_bsn",
		Category:       detect.CategoryGovID,
		Pattern:        `\b\d{4}\.?\d{2}\.?\d{3}\b`,
		Validate:       digitsThen(validate.NetherlandsBSN),
		Hint:           hint("bsn", "burgerservicenummer", "sofinummer", "citizen service"),
		RequireSupport: true,
		Base:           0.6,
		DigitScoped:    true,
	}, {
		ID:          "gov_id.it_codice_fiscale",
		Category:    detect.CategoryGovID,
		Pattern:     `\b[A-Za-z]{6}\d{2}[A-EHLMPR-Ta-ehlmpr-t]\d{2}[A-Za-z]\d{3}[A-Za-z]\b`,
		Validate:    alnumThen(validate.ItalyCodiceFiscale),
		Hint:        hint("codice fiscale", "cf", "tax code", "fiscal code"),
		Base:        0.8,
		DigitScoped: true,
	}, {
		ID:          "gov_id.fr_nir",
		Category:    detect.CategoryGovID,
		Pattern:     `\b[12] ?\d{2} ?\d{2} ?\d{2} ?\d{3} ?\d{3} ?\d{2}\b`,
		Validate:    digitsThen(validate.FranceNIR),
		Hint:        hint("sécurité sociale", "securite sociale", "nir", "insee", "numéro de sécu", "social security"),
		Base:        0.7,
		DigitScoped: true,
	}, {
		ID:             "gov_id.de_tax_id",
		Category:       detect.CategoryGovID,
		Pattern:        `\b[1-9]\d ?\d{3} ?\d{3} ?\d{3}\b`,
		Validate:       digitsThen(validate.GermanyTaxID),
		Hint:           hint("steuer-id", "steuerid", "steuerliche identifikationsnummer", "identifikationsnummer", "idnr", "tax id"),
		RequireSupport: true,
		Base:           0.6,
		DigitScoped:    true,
	}, {
		ID:             "gov_id.au_tfn",
		Category:       detect.CategoryGovID,
		Pattern:        `\b\d{3}[ -]?\d{3}[ -]?\d{3}\b`,
		Validate:       digitsThen(validate.AustraliaTFN),
		Hint:           hint("tfn", "tax file number", "tax file no"),
		RequireSupport: true,
		Base:           0.6,
		DigitScoped:    true,
	}, {
		ID:             "gov_id.id_nik",
		Category:       detect.CategoryGovID,
		Pattern:        `\b\d{16}\b`,
		Validate:       digitsThen(validate.IndonesiaNIK),
		Hint:           hint("nik", "ktp", "nomor induk kependudukan", "kependudukan", "e-ktp"),
		RequireSupport: true,
		Base:           0.6,
		DigitScoped:    true,
	}, {
		ID:             "gov_id.jp_my_number",
		Category:       detect.CategoryGovID,
		Pattern:        `\b\d{4}[ -]?\d{4}[ -]?\d{4}\b`,
		Validate:       digitsThen(validate.JapanMyNumber),
		Hint:           hint("my number", "mynumber", "マイナンバー", "個人番号", "individual number"),
		RequireSupport: true,
		Base:           0.6,
		DigitScoped:    true,
	}, {
		ID:          "gov_id.mx_curp",
		Category:    detect.CategoryGovID,
		Pattern:     `\b[A-Za-z]{4}\d{6}[HMXhmx][A-Za-z]{5}[0-9A-Za-z]\d\b`,
		Validate:    alnumThen(validate.MexicoCURP),
		Hint:        hint("curp", "clave única", "clave unica"),
		Base:        0.8,
		DigitScoped: true,
	}, {
		ID:             "gov_id.za_id",
		Category:       detect.CategoryGovID,
		Pattern:        `\b\d{6} ?\d{4} ?\d{3}\b`,
		Validate:       digitsThen(validate.SouthAfricaID),
		Hint:           hint("id number", "identity number", "south african id", "rsa id", "id no"),
		RequireSupport: true,
		Base:           0.65,
		DigitScoped:    true,
	}, {
		ID:          "gov_id.kr_rrn",
		Category:    detect.CategoryGovID,
		Pattern:     `\b\d{6}-[1-8]\d{6}\b`,
		Validate:    digitsThen(validate.KoreaRRN),
		Hint:        hint("rrn", "resident registration", "주민등록번호", "주민번호"),
		Base:        0.65,
		DigitScoped: true,
	}}
}
