package detectors

import (
	"strings"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
	"github.com/gsoultan/hephaestus/detect/validate"
)

// sensitiveConditions are diagnoses whose disclosure is most harmful:
// infectious, mental, reproductive, addiction and serious chronic
// conditions. They are reported only next to clinical words, so "the
// cancer of corruption" or "network depression" are not.
var sensitiveConditions = []string{
	"hiv", "aids", "hepatitis b", "hepatitis c", "tuberculosis", "syphilis", "gonorrhea", "gonorrhoea",
	"chlamydia", "herpes", "covid-19", "cancer", "breast cancer", "lung cancer", "prostate cancer",
	"leukemia", "leukaemia", "lymphoma", "melanoma", "tumor", "tumour", "diabetes", "type 1 diabetes",
	"type 2 diabetes", "epilepsy", "dementia", "alzheimer's", "alzheimers", "parkinson's", "parkinsons",
	"multiple sclerosis", "stroke", "heart failure", "hypertension", "asthma", "kidney failure",
	"depression", "major depressive disorder", "bipolar disorder", "schizophrenia", "anxiety disorder",
	"ptsd", "post-traumatic stress disorder", "ocd", "adhd", "autism", "anorexia", "bulimia",
	"eating disorder", "borderline personality disorder", "psychosis", "suicidal ideation", "self-harm",
	"alcoholism", "alcohol use disorder", "substance use disorder", "opioid use disorder", "addiction",
	"pregnancy", "pregnant", "miscarriage", "abortion", "infertility", "ivf",
	"kanker", "diabetes melitus", "hipertensi", "depresi", "skizofrenia", "tbc", "hamil",
}

var conditionStart = func() map[string]bool {
	m := map[string]bool{}
	for _, c := range sensitiveConditions {
		w := c
		if i := strings.IndexAny(w, " -'"); i >= 0 {
			w = w[:i]
		}
		m[w] = true
	}
	return m
}()

func conditionWord(w []byte) bool {
	if len(w) > 24 {
		return false
	}
	var buf [24]byte
	for i, c := range w {
		buf[i] = c | 0x20
	}
	return conditionStart[string(buf[:len(w)])]
}

func conditionPattern() string {
	terms := append([]string(nil), sensitiveConditions...)
	// Longest first, so "type 2 diabetes" wins over "diabetes".
	for i := range terms {
		for j := i + 1; j < len(terms); j++ {
			if len(terms[j]) > len(terms[i]) {
				terms[i], terms[j] = terms[j], terms[i]
			}
		}
	}
	for i, t := range terms {
		terms[i] = strings.NewReplacer(".", `\.`, "-", `-`, "'", `'`).Replace(t)
	}
	return `(?i)\b(?:` + strings.Join(terms, "|") + `)\b`
}

// npi is the US National Provider Identifier: ten digits whose Luhn check
// covers the prefix 80840.
func npi(m []byte) bool {
	var buf [16]byte
	d := validate.Digits(buf[:0], m)
	if len(d) != 10 || (d[0] != 1 && d[0] != 2) {
		return false
	}
	full := append([]byte{8, 0, 8, 4, 0}, d...)
	return validate.Luhn(full)
}

// icd10 rejects shapes that are common outside medicine.
func icd10(m []byte) bool {
	return len(m) >= 3 && m[0] != 'U'
}

var clinical = []string{"diagnosed", "diagnosis", "diagnoses", "dx", "patient", "history of", "suffers",
	"suffering", "treated for", "treatment for", "treatment of", "positive for", "tested positive",
	"prescribed", "condition", "medical", "clinic", "hospital", "admitted", "symptoms", "prognosis",
	"diagnosa", "menderita", "pasien", "riwayat", "pengobatan", "didiagnosis"}

func healthSpecs() []pattern.Spec {
	return []pattern.Spec{{
		ID:             "health.condition",
		Category:       detect.CategoryHealth,
		Pattern:        conditionPattern(),
		Hint:           hint(clinical...),
		RequireSupport: true,
		StartWord:      conditionWord,
		Base:           0.55,
	}, {
		ID:             "health.icd10_code",
		Category:       detect.CategoryHealth,
		Pattern:        `\b[A-TV-Z]\d{2}(?:\.\d{1,4}[A-Z]?)?\b`,
		Validate:       icd10,
		Hint:           hint("icd", "icd-10", "icd10", "diagnosis", "diagnoses", "dx", "diagnosa", "diagnosis code"),
		RequireSupport: true,
		Base:           0.55,
	}, {
		ID:             "health.medical_record_number",
		Category:       detect.CategoryHealth,
		Pattern:        `\b(?:[A-Z]{1,3}-?)?\d{6,10}\b`,
		Hint:           hint("mrn", "medical record", "patient id", "patient no", "patient number", "chart", "rekam medis", "no. rm", "no rm"),
		RequireSupport: true,
		Base:           0.6,
	}, {
		ID:             "health.us_npi",
		Category:       detect.CategoryHealth,
		Pattern:        `\b[12]\d{9}\b`,
		Validate:       npi,
		Hint:           hint("npi", "provider", "national provider"),
		RequireSupport: true,
		Base:           0.6,
		DigitScoped:    true,
	}}
}
