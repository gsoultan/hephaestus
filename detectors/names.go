package detectors

import (
	"bytes"
	"strings"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
)

// firstNames is a small gazetteer of common given names across the regions
// the ID detectors cover. A person name is a known given name followed by a
// capitalised surname, next to a word such as "name" or "patient". Recall
// is deliberately limited: names are common words in many languages, and a
// model plugged in through the ml module does better.
var firstNames = func() map[string]bool {
	const list = `
james john robert michael william david richard joseph thomas charles christopher daniel matthew anthony mark
donald steven paul andrew joshua kenneth kevin brian george timothy ronald edward jason jeffrey ryan jacob gary
nicholas eric jonathan stephen larry justin scott brandon benjamin samuel gregory alexander patrick frank
raymond jack dennis jerry tyler aaron jose adam nathan henry peter zachary douglas harold kyle noah ethan
mary patricia jennifer linda elizabeth barbara susan jessica sarah karen lisa nancy betty margaret sandra
ashley kimberly emily donna michelle carol amanda dorothy melissa deborah stephanie rebecca sharon laura
cynthia kathleen amy angela shirley anna brenda pamela emma nicole helen samantha katherine christine debra
rachel carolyn janet catherine maria heather diane ruth julie olivia joyce virginia victoria kelly lauren
christina joan evelyn judith megan andrea cheryl hannah jacqueline martha gloria teresa ann sara madison
frances kathryn janice jean abigail alice judy sophia grace denise amber doris marilyn danielle beverly
isabella theresa diana natalie brittany charlotte marie kayla alexis lori dana
oliver harry leo arthur oscar charlie freddie archie alfie isla ava mia amelia ella poppy lily freya
mohammed muhammad ahmed ali omar hassan hussein fatima aisha khadija zainab mariam yusuf ibrahim mustafa
budi agus siti dewi sri putri ahmad rizki andi wahyu eko dwi nur indah ayu rina dian hendra arif fajar
bambang joko slamet sutrisno yanti lestari wulan rudi teguh adi
juan carlos luis miguel jorge pedro manuel francisco antonio javier alejandro diego fernando sergio pablo
rafael ricardo eduardo roberto alberto raul jesus andres camila valentina lucia carmen rosa ana elena
isabel laura paula marta sofia gabriela daniela mariana ximena guadalupe veronica
hans klaus jurgen stefan thomas andreas michael wolfgang uwe matthias markus sabine petra monika ursula
claudia julia anja katrin lukas leon finn jonas felix maximilian
jean pierre michel philippe alain nicolas francois laurent olivier christophe sebastien julien marie
nathalie isabelle sylvie catherine celine sophie camille chloe manon lea
giuseppe giovanni francesco marco alessandro luca andrea matteo lorenzo davide simone federico giulia
chiara francesca alessia martina silvia elisa valentina
jan pieter willem johannes daan sem bram lotte fleur anouk sanne
hiroshi takashi kenji yuki haruto sota ren yuto takumi daiki akira yui hina sakura aoi yuna mei rin
minjun seojun jiwoo doyun haneul minseo seoyeon jiyoon jimin
wei li ming jun hao lei jie yan ying xin hui lin jing
raj rahul amit arjun vikram sanjay suresh ramesh anil sunil priya anjali pooja neha divya kavya lakshmi
thabo sipho themba bongani nomvula thandiwe lerato palesa mandla
liam lucas mateo elijah logan sebastian owen wyatt luke gabriel isaac levi caleb hudson ezra
`
	m := map[string]bool{}
	for _, n := range strings.Fields(list) {
		m[n] = true
	}
	return m
}()

// notSurnames are capitalised words that follow given names in ordinary
// text without making a person's name ("Grace Period", "Mark Down").
var notSurnames = map[string]bool{
	"period": true, "down": true, "up": true, "street": true, "road": true, "avenue": true,
	"university": true, "college": true, "school": true, "hospital": true, "bank": true,
	"county": true, "city": true, "river": true, "lake": true, "bay": true, "park": true,
	"inc": true, "ltd": true, "corp": true, "company": true, "group": true, "foundation": true,
	"the": true, "and": true, "of": true,
}

var salutations = map[string]bool{
	"dear": true, "mr": true, "mrs": true, "ms": true, "miss": true, "dr": true, "prof": true,
	"bapak": true, "ibu": true, "pak": true, "bu": true, "sr": true, "sra": true, "herr": true,
	"frau": true, "mme": true, "mlle": true,
}

// nameStart accepts a capitalised given name or salutation, without
// allocating.
func nameStart(w []byte) bool {
	if len(w) < 2 || len(w) > 15 || w[0] < 'A' || w[0] > 'Z' {
		return false
	}
	var buf [15]byte
	for i, c := range w {
		buf[i] = c | 0x20
	}
	k := buf[:len(w)]
	return firstNames[string(k)] || salutations[string(k)]
}

func personName(m []byte) bool {
	sp := bytes.IndexByte(m, ' ')
	if sp < 0 {
		return false
	}
	first := strings.ToLower(string(m[:sp]))
	last := strings.ToLower(string(bytes.TrimSpace(m[sp+1:])))
	if i := strings.IndexByte(last, ' '); i >= 0 {
		last = last[i+1:] // a middle name or initial
	}
	return firstNames[first] && !notSurnames[last]
}

func nameSpecs() []pattern.Spec {
	return []pattern.Spec{{
		ID:       "pii.person_name",
		Category: detect.CategoryPII,
		// An optional salutation (consumed so that "Dear" is not read as a
		// given name), then a given name, an optional middle name or
		// initial, and a surname that may carry a particle or a hyphen.
		Pattern:  `\b(?:(?:Dear|Mr|Mrs|Ms|Miss|Dr|Prof|Bapak|Ibu|Pak|Bu|Sr|Sra|Herr|Frau|Mme|Mlle)\.? )?([A-Z][a-z]{1,14} (?:[A-Z]\.? |[A-Z][a-z]{1,14} )?(?:(?:van|von|de|da|del|di|le|la|bin|binti|al)[ -])?[A-Z][a-z]{1,20}(?:-[A-Z][a-z]{1,20})?)\b`,
		Group:    1,
		Validate: personName,
		Hint: hint("name", "nama", "customer", "patient", "employee", "client", "applicant", "member",
			"mr", "mrs", "ms", "dr", "dear", "signed", "contact", "beneficiary", "holder", "cardholder",
			"pasien", "nasabah", "karyawan"),
		RequireSupport: true,
		SupportScoped:  true,
		StartWord:      nameStart,
		Base:           0.55,
	}}
}
