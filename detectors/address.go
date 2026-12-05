package detectors

import (
	"strings"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
)

// Street addresses in the shapes used by English-speaking countries,
// Indonesia, Germany, the Netherlands, France, Spain and Italy. Each shape
// needs a street word and a house number, which together are rare outside
// addresses; a nearby word such as "address" or "ship to" raises confidence.
var addressShapes = []string{
	// 221B Baker Street; 1600 Pennsylvania Ave NW, Washington, DC 20500.
	`\b\d{1,5}[A-Za-z]? (?:[A-Z][a-z]+ ){1,4}(?:Street|St|Road|Rd|Avenue|Ave|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Place|Pl|Way|Terrace|Close|Crescent|Highway|Hwy|Parkway|Pkwy|Square|Sq)\b\.?(?: [NS][EW]?\b)?(?:,? (?:Apt|Suite|Unit|Ste|Flat)\.? ?#?[A-Za-z0-9]{1,6})?(?:, (?:[A-Z][a-z]+ ?){1,3},? (?:[A-Z]{2} \d{5}(?:-\d{4})?|[A-Z]{1,2}\d[A-Z\d]? ?\d[A-Z]{2}))?`,
	// Jl. Jend. Sudirman No. 52, RT 03/RW 05.
	`\b(?:Jl|Jln|Jalan)\.? (?:[A-Z][A-Za-z.]* ){0,4}[A-Z][A-Za-z.]*,? No\.? ?\d{1,4}[A-Za-z]?(?:,? RT\.? ?\d{1,3} ?/ ?RW\.? ?\d{1,3})?`,
	// Hauptstraße 12, 10115 Berlin; Keizersgracht 123.
	`\b[A-ZÄÖÜ][a-zäöüß-]+(?:straße|strasse|str\.|weg|allee|platz|gasse|damm|ufer|straat|laan|plein|gracht|kade|singel) \d{1,4}[a-z]?(?:, \d{4,5} ?(?:[A-Z]{2} )?[A-ZÄÖÜ][a-zäöüß-]+)?`,
	// 12 rue de la Paix, 75002 Paris.
	`\b\d{1,4}(?: bis| ter)?,? (?:rue|avenue|boulevard|bd|place|chemin|allée|impasse|quai) (?:de la |de l'|du |des |de |d')?[A-ZÉ][\p{L}'-]+(?: [\p{L}'-]+){0,3}(?:,? \d{5} [A-ZÉ][\p{L}-]+)?`,
	// Calle Mayor, 5; Via Roma 10; Piazza di Spagna, n. 3.
	`\b(?:Calle|C/|Avenida|Avda\.|Plaza|Paseo|Via|Viale|Piazza|Corso|Largo) (?:de la |del |de |di |della |dei )?[A-Z][\p{L}'-]+(?: [\p{L}'-]+){0,3},? (?:n\.? ?º? ?)?\d{1,4}\b`,
}

var addressLead = map[string]bool{
	"Jl": true, "Jln": true, "Jalan": true, "Calle": true, "C": true, "Avenida": true, "Avda": true,
	"Plaza": true, "Paseo": true, "Via": true, "Viale": true, "Piazza": true, "Corso": true, "Largo": true,
}

var streetSuffixes = []string{"straße", "strasse", "str", "weg", "allee", "platz", "gasse", "damm", "ufer",
	"straat", "laan", "plein", "gracht", "kade", "singel"}

// addressStart accepts the words an address can begin with: a house
// number, a street-type word, or a German or Dutch street name.
func addressStart(w []byte) bool {
	if len(w) == 0 {
		return false
	}
	if w[0] >= '0' && w[0] <= '9' {
		return len(w) <= 6
	}
	if w[0] < 'A' || w[0] > 'Z' {
		return false
	}
	if addressLead[string(w)] {
		return true
	}
	for _, s := range streetSuffixes {
		if len(w) > len(s) && strings.HasSuffix(string(w), s) {
			return true
		}
	}
	return false
}

func addressSpecs() []pattern.Spec {
	return []pattern.Spec{{
		ID:       "pii.street_address",
		Category: detect.CategoryPII,
		Pattern:  strings.Join(addressShapes, "|"),
		Anchors: []string{
			"street", " st", "road", " rd", "avenue", " ave", "boulevard", "blvd", "lane", " ln",
			"drive", " dr", "court", " ct", "place", " pl", " way", "terrace", "close", "crescent",
			"highway", "hwy", "parkway", "pkwy", "square", " sq",
			"jl.", "jl ", "jln", "jalan",
			"straße", "strasse", "str.", "weg ", "allee", "platz", "gasse", "damm ", "ufer ",
			"straat", "laan ", "plein", "gracht", "kade ", "singel",
			"rue ", "bd ", "chemin", "allée", "impasse", "quai",
			"calle", "c/", "avenida", "avda.", "plaza", "paseo", "via ", "viale", "piazza", "corso", "largo",
		},
		Hint: hint("address", "addr", "alamat", "adresse", "dirección", "direccion", "indirizzo", "adres",
			"ship", "shipping", "deliver", "delivery", "billing", "mailing", "residence", "resides", "lives",
			"domicile", "home", "kirim", "rumah"),
		Base:       0.6,
		LineScoped: true,
		StartWord:  addressStart,
	}}
}
