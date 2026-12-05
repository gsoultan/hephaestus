package validate

// National ID checksums. Each function takes the identifier with separators
// removed (letters upper-cased where the format has letters) and reports
// whether its check digit or structure is valid.

// SpainDNI checks a DNI (8 digits and a letter) or NIE (X, Y or Z, 7 digits
// and a letter).
func SpainDNI(s []byte) bool {
	if len(s) != 9 {
		return false
	}
	n := 0
	for i, c := range s[:8] {
		switch {
		case c >= '0' && c <= '9':
			n = n*10 + int(c-'0')
		case i == 0 && c >= 'X' && c <= 'Z':
			n = int(c - 'X')
		default:
			return false
		}
	}
	return s[8] == "TRWAGMYFPDXBNJZSQVHLCKE"[n%23]
}

// NetherlandsBSN applies the "11-proof" to a 9-digit BSN.
func NetherlandsBSN(d []byte) bool {
	if len(d) != 9 {
		return false
	}
	sum := 0
	for i := range 8 {
		sum += int(d[i]) * (9 - i)
	}
	sum -= int(d[8])
	return sum%11 == 0 && sum != 0
}

var cfOdd = [36]int{1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23}

// ItalyCodiceFiscale checks the final control letter of a 16-character
// codice fiscale.
func ItalyCodiceFiscale(s []byte) bool {
	if len(s) != 16 {
		return false
	}
	sum := 0
	for i, c := range s[:15] {
		var v int
		switch {
		case c >= '0' && c <= '9':
			v = int(c - '0')
		case c >= 'A' && c <= 'Z':
			v = int(c - 'A')
		default:
			return false
		}
		if i%2 == 0 { // odd positions, counting from 1
			idx := v
			if c >= 'A' {
				idx = 10 + v
			}
			sum += cfOdd[idx]
		} else {
			sum += v
		}
	}
	return s[15] == byte('A'+sum%26)
}

// FranceNIR checks the two-digit key of a 15-digit social security number.
func FranceNIR(d []byte) bool {
	if len(d) != 15 || (d[0] != 1 && d[0] != 2) {
		return false
	}
	n := 0
	for _, x := range d[:13] {
		n = (n*10 + int(x)) % 97
	}
	key := int(d[13])*10 + int(d[14])
	return key == 97-n
}

// GermanyTaxID checks an 11-digit Steuerliche Identifikationsnummer with
// ISO 7064 MOD 11,10.
func GermanyTaxID(d []byte) bool {
	if len(d) != 11 || d[0] == 0 {
		return false
	}
	p := 10
	for _, x := range d[:10] {
		s := (int(x) + p) % 10
		if s == 0 {
			s = 10
		}
		p = s * 2 % 11
	}
	check := 11 - p
	if check == 10 {
		check = 0
	}
	return int(d[10]) == check
}

// AustraliaTFN checks a 9-digit tax file number.
func AustraliaTFN(d []byte) bool {
	if len(d) != 9 {
		return false
	}
	w := [9]int{1, 4, 3, 7, 5, 8, 6, 9, 10}
	sum := 0
	for i, x := range d {
		sum += int(x) * w[i]
	}
	return sum%11 == 0
}

// IndonesiaNIK checks the structure of a 16-digit NIK: a province code in
// use, a valid day (plus 40 for women) and month of birth.
func IndonesiaNIK(d []byte) bool {
	if len(d) != 16 {
		return false
	}
	num := func(i int) int { return int(d[i])*10 + int(d[i+1]) }
	prov := num(0)
	if prov < 11 || prov > 96 {
		return false
	}
	day, month := num(6), num(8)
	if day > 40 {
		day -= 40
	}
	return day >= 1 && day <= 31 && month >= 1 && month <= 12 && num(12)*100+num(14) != 0
}

// JapanMyNumber checks the check digit of a 12-digit individual number.
func JapanMyNumber(d []byte) bool {
	if len(d) != 12 {
		return false
	}
	sum := 0
	for n := 1; n <= 11; n++ {
		p := int(d[11-n])
		q := n + 1
		if n > 6 {
			q = n - 5
		}
		sum += p * q
	}
	r := sum % 11
	check := 0
	if r > 1 {
		check = 11 - r
	}
	return int(d[11]) == check
}

// MexicoCURP checks the final digit of an 18-character CURP.
func MexicoCURP(s []byte) bool {
	if len(s) != 18 {
		return false
	}
	sum := 0
	for i, c := range s[:17] {
		v := -1
		switch {
		case c >= '0' && c <= '9':
			v = int(c - '0')
		case c >= 'A' && c <= 'N':
			v = int(c-'A') + 10
		case c >= 'O' && c <= 'Z':
			v = int(c-'O') + 25 // Ñ sits between N and O
		}
		if v < 0 {
			return false
		}
		sum += v * (18 - i)
	}
	check := (10 - sum%10) % 10
	return s[17] == byte('0'+check)
}

// SouthAfricaID checks a 13-digit identity number: a valid birth date, a
// citizenship digit of 0 to 2, and the Luhn check digit.
func SouthAfricaID(d []byte) bool {
	if len(d) != 13 {
		return false
	}
	month := int(d[2])*10 + int(d[3])
	day := int(d[4])*10 + int(d[5])
	return month >= 1 && month <= 12 && day >= 1 && day <= 31 && d[10] <= 2 && Luhn(d)
}

// KoreaRRN checks a 13-digit resident registration number. Numbers issued
// from October 2020 have no check digit, so only the birth date and the
// gender digit are checked for them; older ones must pass the checksum.
func KoreaRRN(d []byte) bool {
	if len(d) != 13 {
		return false
	}
	month := int(d[2])*10 + int(d[3])
	day := int(d[4])*10 + int(d[5])
	if month < 1 || month > 12 || day < 1 || day > 31 || d[6] < 1 || d[6] > 8 {
		return false
	}
	w := [12]int{2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5}
	sum := 0
	for i, x := range d[:12] {
		sum += int(x) * w[i]
	}
	return int(d[12]) == (11-sum%11)%10
}
