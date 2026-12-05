// Package validate holds checksum and format validators that confirm or
// reject pattern matches. Every function is pure, allocation-free where it
// can be, and safe for concurrent use.
package validate

import "math"

// Digits appends the ASCII digits of s to dst and returns it, skipping
// spaces, dashes and dots. It returns nil if s holds any other byte.
func Digits(dst []byte, s []byte) []byte {
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
			dst = append(dst, c-'0')
		case c == ' ' || c == '-' || c == '.':
		default:
			return nil
		}
	}
	return dst
}

// Luhn reports whether the digits (values 0 to 9) pass the Luhn mod-10 check
// used by payment cards and Canadian SINs.
func Luhn(d []byte) bool {
	if len(d) < 2 {
		return false
	}
	sum := 0
	double := false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i])
		if double {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		double = !double
	}
	return sum%10 == 0
}

// IBAN reports whether s is a valid International Bank Account Number: right
// length for its country, and the ISO 13616 mod-97 check equal to 1. Spaces
// are ignored.
func IBAN(s []byte) bool {
	var buf [34]byte
	n := 0
	for _, c := range s {
		if c == ' ' {
			continue
		}
		if n == len(buf) {
			return false
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		buf[n] = c
		n++
	}
	if n < 15 {
		return false
	}
	b := buf[:n]
	want, ok := ibanLength[string(b[:2])]
	if !ok || want != n {
		return false
	}
	rem := 0
	feed := func(c byte) bool {
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			v := int(c-'A') + 10
			rem = (rem*100 + v) % 97
		default:
			return false
		}
		return true
	}
	for _, c := range b[4:] {
		if !feed(c) {
			return false
		}
	}
	for _, c := range b[:4] {
		if !feed(c) {
			return false
		}
	}
	return rem == 1
}

var ibanLength = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22,
	"BH": 22, "BR": 29, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DK": 18,
	"DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18, "FR": 27, "GB": 22,
	"GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22,
	"IL": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LI": 21,
	"LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MR": 27,
	"MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25,
	"QA": 29, "RO": 24, "RS": 22, "SA": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27,
	"TN": 24, "TR": 26, "UA": 29, "VG": 24, "XK": 20,
}

// Verhoeff reports whether the digits pass the Verhoeff check used by India's
// Aadhaar number.
func Verhoeff(d []byte) bool {
	if len(d) < 2 {
		return false
	}
	c := 0
	for i := 0; i < len(d); i++ {
		c = verhoeffD[c][verhoeffP[i%8][d[len(d)-1-i]]]
	}
	return c == 0
}

var verhoeffD = [10][10]int{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
	{2, 3, 4, 0, 1, 7, 8, 9, 5, 6}, {3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
	{4, 0, 1, 2, 3, 9, 5, 6, 7, 8}, {5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
	{6, 5, 9, 8, 7, 1, 0, 4, 3, 2}, {7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
	{8, 7, 6, 5, 9, 3, 2, 1, 0, 4}, {9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
}

var verhoeffP = [8][10]int{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
	{5, 8, 0, 3, 7, 9, 6, 1, 4, 2}, {8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
	{9, 4, 5, 3, 1, 2, 6, 8, 7, 0}, {4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
	{2, 7, 9, 3, 8, 0, 6, 4, 1, 5}, {7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
}

// ABARouting reports whether nine digits form a valid US bank routing number:
// the 3-7-1 weighted checksum and a valid Federal Reserve prefix.
func ABARouting(d []byte) bool {
	if len(d) != 9 {
		return false
	}
	p := int(d[0])*10 + int(d[1])
	if !(p <= 12 || (p >= 21 && p <= 32) || (p >= 61 && p <= 72) || p == 80) {
		return false
	}
	sum := 3*(int(d[0])+int(d[3])+int(d[6])) +
		7*(int(d[1])+int(d[4])+int(d[7])) +
		int(d[2]) + int(d[5]) + int(d[8])
	return sum%10 == 0 && sum != 0
}

// USSSN reports whether nine digits could be an issued US Social Security
// Number: area not 000, 666 or 900-999, group not 00, serial not 0000, and
// not one of the well-known advertising numbers.
func USSSN(d []byte) bool {
	if len(d) != 9 {
		return false
	}
	area := int(d[0])*100 + int(d[1])*10 + int(d[2])
	group := int(d[3])*10 + int(d[4])
	serial := int(d[5])*1000 + int(d[6])*100 + int(d[7])*10 + int(d[8])
	if area == 0 || area == 666 || area >= 900 || group == 0 || serial == 0 {
		return false
	}
	if area == 78 && group == 5 && serial == 1120 { // 078-05-1120, the wallet card
		return false
	}
	if area == 123 && group == 45 && serial == 6789 {
		return false
	}
	return !allSame(d)
}

// BrazilCPF reports whether eleven digits pass the two CPF check digits.
func BrazilCPF(d []byte) bool {
	if len(d) != 11 || allSame(d) {
		return false
	}
	check := func(n int) int {
		sum := 0
		for i := 0; i < n; i++ {
			sum += int(d[i]) * (n + 1 - i)
		}
		r := (sum * 10) % 11
		if r == 10 {
			r = 0
		}
		return r
	}
	return check(9) == int(d[9]) && check(10) == int(d[10])
}

// SingaporeNRIC reports whether s (like S1234567D) passes the NRIC or FIN
// check letter.
func SingaporeNRIC(s []byte) bool {
	if len(s) != 9 {
		return false
	}
	prefix := s[0] &^ 0x20
	var w = [7]int{2, 7, 6, 5, 4, 3, 2}
	sum := 0
	for i := 0; i < 7; i++ {
		c := s[1+i]
		if c < '0' || c > '9' {
			return false
		}
		sum += int(c-'0') * w[i]
	}
	var table string
	switch prefix {
	case 'S':
		table = "JZIHGFEDCBA"
	case 'T':
		sum += 4
		table = "JZIHGFEDCBA"
	case 'F':
		table = "XWUTRQPNMLK"
	case 'G':
		sum += 4
		table = "XWUTRQPNMLK"
	default:
		return false
	}
	return s[8]&^0x20 == table[sum%11]
}

// Entropy returns the Shannon entropy of s in bits per byte. Random tokens
// score above about 4; words and repeated characters score lower.
func Entropy(s []byte) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range s {
		counts[c]++
	}
	n := float64(len(s))
	h := 0.0
	for _, k := range counts {
		if k == 0 {
			continue
		}
		p := float64(k) / n
		h -= p * math.Log2(p)
	}
	return h
}

// Sequential reports whether the digits run up or down by one, like 123456.
func Sequential(d []byte) bool {
	if len(d) < 3 {
		return false
	}
	up, down := true, true
	for i := 1; i < len(d); i++ {
		if int(d[i]) != (int(d[i-1])+1)%10 {
			up = false
		}
		if int(d[i]) != (int(d[i-1])+9)%10 {
			down = false
		}
	}
	return up || down
}

func allSame(d []byte) bool {
	for i := 1; i < len(d); i++ {
		if d[i] != d[0] {
			return false
		}
	}
	return true
}
