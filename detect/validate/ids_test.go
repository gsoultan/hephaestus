package validate

import "testing"

func digitsOf(s string) []byte {
	return Digits(nil, []byte(s))
}

func TestNationalIDs(t *testing.T) {
	cases := []struct {
		name  string
		check func([]byte) bool
		in    []byte
		want  bool
	}{
		{"dni ok", SpainDNI, []byte("12345678Z"), true},
		{"dni bad letter", SpainDNI, []byte("12345678A"), false},
		{"nie ok", SpainDNI, []byte("X1234567L"), true},
		{"bsn ok", NetherlandsBSN, digitsOf("111222333"), true},
		{"bsn bad", NetherlandsBSN, digitsOf("111222334"), false},
		{"cf ok", ItalyCodiceFiscale, []byte("RSSMRA85T10A562S"), true},
		{"cf bad", ItalyCodiceFiscale, []byte("RSSMRA85T10A562T"), false},
		{"steuer ok", GermanyTaxID, digitsOf("86095742719"), true},
		{"steuer bad", GermanyTaxID, digitsOf("86095742718"), false},
		{"tfn ok", AustraliaTFN, digitsOf("123456782"), true},
		{"tfn bad", AustraliaTFN, digitsOf("123456783"), false},
		{"curp ok", MexicoCURP, []byte("HEGG560427MVZRRL04"), true},
		{"curp bad", MexicoCURP, []byte("HEGG560427MVZRRL05"), false},
		{"za ok", SouthAfricaID, digitsOf("8001015009087"), true},
		{"za bad", SouthAfricaID, digitsOf("8001015009088"), false},
		{"mynumber ok", JapanMyNumber, digitsOf("123456789018"), true},
		{"mynumber bad", JapanMyNumber, digitsOf("123456789017"), false},
		{"nir ok", FranceNIR, digitsOf("1 85 05 78 006 084 91"), true},
		{"nir bad", FranceNIR, digitsOf("1 85 05 78 006 084 92"), false},
		{"rrn ok", KoreaRRN, digitsOf("850315-1234566"), true},
		{"rrn bad", KoreaRRN, digitsOf("850315-1234567"), false},
		{"nik ok", IndonesiaNIK, digitsOf("3171014509900001"), true},
		{"nik bad month", IndonesiaNIK, digitsOf("3171014513900001"), false},
		{"nik bad province", IndonesiaNIK, digitsOf("0171014509900001"), false},
	}
	for _, c := range cases {
		if got := c.check(c.in); got != c.want {
			t.Errorf("%s: %s = %v, want %v", c.name, c.in, got, c.want)
		}
	}
}
