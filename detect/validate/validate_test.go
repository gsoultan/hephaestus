package validate

import "testing"

func digits(s string) []byte { return Digits(nil, []byte(s)) }

func TestChecks(t *testing.T) {
	tests := []struct {
		name  string
		check func([]byte) bool
		in    []byte
		want  bool
	}{
		{"luhn valid visa", Luhn, digits("4526 0181 5908 3012"), true},
		{"luhn off by one", Luhn, digits("4526 0181 5908 3013"), false},
		{"iban valid", IBAN, []byte("DE89 3704 0044 0532 0130 00"), true},
		{"iban bad check", IBAN, []byte("DE89370400440532013001"), false},
		{"iban wrong length", IBAN, []byte("DE8937040044053201300"), false},
		{"iban unknown country", IBAN, []byte("XX89370400440532013000"), false},
		{"verhoeff valid", Verhoeff, digits("793518190935"), true},
		{"verhoeff invalid", Verhoeff, digits("793518190936"), false},
		{"aba valid", ABARouting, digits("021000021"), true},
		{"aba invalid", ABARouting, digits("021000022"), false},
		{"ssn valid", USSSN, digits("536-22-1874"), true},
		{"ssn area 000", USSSN, digits("000-22-1874"), false},
		{"ssn area 9xx", USSSN, digits("936-22-1874"), false},
		{"ssn advertising", USSSN, digits("078-05-1120"), false},
		{"cpf valid", BrazilCPF, digits("786.579.754-08"), true},
		{"cpf invalid", BrazilCPF, digits("786.579.754-09"), false},
		{"cpf repeated", BrazilCPF, digits("111.111.111-11"), false},
		{"nric valid", SingaporeNRIC, []byte("S3231948C"), true},
		{"nric bad letter", SingaporeNRIC, []byte("S3231948D"), false},
		{"sequential up", Sequential, digits("123456"), true},
		{"sequential down", Sequential, digits("987654"), true},
		{"not sequential", Sequential, digits("193456"), false},
	}
	for _, tt := range tests {
		if got := tt.check(tt.in); got != tt.want {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestDigitsRejectsLetters(t *testing.T) {
	if Digits(nil, []byte("12a4")) != nil {
		t.Error("Digits should return nil for a non-digit, non-separator byte")
	}
}

func TestEntropy(t *testing.T) {
	if e := Entropy([]byte("aaaaaaaa")); e != 0 {
		t.Errorf("entropy of a repeated byte = %v, want 0", e)
	}
	if e := Entropy([]byte("O+HbkQfyy+KV5zjR3j1twdTKWTddB/XhkAS1voQG")); e < 4 {
		t.Errorf("entropy of a random token = %v, want at least 4", e)
	}
}
