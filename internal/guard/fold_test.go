package guard

import "testing"

func TestFold(t *testing.T) {
	for in, want := range map[string]string{
		"CPF": "cpf", "ｃｐｆ": "cpf", "ÇPF": "cpf", "c\u0327pf": "cpf", "c\u200bpf": "cpf",
		"Straße": "strasse", "ﬁle": "file", "users": "users", "": "",
	} {
		if got := Fold(in); got != want {
			t.Errorf("Fold(%q) = %q, want %q", in, got, want)
		}
	}
}
