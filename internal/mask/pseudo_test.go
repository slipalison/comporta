package mask

import (
	"strings"
	"testing"
)

func TestTokenIsStableAndKeyed(t *testing.T) {
	a := NewPseudonymizer([]byte("key-a-0123456789abcdef0123456789"))
	b := NewPseudonymizer([]byte("key-b-0123456789abcdef0123456789"))
	t1, t2 := a.Token("123.456.789-00"), a.Token("123.456.789-00")
	if t1 != t2 {
		t.Fatalf("same value, different tokens: %v %v", t1, t2)
	}
	if s, _ := t1.(string); !strings.HasPrefix(s, TokenPrefix) || len(s) != len(TokenPrefix)+tokenHexLen {
		t.Fatalf("bad token %q", t1)
	}
	if a.Token("123.456.789-00") == a.Token("123.456.789-01") {
		t.Fatal("different values gave the same token")
	}
	if a.Token("x") == b.Token("x") {
		t.Fatal("token does not depend on the key")
	}
	if a.Token(nil) != nil {
		t.Fatal("nil must stay nil")
	}
	if a.Token(int64(7)) != a.Token(int64(7)) || a.Token([]byte("x")) != a.Token("x") {
		t.Fatal("canonical forms are not stable")
	}
}

func TestDeriveKey(t *testing.T) {
	k1, err := DeriveKey(make([]byte, 32))
	if err != nil || len(k1) != 32 {
		t.Fatalf("DeriveKey: %v %d", err, len(k1))
	}
	k2, _ := DeriveKey(append(make([]byte, 31), 1))
	if string(k1) == string(k2) {
		t.Fatal("different master keys gave the same mask key")
	}
}

func TestTokenFamilies(t *testing.T) {
	p := NewPseudonymizer([]byte("k"))
	col, der := p.TokenIn(FromColumn, "1990-01-01"), p.TokenIn(Derived, "1990-01-01")
	if col == der || p.Token("1990-01-01") != col {
		t.Fatalf("families must differ, and Token is FromColumn: %v %v", col, der)
	}
	for _, tok := range []any{col, der} {
		if s, _ := tok.(string); len(s) != len(TokenPrefix)+tokenHexLen || s[:len(TokenPrefix)] != TokenPrefix {
			t.Errorf("format: %v", tok)
		}
	}
	if p.TokenIn(Derived, nil) != nil {
		t.Error("nil stays nil")
	}
}
