package mask

import (
	"errors"
	"strings"
	"testing"

	"github.com/slipalison/comporta/internal/model"
)

func TestValidRule(t *testing.T) {
	long := strings.Repeat("x", MaxNameChars+1)
	cases := []struct {
		object, field string
		ok            bool
	}{
		{"users", "cpf", true},
		{"public.users", "cpf", true},
		{` "dbo"."T" `, "[x]", true},
		{"`shop`.`users`", "`cpf`", true},
		{"[]x", "cpf", false}, // stray quote characters: never a name the database reports
		{strings.Repeat("y", MaxNameChars), strings.Repeat("z", MaxNameChars), true},
		// Compile would drop these: nothing would be masked.
		{"main.", "cpf", false},
		{"users", `""`, false},
		{"[]", "cpf", false},
		{"``", "cpf", false},
		{`"".users`, "cpf", false},
		{".users", "cpf", false},
		{"users", "  ", false},
		{" ", "cpf", false},
		// Ambiguous or unreadable.
		{"db.public.users", "cpf", false},
		{"users", "a.b", false},
		{`users`, `"a.b"`, false},
		{`"my.schema"`, "cpf", false}, // splits at the dot: unbalanced quotes
		{"users", "c\x00pf", false},
		{"us\ners", "cpf", false},
		{long, "cpf", false},
		{"users", long, false},
	}
	for _, tc := range cases {
		m := model.Mask{Object: tc.object, Field: tc.field}
		err := ValidRule(model.Postgres, m)
		if (err == nil) != tc.ok {
			t.Errorf("ValidRule(%q, %q) = %v, want ok=%v", tc.object, tc.field, err, tc.ok)
			continue
		}
		if err != nil && !errors.Is(err, ErrInvalidRule) {
			t.Errorf("%q.%q: error %v does not wrap ErrInvalidRule", tc.object, tc.field, err)
		}
		// The contract with the engine: every valid mask compiles to a rule.
		if tc.ok && Compile([]model.Mask{m}) == nil {
			t.Errorf("%q.%q is valid but Compile drops it", tc.object, tc.field)
		}
	}
	if ValidRule(model.MongoDB, model.Mask{Object: "users", Field: "cpf"}) == nil || ValidRule(model.Redis, model.Mask{Object: "s:*"}) == nil {
		t.Error("non-SQL types have no rules yet")
	}
}
