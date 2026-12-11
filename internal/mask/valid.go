package mask

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/slipalison/comporta/internal/model"
)

// MaxNameChars bounds the object and the field of a mask, in characters.
const MaxNameChars = 200

// ErrInvalidRule is wrapped by every error of ValidRule.
var ErrInvalidRule = errors.New("invalid masked column")

// ValidRule reports whether Compile turns m into a rule for a connection of
// type dbType. It parses the mask exactly as Compile does (splitObject and
// unquote), so a mask the admin saves is never one the engine silently
// drops: what the UI shows as protected is what gets masked.
func ValidRule(dbType model.DBType, m model.Mask) error {
	if !dbType.IsSQL() {
		return fmt.Errorf("%w: %s has no SQL columns to mask", ErrInvalidRule, dbType)
	}
	if err := validName("object", m.Object); err != nil {
		return err
	}
	if err := validName("field", m.Field); err != nil {
		return err
	}
	object := strings.TrimSpace(m.Object)
	if strings.Count(object, ".") > 1 {
		return fmt.Errorf("%w: the object is \"table\" or \"schema.table\", with at most one dot", ErrInvalidRule)
	}
	schema, table := splitObject(object)
	field := unquote(m.Field)
	switch {
	case table == "":
		return fmt.Errorf("%w: the table name is empty", ErrInvalidRule)
	case strings.Contains(object, ".") && schema == "":
		return fmt.Errorf("%w: the schema before the dot is empty", ErrInvalidRule)
	case field == "":
		return fmt.Errorf("%w: the column name is empty", ErrInvalidRule)
	case strings.Contains(field, "."):
		return fmt.Errorf("%w: a column name has no dot", ErrInvalidRule)
	}
	// Quotes left after unquote were unbalanced ("a.b" split at its dot):
	// such a name can never equal one the database reports.
	for _, name := range []string{schema, table, field} {
		if strings.ContainsAny(name, "\"`[]") {
			return fmt.Errorf("%w: unbalanced quotes in %q", ErrInvalidRule, name)
		}
	}
	return nil
}

// validName checks the raw text: not blank, not too long, no control
// characters (which would hide what is masked in the UI and the audit log).
func validName(what, s string) error {
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return fmt.Errorf("%w: the %s is empty", ErrInvalidRule, what)
	case utf8.RuneCountInString(s) > MaxNameChars:
		return fmt.Errorf("%w: the %s is longer than %d characters", ErrInvalidRule, what, MaxNameChars)
	case strings.IndexFunc(s, unicode.IsControl) >= 0:
		return fmt.Errorf("%w: the %s has a control character", ErrInvalidRule, what)
	}
	return nil
}
