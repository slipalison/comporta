package guard

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

var folder = cases.Fold()

// Fold is how names are compared for masking: compatibility decomposition
// (a full-width ｃｐｆ is cpf), without combining marks or invisible format
// characters (an accent-insensitive collation finds cpf from çpf), case
// folded. It errs towards more matches: two names that some collation could
// treat as one fold alike.
func Fold(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		return strings.ToLower(s)
	}
	var b strings.Builder
	for _, r := range norm.NFKD.String(s) {
		if !unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf) {
			b.WriteRune(r)
		}
	}
	return norm.NFKC.String(folder.String(b.String()))
}
