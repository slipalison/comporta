// Package mask hides the values of masked columns from the AI. Values are
// replaced by stable pseudonyms: the same value always gives the same token,
// so the AI can still tell rows apart and match them across queries, but it
// cannot recover the value without the gateway's key.
package mask

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"time"
)

// TokenPrefix starts every pseudonym, so the AI (and a reader of the audit
// log) can tell a masked value from data.
const TokenPrefix = "masked:"

// tokenHexLen is how much of the HMAC a token keeps: 48 bits, enough to keep
// distinct values apart in any result a query can return.
const tokenHexLen = 12

const keyInfo = "comporta/mask/v1"

// DeriveKey derives the pseudonym key from the gateway's master key, so
// there is no other secret to keep. Changing the master key changes every
// pseudonym.
func DeriveKey(master []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, master, nil, keyInfo, 32)
}

// Pseudonymizer turns values into tokens with HMAC-SHA256 under its key.
type Pseudonymizer struct {
	key []byte
}

func NewPseudonymizer(key []byte) *Pseudonymizer {
	return &Pseudonymizer{key: append([]byte(nil), key...)}
}

// Token returns the pseudonym of v. Nil stays nil: whether a value is set is
// not hidden.
func (p *Pseudonymizer) Token(v any) any {
	if v == nil {
		return nil
	}
	mac := hmac.New(sha256.New, p.key)
	mac.Write(canonical(v))
	return TokenPrefix + hex.EncodeToString(mac.Sum(nil))[:tokenHexLen]
}

// canonical is the byte form a value is hashed in. Text and the number or
// date it may hold give different tokens; that is fine, tokens only need to
// be stable for the same value of the same column.
func canonical(v any) []byte {
	switch x := v.(type) {
	case string:
		return []byte(x)
	case []byte:
		return x
	case json.Number:
		return []byte(x)
	case int64:
		return strconv.AppendInt(nil, x, 10)
	case float64:
		return strconv.AppendFloat(nil, x, 'g', -1, 64)
	case bool:
		return strconv.AppendBool(nil, x)
	case time.Time:
		return []byte(x.UTC().Format(time.RFC3339Nano))
	case json.RawMessage:
		return x
	}
	if b, err := json.Marshal(v); err == nil {
		return b
	}
	return fmt.Append(nil, v)
}
