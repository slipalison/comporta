package mask

import (
	"slices"
	"strings"

	"github.com/slipalison/comporta/internal/model"
)

// Rule is one masked column, lower case. An empty Schema matches any schema.
type Rule struct {
	Schema, Table, Field string
}

// Policy is a connection's masked columns, compiled for matching. Names
// compare case-insensitively: a database that folds case differently from
// how the admin typed the name must not escape the mask.
type Policy struct {
	rules  map[string][]Rule // by table
	fields map[string]bool
	tables map[string]bool
}

// Compile builds the policy of a connection's masks; nil when there are none,
// so callers can keep the unmasked path free of any cost.
func Compile(masks []model.Mask) *Policy {
	var rules []Rule
	for _, m := range masks {
		schema, table := splitObject(m.Object)
		field := unquote(m.Field)
		if table == "" || field == "" {
			continue
		}
		rules = append(rules, Rule{Schema: schema, Table: table, Field: field})
	}
	if len(rules) == 0 {
		return nil
	}
	return newPolicy(rules)
}

func newPolicy(rules []Rule) *Policy {
	p := &Policy{rules: map[string][]Rule{}, fields: map[string]bool{}, tables: map[string]bool{}}
	for _, r := range rules {
		r = Rule{Schema: key(r.Schema), Table: key(r.Table), Field: key(r.Field)}
		if slices.Contains(p.rules[r.Table], r) {
			continue
		}
		p.rules[r.Table] = append(p.rules[r.Table], r)
		p.fields[r.Field] = true
		p.tables[r.Table] = true
	}
	return p
}

// splitObject parses "table" or "schema.table" (at most one dot).
func splitObject(object string) (schema, table string) {
	object = strings.TrimSpace(object)
	if i := strings.LastIndex(object, "."); i >= 0 {
		return unquote(object[:i]), unquote(object[i+1:])
	}
	return "", unquote(object)
}

// unquote lower-cases a name and drops the quotes an admin may have typed
// around it ("x", `x`, [x]).
func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		switch first, last := s[0], s[len(s)-1]; {
		case first == '"' && last == '"', first == '`' && last == '`', first == '[' && last == ']':
			s = s[1 : len(s)-1]
		}
	}
	return key(strings.TrimSpace(s))
}

// Match reports whether schema.table.field is masked. An unknown schema ("")
// matches any rule for the table.
func (p *Policy) Match(schema, table, field string) bool {
	if p == nil {
		return false
	}
	schema, field = key(schema), key(field)
	for _, r := range p.rules[key(table)] {
		if r.Field == field && (r.Schema == "" || schema == "" || r.Schema == schema) {
			return true
		}
	}
	return false
}

// TableRules returns the rules that apply to schema.table (an unknown
// schema "" matches every rule of the table).
func (p *Policy) TableRules(schema, table string) []Rule {
	if p == nil {
		return nil
	}
	schema = key(schema)
	var out []Rule
	for _, r := range p.rules[key(table)] {
		if r.Schema == "" || schema == "" || r.Schema == schema {
			out = append(out, r)
		}
	}
	return out
}

// Fields is the set of masked column names, lower case.
func (p *Policy) Fields() map[string]bool {
	if p == nil {
		return nil
	}
	return p.fields
}

// Tables is the set of tables (and, once derived, views) with masked
// columns, lower case and without schema.
func (p *Policy) Tables() map[string]bool {
	if p == nil {
		return nil
	}
	return p.tables
}

// Rules lists the rules, sorted.
func (p *Policy) Rules() []Rule {
	if p == nil {
		return nil
	}
	var out []Rule
	for _, rs := range p.rules {
		out = append(out, rs...)
	}
	slices.SortFunc(out, func(a, b Rule) int {
		return strings.Compare(a.Schema+"."+a.Table+"."+a.Field, b.Schema+"."+b.Table+"."+b.Field)
	})
	return out
}

// With returns a policy that also masks the extra rules (columns derived
// from masked ones, such as a view's).
func (p *Policy) With(extra []Rule) *Policy {
	if len(extra) == 0 {
		return p
	}
	return newPolicy(append(p.Rules(), extra...))
}

// Unqualified returns the policy with the schema dropped from the rules for
// which drop is true (all of them when drop is nil): such a rule then
// matches its table in any schema.
func (p *Policy) Unqualified(drop func(Rule) bool) *Policy {
	rules := p.Rules()
	changed := false
	for i, r := range rules {
		if r.Schema != "" && (drop == nil || drop(r)) {
			rules[i].Schema, changed = "", true
		}
	}
	if !changed {
		return p
	}
	return newPolicy(rules)
}

// Fingerprint identifies the policy, to key caches computed from it.
func (p *Policy) Fingerprint() string {
	var b strings.Builder
	for _, r := range p.Rules() {
		b.WriteString(r.Schema + "." + r.Table + "." + r.Field + "\n")
	}
	return b.String()
}
