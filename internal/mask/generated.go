package mask

import (
	"github.com/slipalison/comporta/internal/guard"
	"github.com/slipalison/comporta/internal/model"
)

// Generated is a column the database computes from others of its row: a
// generated or computed column (SQLite, PostgreSQL, SQL Server, MySQL), a
// ClickHouse MATERIALIZED/ALIAS/DEFAULT column, an Oracle virtual column.
type Generated struct {
	Schema, Table, Column string
	// Expr is the expression, when Known; an unknown one is assumed to read
	// every column of the row.
	Expr  string
	Known bool
}

// GeneratedRules returns rules for the generated columns computed from a
// masked column of their own table: they hold the masked value, or a
// transformation of it, under another name. Generated columns may build on
// each other, so the rules grow until nothing changes.
func GeneratedRules(dbType model.DBType, pol *Policy, gens []Generated) []Rule {
	scans := make([]*guard.Scan, len(gens))
	for i, g := range gens {
		if g.Known {
			if sc, err := guard.ScanSQL(dbType, g.Expr); err == nil {
				scans[i] = sc
			}
		}
	}
	var out []Rule
	done := make([]bool, len(gens))
	for changed := true; changed; {
		changed = false
		cur := pol.With(out)
		for i, g := range gens {
			if done[i] {
				continue
			}
			if r, ok := generatedRule(cur, g, scans[i]); ok {
				out, done[i], changed = append(out, r), true, true
			}
		}
	}
	return out
}

func generatedRule(pol *Policy, g Generated, sc *guard.Scan) (Rule, bool) {
	rules := pol.TableRules(g.Schema, g.Table)
	if len(rules) == 0 {
		return Rule{}, false
	}
	fields := map[string]bool{}
	for _, r := range rules {
		fields[r.Field] = true
	}
	if sc != nil && len(sc.Match(fields)) == 0 {
		return Rule{}, false
	}
	return Rule{Schema: rules[0].Schema, Table: key(g.Table), Field: key(g.Column)}, true
}
