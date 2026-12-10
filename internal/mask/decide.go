package mask

import (
	"github.com/slipalison/comporta/internal/model"
)

// Origin is where an origin engine says a result column comes from.
type Origin struct {
	// Name is the column's name in the result.
	Name string
	// Schema, Table and Column are the source column when Known.
	Schema, Table, Column string
	// Known: the engine traced the column to one table (or view) column.
	Known bool
	// WholeRow: the column is a whole row of Table (PostgreSQL "SELECT u
	// FROM users u").
	WholeRow bool
}

// Decision says which result columns to mask.
type Decision struct {
	Masked []bool
	// Explain lists the columns that are not masked yet but have no origin
	// in a PostgreSQL statement that reads a marked object: whether they
	// carry masked data depends on the plan (see PlanTaint).
	Explain []int
}

// Decide applies the origin rules to the described result columns.
func (c *Catalog) Decide(st *Statement, origins []Origin) Decision {
	d := Decision{Masked: make([]bool, len(origins))}
	trusted := c.originsTrusted(st)
	for i, o := range origins {
		if o.Known && trusted {
			d.Masked[i] = c.originMasked(o)
			continue
		}
		if c.unknownMasked(st, o) || (!trusted && st.StarOverMarked) {
			d.Masked[i] = true
			continue
		}
		if c.DB == model.Postgres && len(st.Cites) > 0 {
			d.Explain = append(d.Explain, i)
		}
	}
	return d
}

// originsTrusted is false when the engine's origins may be wrong for this
// statement: SQLite and SQL Server set operations (see untrustedOrigins),
// or, where the engine resolves views itself, a view the gateway cannot see
// through. PostgreSQL reports a view as the origin, which originMasked
// checks directly.
func (c *Catalog) originsTrusted(st *Statement) bool {
	if untrustedOrigins(c.DB, st.Scan) {
		return false
	}
	return c.DB == model.Postgres || !st.CitesTainted
}

func (c *Catalog) originMasked(o Origin) bool {
	t := key(o.Table)
	if o.WholeRow {
		return c.Marked[t]
	}
	return c.Policy.Match(o.Schema, o.Table, o.Column) || c.Tainted[t]
}

// unknownMasked decides a column without a trustworthy origin: an
// expression, an aggregate, a set operation. It is masked when its name is a
// masked column's, when the statement names a masked column anywhere (the
// expression may use it), when the statement builds whole rows over a
// marked object, or when it reads an object the gateway cannot see through.
// Otherwise count(*), upper(name) or to_char(created_at) stay readable.
//
// On PostgreSQL a mention alone does not mask: the plan shows each column's
// expression, so count(*) ... WHERE cpf IS NULL stays readable while
// upper(cpf) is masked (see PlanTaint).
func (c *Catalog) unknownMasked(st *Statement, o Origin) bool {
	mention := len(st.Mentions) > 0 && c.DB != model.Postgres
	return st.Fields[key(o.Name)] || mention || st.RowRisk || st.CitesTainted
}

// MaskedNames returns the names of the masked columns.
func MaskedNames(names []string, masked []bool) []string {
	var out []string
	for i, m := range masked {
		if m && i < len(names) {
			out = append(out, names[i])
		}
	}
	return out
}

// ByName is the strict engines' decision: a result column is masked when its
// name is that of a masked column the statement's objects carry (this is
// what keeps SELECT * safe).
func ByName(st *Statement, names []string) []bool {
	out := make([]bool, len(names))
	for i, n := range names {
		out[i] = st.Fields[key(n)]
	}
	return out
}
