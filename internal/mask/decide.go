package mask

import (
	"strings"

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
	// FromColumn marks the masked columns whose trusted origin is a masked
	// column (see Family); the others are Derived.
	FromColumn []bool
	// Explain lists the columns that are not masked yet but have no origin
	// in a PostgreSQL statement that reads a marked object: whether they
	// carry masked data depends on the plan (see PlanTaint).
	Explain []int
}

// Decide applies the origin rules to the described result columns.
func (c *Catalog) Decide(st *Statement, origins []Origin) Decision {
	d := Decision{Masked: make([]bool, len(origins)), FromColumn: make([]bool, len(origins))}
	trusted := c.originsTrusted(st)
	for i, o := range origins {
		if o.Known && trusted {
			f := c.originFamily(o)
			d.Masked[i], d.FromColumn[i] = f != Clear, f == FromColumn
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
// through. PostgreSQL reports a view as the origin, which originFamily
// checks directly.
func (c *Catalog) originsTrusted(st *Statement) bool {
	if untrustedOrigins(c.DB, st.Scan) {
		return false
	}
	return c.DB == model.Postgres || !st.CitesTainted
}

// originFamily decides a column with a trusted origin: a masked column's
// values are FromColumn; a whole row of a marked object, or a column of an
// object the gateway cannot see through, is Derived.
func (c *Catalog) originFamily(o Origin) Family {
	t := key(o.Table)
	switch {
	case o.WholeRow && c.Marked[t], !o.WholeRow && c.Tainted[t]:
		return Derived
	case !o.WholeRow && c.Policy.Match(o.Schema, o.Table, o.Column) && !c.IsComputed(o.Table, o.Column):
		return FromColumn
	case !o.WholeRow && c.Policy.Match(o.Schema, o.Table, o.Column):
		return Derived
	}
	return Clear
}

// Families turns the decision into a family per column.
func (d Decision) Families() []Family {
	out := make([]Family, len(d.Masked))
	for i, m := range d.Masked {
		switch {
		case m && d.FromColumn[i]:
			out[i] = FromColumn
		case m:
			out[i] = Derived
		}
	}
	return out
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
	return st.Fields[key(o.Name)] || mention || st.RowRisk || st.CitesTainted || len(st.Routines) > 0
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
// what keeps SELECT * safe). Strict engines refuse whatever could rename a
// value into such a column, so its values are FromColumn, unless another
// cited object has a column of that name. A qualified name (ClickHouse
// calls the second cpf of a join u.cpf) is masked by its last part, as
// Derived: anything can be aliased to such a name.
func ByName(st *Statement, names []string) []Family {
	out := make([]Family, len(names))
	for i, n := range names {
		k := key(n)
		switch {
		case st.Fields[k] && !st.Ambiguous[k]:
			out[i] = FromColumn
		case st.Fields[k] || st.Fields[lastPart(k)]:
			out[i] = Derived
		}
	}
	return out
}

func lastPart(name string) string {
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		return name[i+1:]
	}
	return name
}
