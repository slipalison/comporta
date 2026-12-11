package mask

import (
	"maps"
	"slices"
	"strings"

	"github.com/slipalison/comporta/internal/guard"
	"github.com/slipalison/comporta/internal/model"
)

// Kinds of catalog objects.
const (
	KindView    = "view"
	KindRoutine = "routine"
	KindSynonym = "synonym"
	// KindTable is a ClickHouse table that reads other tables' columns by
	// name: Distributed, Merge, Buffer. (Materialized views, live views and
	// dictionaries can rename columns, so they are views.)
	KindTable = "table"
)

// Object is a view, routine or synonym read from the database catalog.
type Object struct {
	Schema, Name, Kind string
	// Definition is the SQL text (a synonym's is its target name).
	Definition string
	// Known is false when the definition could not be read (no permission,
	// truncated): such an object is assumed to expose masked data.
	Known bool
}

// Catalog is a connection's policy extended with what its database catalog
// says: which objects read masked data and which the gateway cannot see
// through.
type Catalog struct {
	DB     model.DBType
	Policy *Policy
	// Marked holds, lower case and without schema, the tables with masked
	// columns and every object that reads them (views, routines, synonyms).
	Marked map[string]bool
	// Tainted holds the marked objects the gateway cannot see through.
	// Origin engines mask every column of theirs that has no trustworthy
	// origin; strict engines refuse statements that cite them.
	Tainted map[string]bool
	// Views are the marked, untainted views whose derived masked columns
	// the origin engines still have to work out (see WithDerived).
	Views []Object
	// fields are the masked column names; derived holds, per view, the
	// names of its columns that carry masked values. A derived name only
	// counts in statements that cite its view: a view column called "name"
	// must not make every "name" suspicious.
	fields  map[string]bool
	derived map[string]map[string]bool
	// objFields holds, per marked object, the masked column names its data
	// can carry: a table's masked columns, and for a view, routine, synonym
	// or proxy those of the objects it reads. A statement's mention of a
	// masked name only counts when it reads an object that carries it, so
	// that orders.cpf is not protected because users.cpf is.
	objFields map[string]map[string]bool
	// holders (strict engines): masked name → every object, marked or not,
	// with a column of that name (see WithHolders). holdersUnknown: they
	// could not be read.
	holders        map[string]map[string]bool
	holdersUnknown bool
	// routines: the marked routines, and synonyms of them.
	routines map[string]bool
	// computed: table → masked columns whose values are computed from a
	// masked column (generated columns, view expressions) rather than
	// stored in it; they are Derived, never pseudonymized.
	computed map[string]map[string]bool
}

// WithComputed records masked columns computed from masked data (see
// Catalog.computed).
func (c *Catalog) WithComputed(rules []Rule) *Catalog {
	out := *c
	out.computed = map[string]map[string]bool{}
	for t, fs := range c.computed {
		out.computed[t] = fs
	}
	for _, r := range rules {
		t := key(r.Table)
		if out.computed[t] == nil {
			out.computed[t] = map[string]bool{}
		}
		out.computed[t][key(r.Field)] = true
	}
	return &out
}

// IsComputed reports whether a masked column holds values computed from
// masked data rather than stored ones.
func (c *Catalog) IsComputed(table, column string) bool { return c.computed[key(table)][key(column)] }

func (c *Catalog) markRoutines(objs []Object) {
	c.routines = map[string]bool{}
	for _, o := range objs {
		if o.Kind == KindRoutine && c.Marked[key(o.Name)] {
			c.routines[key(o.Name)] = true
		}
	}
	for _, o := range objs {
		if _, target := splitObject(o.Definition); o.Kind == KindSynonym && c.routines[target] {
			c.routines[key(o.Name)] = true
		}
	}
}

// relFields returns the masked names of a relation known by its schema and
// name: the rules for that schema.table (a rule without schema matches any
// schema), or for a marked object the policy does not name (a materialized
// view), the names it carries.
func (c *Catalog) relFields(schema, name string) map[string]bool {
	out := map[string]bool{}
	if c.Policy.Tables()[key(name)] {
		for _, r := range c.Policy.TableRules(schema, name) {
			out[r.Field] = true
		}
		return out
	}
	if c.Marked[key(name)] {
		return c.fieldsOf([]string{name})
	}
	return out
}

// PlanDecidesMentions reports whether the statement's mentions of masked
// names can be left to the plan (PostgreSQL): it names only tables of the
// policy and masked columns of theirs, so the plan's schema-qualified
// relations tell whether the mention reads a masked column (public.contacts
// is not the protected crm.contacts). A mention through a view or routine
// is not visible in the plan and is decided by name.
func (c *Catalog) PlanDecidesMentions(st *Statement) bool {
	if c.DB != model.Postgres || len(st.Mentions) == 0 {
		return false
	}
	tables := c.Policy.Tables()
	for _, o := range st.Cites {
		if !tables[key(o)] || c.derived[key(o)] != nil {
			return false // a view: its derived columns are not in the plan
		}
	}
	for _, m := range st.Mentions {
		if !c.fields[m] {
			return false
		}
	}
	return true
}

// FieldNames lists the masked names objects carry, sorted.
func (c *Catalog) FieldNames() []string {
	set := map[string]bool{}
	for _, fs := range c.objFields {
		for f := range fs {
			set[f] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// WithHolders records, per masked name, the objects of the database that
// have a column with that name (names without schema); nil means they
// could not be read. On strict engines a result column matched by name is
// read straight from the masked column only when no other object the
// statement cites has a column of the same name (SELECT * FROM orders,
// users returns two cpf columns, one of them writable at will).
func (c *Catalog) WithHolders(holders map[string][]string) *Catalog {
	c.holdersUnknown = holders == nil
	c.holders = map[string]map[string]bool{}
	for f, objs := range holders {
		set := map[string]bool{}
		for _, o := range objs {
			set[key(o)] = true
		}
		c.holders[key(f)] = set
	}
	return c
}

func (c *Catalog) computedIn(sc *guard.Scan, field string) bool {
	for t, fs := range c.computed {
		if fs[field] && len(sc.Match(map[string]bool{t: true})) > 0 {
			return true
		}
	}
	return false
}

// ambiguous returns the masked names of a statement that another cited
// object also has, or that a cited object computes (strict engines only).
func (c *Catalog) ambiguous(sc *guard.Scan, fields map[string]bool) map[string]bool {
	if c.DB.MaskMode() != model.MaskStrict || c.holders == nil && !c.holdersUnknown && len(c.computed) == 0 {
		return nil
	}
	out := map[string]bool{}
	for f := range fields {
		if c.computedIn(sc, f) {
			out[f] = true // computed: Derived, like an ambiguous name
			continue
		}
		if c.holdersUnknown {
			out[f] = true
			continue
		}
		for _, o := range sc.Match(c.holders[f]) {
			if !c.objFields[o][f] {
				out[f] = true
			}
		}
	}
	return out
}

// BuildCatalog works out the closure of marked and tainted objects.
func BuildCatalog(dbType model.DBType, pol *Policy, objs []Object) *Catalog {
	c := &Catalog{DB: dbType, Policy: pol, Marked: map[string]bool{}, Tainted: map[string]bool{}, fields: pol.Fields()}
	for t := range pol.Tables() {
		c.Marked[t] = true
	}
	scans := make([]*guard.Scan, len(objs))
	for i, o := range objs {
		if o.Known {
			sc, err := guard.ScanSQL(dbType, o.Definition)
			// An object that reads another database (or a synonym of one)
			// cannot be seen through: it is treated as unreadable.
			if err == nil && sc.RemoteName() == "" && (o.Kind != KindSynonym || !strings.Contains(o.Definition, "@")) {
				scans[i] = sc
			}
		}
	}
	c.fixedPoint(objs, func(i int) bool {
		return scans[i] == nil || len(scans[i].Match(c.Marked)) > 0 || c.proxiesField(objs[i], scans[i])
	}, c.Marked)
	c.objectFields(objs, scans)
	c.fixedPoint(objs, func(i int) bool {
		return c.Marked[key(objs[i].Name)] && c.taints(objs[i], scans[i])
	}, c.Tainted)
	c.materializedTargets(objs, scans)
	c.markRoutines(objs)
	for i, o := range objs {
		if o.Kind == KindView && scans[i] != nil && c.Marked[key(o.Name)] && !c.Tainted[key(o.Name)] {
			c.Views = append(c.Views, o)
		}
	}
	return c
}

func key(name string) string { return guard.Fold(name) }

// fixedPoint adds to set the objects for which in(i) holds, until nothing
// changes (definitions can depend on each other in any order).
func (c *Catalog) fixedPoint(objs []Object, in func(i int) bool, set map[string]bool) {
	for changed := true; changed; {
		changed = false
		for i, o := range objs {
			if k := key(o.Name); !set[k] && in(i) {
				set[k], changed = true, true
			}
		}
	}
}

// objectFields works out objFields: a policy table carries its rules'
// fields; any other marked object those of the marked objects its
// definition cites, every masked name when its definition is unknown, and
// for a by-name proxy the masked names in its column list.
func (c *Catalog) objectFields(objs []Object, scans []*guard.Scan) {
	c.objFields = map[string]map[string]bool{}
	for _, r := range c.Policy.Rules() {
		c.addFields(r.Table, map[string]bool{r.Field: true})
	}
	for changed := true; changed; {
		changed = false
		for i, o := range objs {
			if k := key(o.Name); c.Marked[k] {
				changed = c.addFields(k, c.definitionFields(o, scans[i])) || changed
			}
		}
	}
}

func (c *Catalog) definitionFields(o Object, sc *guard.Scan) map[string]bool {
	if sc == nil {
		return c.fields
	}
	out := c.fieldsOf(sc.Match(c.Marked))
	if o.Kind == KindTable {
		for _, f := range sc.Match(c.fields) {
			out[f] = true
		}
	}
	return out
}

// fieldsOf is the union of the objects' fields.
func (c *Catalog) fieldsOf(objects []string) map[string]bool {
	out := map[string]bool{}
	for _, o := range objects {
		for f := range c.objFields[key(o)] {
			out[f] = true
		}
	}
	return out
}

// addFields adds fs to an object's fields and reports whether that grew it.
func (c *Catalog) addFields(object string, fs map[string]bool) bool {
	cur := c.objFields[object]
	if cur == nil {
		cur = map[string]bool{}
		c.objFields[object] = cur
	}
	grew := false
	for f := range fs {
		if !cur[f] {
			cur[f], grew = true, true
		}
	}
	return grew
}

// proxiesField reports a by-name proxy table (ClickHouse Merge, Distributed,
// Buffer) with a column named like a masked one. Merge picks its sources by
// regular expression, which names cannot follow; but a proxy reads columns
// by name, so the column list is what tells whether it can carry them.
func (c *Catalog) proxiesField(o Object, sc *guard.Scan) bool {
	return o.Kind == KindTable && len(sc.Match(c.fields)) > 0
}

// taints decides whether a marked object hides where its data comes from.
func (c *Catalog) taints(o Object, sc *guard.Scan) bool {
	if sc == nil || len(sc.Match(c.Tainted)) > 0 {
		return true
	}
	if o.Kind == KindTable {
		return false // columns keep their names: masking by name holds
	}
	if c.DB.MaskMode() == model.MaskStrict {
		// The engine cannot trace columns: a definition that names a masked
		// column, or expands rows in a way names cannot follow, hides them.
		return len(sc.Match(c.fieldsOf(sc.Match(c.Marked)))) > 0 || strictRowExpansion(sc) != ""
	}
	// Origin engines see through views, but not into routines, and SQLite
	// and SQL Server report wrong origins for some set operations.
	return o.Kind == KindRoutine || untrustedOrigins(c.DB, sc)
}

// materializedTargets taints the table a tainted ClickHouse materialized
// view writes into (CREATE MATERIALIZED VIEW v TO target AS ...): its rows
// are the view's.
func (c *Catalog) materializedTargets(objs []Object, scans []*guard.Scan) {
	for i, o := range objs {
		if scans[i] == nil || !c.Tainted[key(o.Name)] {
			continue
		}
		if t := scans[i].MaterializedTarget(); t != "" {
			c.Marked[t], c.Tainted[t] = true, true
			c.addFields(t, c.objFields[key(o.Name)])
		}
	}
}

// untrustedOrigins reports statements whose column origins the engine gets
// wrong: SQLite gives the first arm's origin for every compound select and
// loses it under WITH RECURSIVE; SQL Server reports only the left arm of
// INTERSECT and EXCEPT.
func untrustedOrigins(dbType model.DBType, sc *guard.Scan) bool {
	ops := sc.Compound()
	switch dbType {
	case model.SQLite:
		return len(ops) > 0 || sc.HasSequence("WITH", "RECURSIVE")
	case model.SQLServer:
		for _, op := range ops {
			if op == "INTERSECT" || op == "EXCEPT" {
				return true
			}
		}
	}
	return false
}

// WithDerived returns the catalog with the derived masked columns of its
// views added to the policy.
func (c *Catalog) WithDerived(rules []Rule) *Catalog {
	out := *c
	out.Policy = c.Policy.With(rules)
	out.derived = map[string]map[string]bool{}
	for t, fs := range c.derived {
		out.derived[t] = fs
	}
	for _, r := range rules {
		if out.derived[r.Table] == nil {
			out.derived[r.Table] = map[string]bool{}
		}
		out.derived[r.Table][r.Field] = true
	}
	return &out
}

// fieldsFor returns the masked names that count for a statement citing the
// given objects: the fields of each (see objFields), plus the derived
// columns of the views it cites.
func (c *Catalog) fieldsFor(cites []string) map[string]bool {
	out := c.fieldsOf(cites)
	for _, o := range cites {
		for f := range c.derived[key(o)] {
			out[f] = true
		}
	}
	return out
}

// Taint marks objects the gateway could not describe.
func (c *Catalog) Taint(names ...string) {
	for _, n := range names {
		c.Marked[key(n)], c.Tainted[key(n)] = true, true
	}
}

// Strict reports a database that cannot trace result columns to tables.
func (c *Catalog) Strict() bool { return c.DB.MaskMode() == model.MaskStrict }

// ColumnMasked tells describe_schema whether a column's values come back
// masked.
func (c *Catalog) ColumnMasked(schema, table, column string) bool {
	if c.Policy.Match(schema, table, column) || c.Tainted[key(table)] {
		return true
	}
	return c.Strict() && c.objFields[key(table)][key(column)]
}
