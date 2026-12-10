package mask

import (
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
			if err == nil {
				scans[i] = sc
			}
		}
	}
	c.fixedPoint(objs, func(i int) bool {
		return scans[i] == nil || len(scans[i].Match(c.Marked)) > 0 || c.proxiesField(objs[i], scans[i])
	}, c.Marked)
	c.fixedPoint(objs, func(i int) bool {
		return c.Marked[key(objs[i].Name)] && c.taints(objs[i], scans[i])
	}, c.Tainted)
	c.materializedTargets(objs, scans)
	for i, o := range objs {
		if o.Kind == KindView && scans[i] != nil && c.Marked[key(o.Name)] && !c.Tainted[key(o.Name)] {
			c.Views = append(c.Views, o)
		}
	}
	return c
}

func key(name string) string { return strings.ToLower(name) }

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
		return len(sc.Match(c.fields)) > 0 || strictRowExpansion(sc) != ""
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
// given objects: the masked columns, plus the derived columns of the views
// it cites.
func (c *Catalog) fieldsFor(cites []string) map[string]bool {
	extra := false
	for _, o := range cites {
		extra = extra || len(c.derived[o]) > 0
	}
	if !extra {
		return c.fields
	}
	out := map[string]bool{}
	for f := range c.fields {
		out[f] = true
	}
	for _, o := range cites {
		for f := range c.derived[o] {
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
	return c.Strict() && c.fields[key(column)]
}
