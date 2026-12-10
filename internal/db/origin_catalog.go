package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/slipalison/comporta/internal/guard"
	"github.com/slipalison/comporta/internal/mask"
	"github.com/slipalison/comporta/internal/model"
)

// Catalog reads for column masking. Every query is a constant: nothing a
// caller sends is ever part of the SQL text.

const pgObjectsQuery = `SELECT n.nspname, c.relname, 'view', pg_get_viewdef(c.oid)
	FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
	WHERE c.relkind IN ('v', 'm') AND n.nspname NOT IN ('pg_catalog', 'information_schema')
	UNION ALL
	SELECT n.nspname, p.proname, 'routine', pg_get_functiondef(p.oid)
	FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
	WHERE p.prokind IN ('f', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema')
	  AND NOT EXISTS (SELECT 1 FROM pg_depend d
	    WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')`

// pgInheritsQuery lists parent/child tables: partitions and inheritance
// children hold the parent's rows, and the parent shows the children's.
const pgInheritsQuery = `SELECT pn.nspname, p.relname, cn.nspname, c.relname FROM pg_inherits i
	JOIN pg_class p ON p.oid = i.inhparent JOIN pg_namespace pn ON pn.oid = p.relnamespace
	JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_namespace cn ON cn.oid = c.relnamespace`

const mssqlObjectsQuery = `SELECT s.name, o.name,
	CASE WHEN o.type = 'V' THEN 'view' ELSE 'routine' END, OBJECT_DEFINITION(o.object_id)
	FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id
	WHERE o.type IN ('V', 'IF', 'TF', 'FN') AND o.is_ms_shipped = 0
	UNION ALL
	SELECT s.name, y.name, 'synonym', y.base_object_name
	FROM sys.synonyms y JOIN sys.schemas s ON s.schema_id = y.schema_id`

const sqliteObjectsQuery = `SELECT 'main', name, 'view', sql FROM sqlite_master WHERE type = 'view'`

const mysqlObjectsQuery = `SELECT TABLE_SCHEMA, TABLE_NAME, 'view', VIEW_DEFINITION FROM information_schema.VIEWS
	WHERE TABLE_SCHEMA NOT IN ('mysql', 'sys', 'information_schema', 'performance_schema')
	UNION ALL
	SELECT ROUTINE_SCHEMA, ROUTINE_NAME, 'routine', ROUTINE_DEFINITION FROM information_schema.ROUTINES
	WHERE ROUTINE_SCHEMA NOT IN ('mysql', 'sys', 'information_schema', 'performance_schema')`

// Oracle: TEXT is a LONG, which cannot be combined in a UNION; TEXT_VC holds
// its first 4000 characters, and a longer view counts as unreadable.
const oracleViewsQuery = `SELECT v.owner, v.view_name, 'view',
	CASE WHEN v.text_length <= 4000 THEN v.text_vc END
	FROM all_views v JOIN all_users u ON u.username = v.owner WHERE u.oracle_maintained = 'N'
	UNION ALL
	SELECT s.owner, s.synonym_name, 'synonym',
	  s.table_owner || '.' || s.table_name || CASE WHEN s.db_link IS NOT NULL THEN '@' || s.db_link END
	FROM all_synonyms s LEFT JOIN all_users u ON u.username = s.table_owner
	WHERE s.db_link IS NOT NULL OR u.oracle_maintained = 'N'`

const oracleSourceQuery = `SELECT s.owner, s.name, s.text FROM all_source s
	JOIN all_users u ON u.username = s.owner
	WHERE u.oracle_maintained = 'N' AND s.type IN ('FUNCTION', 'PACKAGE BODY', 'TYPE BODY')
	ORDER BY s.owner, s.name, s.type, s.line`

const clickhouseObjectsQuery = `SELECT database, name,
	if(engine IN ('Distributed', 'Merge', 'Buffer'), 'table', 'view'), create_table_query FROM system.tables
	WHERE database NOT IN ('system', 'INFORMATION_SCHEMA', 'information_schema')
	  AND engine IN ('View', 'MaterializedView', 'LiveView', 'WindowView', 'Distributed', 'Merge', 'Buffer', 'Dictionary')`

// maxCatalogObjects bounds what one connection's catalog may hold; beyond
// it masking fails closed (every statement that touches masked data is
// refused) instead of guessing.
const maxCatalogObjects = 20000

// catalogTTL is how long a catalog is reused: views created meanwhile are
// seen within a minute.
const catalogTTL = 60 * time.Second

const maxCachedCatalogs = 64

var errCatalogTooBig = fmt.Errorf("more than %d views, routines and synonyms", maxCatalogObjects)

type catalogEntry struct {
	fingerprint string
	expires     time.Time
	cat         *mask.Catalog
}

// catalogs caches one catalog per pool and policy. gen counts, per pool,
// the writes that may have changed the catalog: a catalog read while one
// ran is not stored.
var catalogs = struct {
	sync.Mutex
	m   map[*sql.DB]catalogEntry
	gen map[*sql.DB]uint64
}{m: map[*sql.DB]catalogEntry{}, gen: map[*sql.DB]uint64{}}

// cachedCatalog returns the cached catalog, or nil and the generation to
// pass to storeCatalog.
func cachedCatalog(pool *sql.DB, fp string) (*mask.Catalog, uint64) {
	catalogs.Lock()
	defer catalogs.Unlock()
	if e, ok := catalogs.m[pool]; ok && e.fingerprint == fp && time.Now().Before(e.expires) {
		return e.cat, 0
	}
	return nil, catalogs.gen[pool]
}

// forgetCatalog drops what is cached about a pool's catalog after a write
// or DDL: a table, view or proxy it created must be seen by the next call,
// not a minute later.
func forgetCatalog(pool *sql.DB) {
	catalogs.Lock()
	delete(catalogs.m, pool)
	catalogs.gen[pool]++
	catalogs.Unlock()
	oidCaches.Lock()
	delete(oidCaches.m, pool)
	oidCaches.Unlock()
}

func storeCatalog(pool *sql.DB, fp string, cat *mask.Catalog, gen uint64) {
	catalogs.Lock()
	defer catalogs.Unlock()
	if catalogs.gen[pool] != gen {
		return
	}
	now := time.Now()
	if len(catalogs.m) >= maxCachedCatalogs {
		for k, e := range catalogs.m {
			if now.After(e.expires) || len(catalogs.m) >= maxCachedCatalogs {
				delete(catalogs.m, k)
			}
		}
	}
	catalogs.m[pool] = catalogEntry{fingerprint: fp, expires: now.Add(catalogTTL), cat: cat}
}

// MaskCatalog returns the connection's masking catalog: its policy extended
// with what views, routines, synonyms and inherited tables derive from the
// masked columns. It is cached per pool for a minute.
func MaskCatalog(ctx context.Context, pool *sql.DB, dbType model.DBType, pol *mask.Policy) (*mask.Catalog, error) {
	if cat, _ := cachedCatalog(pool, pol.Fingerprint()); cat != nil {
		return cat, nil
	}
	s, err := newSession(ctx, pool, dbType)
	if err != nil {
		return nil, err
	}
	defer s.close()
	return s.catalog(ctx, pol)
}

func (s *session) catalog(ctx context.Context, pol *mask.Policy) (*mask.Catalog, error) {
	fp := pol.Fingerprint()
	cat, gen := cachedCatalog(s.pool, fp)
	if cat != nil {
		return cat, nil
	}
	pol = s.resolveSchemas(ctx, pol)
	if s.dbType == model.Postgres {
		inherited, err := pgInherited(ctx, s.conn, pol)
		if err != nil {
			return nil, err
		}
		pol = pol.With(inherited)
	}
	generated, err := s.generatedRules(ctx, pol)
	if err != nil {
		return nil, err
	}
	pol = pol.With(generated)
	objs, err := catalogObjects(ctx, s.conn, s.dbType)
	if err != nil {
		return nil, err
	}
	cat = mask.BuildCatalog(s.dbType, pol, objs).WithComputed(generated)
	if s.dbType.MaskMode() == model.MaskOrigin {
		rules, computed, failed := s.deriveViews(ctx, cat)
		cat = cat.WithDerived(rules).WithComputed(computed)
		cat.Taint(failed...)
	} else {
		cat = cat.WithHolders(s.holders(ctx, cat.FieldNames()))
	}
	storeCatalog(s.pool, fp, cat, gen)
	return cat, nil
}

// Queries that count the tables (or views, synonyms) of a schema with a
// name; both arguments are lower case.
var schemaTableQueries = map[model.DBType]string{
	model.Postgres: `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE lower(n.nspname) = $1 AND lower(c.relname) = $2`,
	model.SQLServer: `SELECT count(*) FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id
		WHERE lower(s.name) = @p1 AND lower(o.name) = @p2`,
	model.MySQL:      `SELECT count(*) FROM information_schema.tables WHERE lower(table_schema) = ? AND lower(table_name) = ?`,
	model.ClickHouse: `SELECT toInt64(count()) FROM system.tables WHERE lower(database) = ? AND lower(name) = ?`,
	model.Oracle:     `SELECT count(*) FROM all_objects WHERE lower(owner) = :1 AND lower(object_name) = :2`,
}

// resolveSchemas keeps a rule's schema only when the database has that
// schema.table. A schema the engine does not report the same way (SQLite
// calls every table's schema "main", SQL Server "dbo") would otherwise make
// the rule match nothing and silently drop the protection; without it, the
// rule matches the table in any schema. SQLite ignores schemas altogether.
func (s *session) resolveSchemas(ctx context.Context, pol *mask.Policy) *mask.Policy {
	q := schemaTableQueries[s.dbType]
	if q == "" {
		return pol.Unqualified(nil)
	}
	return pol.Unqualified(func(r mask.Rule) bool {
		var n int64
		err := s.conn.QueryRowContext(ctx, q, r.Schema, r.Table).Scan(&n)
		return err != nil || n == 0
	})
}

func catalogObjects(ctx context.Context, conn *sql.Conn, dbType model.DBType) ([]mask.Object, error) {
	q := map[model.DBType]string{
		model.Postgres: pgObjectsQuery, model.SQLServer: mssqlObjectsQuery, model.SQLite: sqliteObjectsQuery,
		model.MySQL: mysqlObjectsQuery, model.Oracle: oracleViewsQuery, model.ClickHouse: clickhouseObjectsQuery,
	}[dbType]
	if q == "" {
		return nil, fmt.Errorf("masking is not supported for %s", dbType)
	}
	objs, err := readObjects(ctx, conn, q)
	if err != nil || dbType != model.Oracle {
		return objs, err
	}
	src, err := oracleRoutines(ctx, conn)
	return append(objs, src...), err
}

func readObjects(ctx context.Context, conn *sql.Conn, q string) ([]mask.Object, error) {
	rows, err := conn.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []mask.Object
	for rows.Next() {
		if len(out) >= maxCatalogObjects {
			return nil, errCatalogTooBig
		}
		var o mask.Object
		var def sql.NullString
		if err := rows.Scan(&o.Schema, &o.Name, &o.Kind, &def); err != nil {
			return nil, err
		}
		o.Definition, o.Known = def.String, def.Valid && strings.TrimSpace(def.String) != ""
		out = append(out, o)
	}
	return out, rows.Err()
}

// oracleRoutines joins ALL_SOURCE lines into one definition per routine or
// package body.
func oracleRoutines(ctx context.Context, conn *sql.Conn) ([]mask.Object, error) {
	rows, err := conn.QueryContext(ctx, oracleSourceQuery)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []mask.Object
	var b strings.Builder
	lines := 0
	for rows.Next() {
		var owner, name string
		var text sql.NullString
		if err := rows.Scan(&owner, &name, &text); err != nil {
			return nil, err
		}
		if lines++; lines > 50*maxCatalogObjects {
			return nil, errCatalogTooBig
		}
		if n := len(out); n == 0 || out[n-1].Schema != owner || out[n-1].Name != name {
			if n > 0 {
				out[n-1].Definition = b.String()
			}
			b.Reset()
			out = append(out, mask.Object{Schema: owner, Name: name, Kind: mask.KindRoutine, Known: true})
		}
		b.WriteString(text.String)
	}
	if n := len(out); n > 0 {
		out[n-1].Definition = b.String()
	}
	return out, rows.Err()
}

type pgEdge struct{ parent, child relRef }

type relRef struct{ schema, name string }

// pgInherited extends each masked column to every table in its inheritance
// tree (partitions, children, parents).
func pgInherited(ctx context.Context, conn *sql.Conn, pol *mask.Policy) ([]mask.Rule, error) {
	rows, err := conn.QueryContext(ctx, pgInheritsQuery)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var edges []pgEdge
	for rows.Next() {
		var e pgEdge
		if err := rows.Scan(&e.parent.schema, &e.parent.name, &e.child.schema, &e.child.name); err != nil {
			return nil, err
		}
		edges = append(edges, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []mask.Rule
	for _, r := range pol.Rules() {
		for _, rel := range inheritanceTree(edges, r) {
			out = append(out, mask.Rule{Schema: guard.Fold(rel.schema), Table: guard.Fold(rel.name), Field: r.Field})
		}
	}
	return out, nil
}

// inheritanceTree returns the tables connected to the rule's table.
func inheritanceTree(edges []pgEdge, r mask.Rule) []relRef {
	// Both directions: a parent's rows include its children's, and a child
	// holds the parent's columns.
	next := map[relRef][]relRef{}
	for _, e := range edges {
		next[e.parent] = append(next[e.parent], e.child)
		next[e.child] = append(next[e.child], e.parent)
	}
	seen := map[relRef]bool{}
	var queue []relRef
	for x := range next {
		if guard.Fold(x.name) == r.Table && (r.Schema == "" || guard.Fold(x.schema) == r.Schema) {
			seen[x] = true
			queue = append(queue, x)
		}
	}
	for i := 0; i < len(queue); i++ {
		for _, y := range next[queue[i]] {
			if !seen[y] {
				seen[y] = true
				queue = append(queue, y)
			}
		}
	}
	return queue
}

// deriveViews works out which columns of the marked views carry masked
// values, by describing each view with the engine's own origin tracking. A
// view that cannot be described is returned in failed, to be treated as
// fully masked.
func (s *session) deriveViews(ctx context.Context, cat *mask.Catalog) (rules, computed []mask.Rule, failed []string) {
	d := &deriver{session: s, cat: cat, done: map[string][]mask.Rule{}, busy: map[string]bool{}, computed: map[mask.Rule]bool{}}
	for _, v := range cat.Views {
		r, err := d.view(ctx, v)
		if err != nil {
			failed = append(failed, v.Name)
			continue
		}
		rules = append(rules, r...)
	}
	for r := range d.computed {
		computed = append(computed, r)
	}
	return rules, computed, failed
}

type deriver struct {
	*session
	cat   *mask.Catalog
	done  map[string][]mask.Rule
	busy  map[string]bool
	views map[string]mask.Object
	// computed: the derived rules whose values are computed (an
	// expression, a set operation, a whole row) rather than a masked
	// column passed through.
	computed map[mask.Rule]bool
}

var errViewCycle = errors.New("views depend on each other in a cycle")

// view derives one view, after the views its columns come from (PostgreSQL
// reports a view over a view as the inner view's column).
func (d *deriver) view(ctx context.Context, v mask.Object) ([]mask.Rule, error) {
	k := guard.Fold(v.Name)
	if r, ok := d.done[k]; ok {
		return r, nil
	}
	if d.busy[k] {
		return nil, errViewCycle
	}
	d.busy[k] = true
	defer delete(d.busy, k)
	origins, err := d.describeView(ctx, v)
	if err != nil {
		return nil, err
	}
	var out []mask.Rule
	for _, o := range origins {
		masked, straight, err := d.originMasked(ctx, o)
		if err != nil {
			return nil, err
		}
		if masked {
			r := mask.Rule{Schema: guard.Fold(v.Schema), Table: k, Field: guard.Fold(o.Name)}
			out = append(out, r)
			if !straight {
				d.computed[r] = true
			}
		}
	}
	d.done[k] = out
	return out, nil
}

// describeView describes a view's columns. PostgreSQL reports a view as
// the origin of its own columns, so its definition is described instead;
// SQL Server and SQLite resolve views to their base tables themselves.
func (d *deriver) describeView(ctx context.Context, v mask.Object) ([]mask.Origin, error) {
	switch d.dbType {
	case model.Postgres:
		return d.describe(ctx, v.Definition, nil)
	case model.SQLServer:
		return d.describe(ctx, "SELECT * FROM "+mssqlQuote(v.Schema)+"."+mssqlQuote(v.Name), nil)
	}
	return d.describe(ctx, "SELECT * FROM "+sqliteQuote(v.Name), nil)
}

// originMasked decides one column of a view's definition: no origin (an
// expression, a set operation) counts as masked, since the view is known to
// read masked data. straight: the column passes a masked column through
// unchanged (its values are stored ones, see mask.FromColumn).
func (d *deriver) originMasked(ctx context.Context, o mask.Origin) (masked, straight bool, err error) {
	if !o.Known {
		return true, false, nil
	}
	t := guard.Fold(o.Table)
	switch {
	case o.WholeRow || d.cat.Tainted[t]:
		return true, false, nil
	case d.cat.Policy.Match(o.Schema, o.Table, o.Column):
		return true, !d.cat.IsComputed(o.Table, o.Column), nil
	}
	inner, ok := d.viewByName(t)
	if !ok {
		return false, false, nil
	}
	rules, err := d.view(ctx, inner)
	if err != nil {
		return false, false, err
	}
	for _, r := range rules {
		if r.Field == guard.Fold(o.Column) {
			return true, !d.computed[r], nil
		}
	}
	return false, false, nil
}

func (d *deriver) viewByName(name string) (mask.Object, bool) {
	if d.views == nil {
		d.views = map[string]mask.Object{}
		for _, v := range d.cat.Views {
			d.views[guard.Fold(v.Name)] = v
		}
	}
	v, ok := d.views[name]
	return v, ok
}

func mssqlQuote(name string) string { return "[" + strings.ReplaceAll(name, "]", "]]") + "]" }

func sqliteQuote(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

// Queries that list the tables and views (any schema) with a column of a
// given lower-case name, for the strict engines (see mask.WithHolders).
var holderQueries = map[model.DBType]string{
	model.MySQL:      `SELECT DISTINCT TABLE_NAME FROM information_schema.COLUMNS WHERE lower(COLUMN_NAME) = ?`,
	model.ClickHouse: `SELECT DISTINCT table FROM system.columns WHERE lower(name) = ?`,
	model.Oracle:     `SELECT DISTINCT table_name FROM all_tab_columns WHERE lower(column_name) = :1`,
}

// holders reads, for each masked name, the objects that have a column with
// that name; nil when they cannot be read (every match is then ambiguous).
func (s *session) holders(ctx context.Context, names []string) map[string][]string {
	q := holderQueries[s.dbType]
	if q == "" {
		return nil
	}
	out := map[string][]string{}
	total := 0
	for _, n := range names {
		objs, err := s.holdersOf(ctx, q, n)
		total += len(objs)
		if err != nil || total > maxCatalogObjects {
			return nil
		}
		out[n] = objs
	}
	return out
}

func (s *session) holdersOf(ctx context.Context, q, name string) ([]string, error) {
	rows, err := s.conn.QueryContext(ctx, q, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
