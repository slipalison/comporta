package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/slipalison/comporta/internal/guard"
	"github.com/slipalison/comporta/internal/mask"
	"github.com/slipalison/comporta/internal/model"
)

// MaskedSQL is a statement on a connection with masked columns.
type MaskedSQL struct {
	SQLRequest
	Policy   *mask.Policy
	Analysis guard.Analysis
	Scan     *guard.Scan
}

// session is one pooled connection used for a whole masked call: the
// describe, the plan and the statement run on the same connection, so they
// see the same session (search_path, temporary tables).
type session struct {
	pool   *sql.DB
	conn   *sql.Conn
	dbType model.DBType
	oids   *oidCache
}

func newSession(ctx context.Context, pool *sql.DB, dbType model.DBType) (*session, error) {
	conn, err := pool.Conn(ctx)
	if err != nil {
		return nil, err
	}
	s := &session{pool: pool, conn: conn, dbType: dbType}
	if dbType == model.Postgres {
		s.oids = oidCacheFor(pool)
	}
	return s, nil
}

func (s *session) close() { _ = s.conn.Close() }

// describe returns the origin of each result column without running the
// statement.
func (s *session) describe(ctx context.Context, query string, args []any) ([]mask.Origin, error) {
	switch s.dbType {
	case model.Postgres:
		return s.pgDescribe(ctx, query)
	case model.SQLServer:
		return s.mssqlDescribe(ctx, query, args)
	case model.SQLite:
		return s.sqliteDescribe(ctx, query)
	}
	return nil, fmt.Errorf("%s cannot describe result columns", s.dbType)
}

// RunMaskedSQL runs a statement on a connection with masked columns. It
// returns the result and, per result column, whether its values must be
// replaced by pseudonyms. A *mask.Refusal means the statement was not run;
// a *HiddenError replaces a database error that could quote masked values.
//
// Origin engines (PostgreSQL, SQL Server, SQLite) describe the statement
// before running it and mask each column by where it comes from; strict
// engines mask by name and refuse what names cannot follow (see
// mask.Catalog.Check).
func RunMaskedSQL(ctx context.Context, pool *sql.DB, dbType model.DBType, req MaskedSQL) (*Result, []mask.Family, error) {
	s, err := newSession(ctx, pool, dbType)
	if err != nil {
		return nil, nil, err
	}
	defer s.close()
	if err := s.checkLexerSettings(ctx); err != nil {
		return nil, nil, err
	}
	cat, err := s.catalog(ctx, req.Policy)
	if err != nil {
		return nil, nil, &mask.Refusal{Reason: fmt.Sprintf("the gateway could not read the database's views and routines to check the masked columns (%v). Try again; if it keeps failing, the connection's database user may lack permission to read the catalog.", hideError(err))}
	}
	st := cat.Analyze(req.Scan)
	if err := cat.Check(req.Analysis, st); err != nil {
		return nil, nil, err
	}
	var pre []mask.Family
	if st.Touches() {
		if pre, err = s.preflight(ctx, cat, st, req); err != nil {
			return nil, nil, err
		}
	}
	req.KeepFull = st.Touches()
	res, err := runOn(ctx, s.conn, dbType, req.SQLRequest)
	if req.Write {
		forgetCatalog(pool) // even a dry run: MySQL commits DDL implicitly
	}
	switch {
	case err != nil && st.Touches():
		return nil, nil, hideError(err)
	case err != nil || !st.Touches():
		return res, nil, err
	}
	return res, maskedColumns(cat, st, pre, res), nil
}

// preflight describes the statement before it runs (origin engines only)
// and returns how to mask each result column, or nil when it returns none.
func (s *session) preflight(ctx context.Context, cat *mask.Catalog, st *mask.Statement, req MaskedSQL) ([]mask.Family, error) {
	if cat.Strict() {
		return nil, nil
	}
	if req.Write && s.dbType == model.Postgres && len(st.Cites) > 0 {
		if err := s.checkPgWrite(ctx, cat, st, req); err != nil {
			return nil, err
		}
	}
	if req.Write && !req.ReturnsRows {
		return nil, nil
	}
	origins, err := s.describe(ctx, req.Query, req.Args)
	if err != nil {
		return nil, &mask.Refusal{Reason: fmt.Sprintf("the database could not describe this command, so the gateway cannot tell where its result columns come from, and it reads masked columns. Fix the command and try again (database said: %v).", hideError(err))}
	}
	d := cat.Decide(st, origins)
	if len(d.Explain) > 0 {
		tainted := s.planTaint(ctx, cat, st, req, d.Explain)
		for k, i := range d.Explain {
			d.Masked[i] = d.Masked[i] || tainted[k]
		}
	}
	return d.Families(), nil
}

// planTaint decides PostgreSQL columns without origin from the plan. If the
// plan cannot be read, the columns are masked.
func (s *session) planTaint(ctx context.Context, cat *mask.Catalog, st *mask.Statement, req MaskedSQL, cols []int) []bool {
	all := func() []bool {
		out := make([]bool, len(cols))
		for i := range out {
			out[i] = true
		}
		return out
	}
	plan, err := s.pgExplain(ctx, req.Query, len(req.Args))
	if err != nil {
		return all()
	}
	tainted, err := cat.PlanTaint(plan, st, cols)
	if err != nil {
		return all()
	}
	return tainted
}

// checkPgWrite refuses a PostgreSQL write whose plan computes something
// from masked data it could store elsewhere (row_to_json(u), u::text, ...).
// writeQuery is what to explain for a write: CREATE VIEW cannot be
// explained, so its query is explained instead.
func writeQuery(query string) string {
	if sc, err := guard.ScanSQL(model.Postgres, query); err == nil {
		if body := sc.ViewQuery(query); body != "" {
			return body
		}
	}
	return query
}

func (s *session) checkPgWrite(ctx context.Context, cat *mask.Catalog, st *mask.Statement, req MaskedSQL) error {
	plan, err := s.pgExplain(ctx, writeQuery(req.Query), len(req.Args))
	if err == nil && cat.PlanDecidesMentions(st) {
		var named bool
		if named, err = cat.PlanMentionsMasked(plan, st); err == nil && named {
			return &mask.Refusal{Reason: fmt.Sprintf("writes and DDL cannot name masked columns (%s, also in strings and comments): the value would be copied where it is no longer masked. Remove them from the command.", strings.Join(st.Mentions, ", "))}
		}
	}
	if err == nil {
		var tainted bool
		if tainted, err = cat.PlanWriteTaint(plan, st); err == nil && !tainted {
			return nil
		}
	}
	if err != nil {
		return &mask.Refusal{Reason: fmt.Sprintf("the gateway could not read the plan of this write, which reads tables with masked columns (%s), so it cannot tell whether it copies masked values (database said: %v).", joinNames(cat, req), hideError(err))}
	}
	return &mask.Refusal{Reason: fmt.Sprintf("this write computes values from masked data in %s (a whole row such as row_to_json(t) or t::text, or an expression over a masked column) and could store them where they are no longer masked. Write only values that do not come from masked columns.", joinNames(cat, req))}
}

func joinNames(cat *mask.Catalog, req MaskedSQL) string {
	return strings.Join(req.Scan.Match(cat.Marked), ", ")
}

// maskedColumns is the final decision for the result as it came back. When
// the described columns do not line up with the result, every column is
// masked (Derived) rather than guessing.
func maskedColumns(cat *mask.Catalog, st *mask.Statement, pre []mask.Family, res *Result) []mask.Family {
	if len(res.Columns) == 0 {
		return nil
	}
	if cat.Strict() {
		names := make([]string, len(res.Columns))
		for i, c := range res.Columns {
			names[i] = c.Name
		}
		return mask.ByName(st, names)
	}
	if len(pre) == len(res.Columns) {
		return pre
	}
	out := make([]mask.Family, len(res.Columns))
	for i := range out {
		out[i] = mask.Derived
	}
	return out
}
