package db

import (
	"context"
	"database/sql"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/slipalison/comporta/internal/mask"
	"github.com/slipalison/comporta/internal/model"
)

// Generated columns, as (schema, table, column, expression or NULL).
var generatedQueries = map[model.DBType]string{
	model.Postgres: `SELECT n.nspname, c.relname, a.attname, pg_get_expr(d.adbin, d.adrelid)
		FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
		LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
		WHERE a.attgenerated <> '' AND NOT a.attisdropped AND n.nspname NOT IN ('pg_catalog', 'information_schema')`,
	model.SQLServer: `SELECT s.name, o.name, cc.name, cc.definition FROM sys.computed_columns cc
		JOIN sys.objects o ON o.object_id = cc.object_id JOIN sys.schemas s ON s.schema_id = o.schema_id`,
	model.MySQL: `SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, GENERATION_EXPRESSION FROM information_schema.COLUMNS
		WHERE GENERATION_EXPRESSION IS NOT NULL AND GENERATION_EXPRESSION <> ''
		AND TABLE_SCHEMA NOT IN ('mysql', 'sys', 'information_schema', 'performance_schema')`,
	model.ClickHouse: `SELECT database, table, name, default_expression FROM system.columns
		WHERE default_kind <> '' AND database NOT IN ('system', 'INFORMATION_SCHEMA', 'information_schema')`,
	// The expression (DATA_DEFAULT) is a LONG: unknown, so every virtual
	// column of a table with masked columns is masked.
	model.Oracle: `SELECT c.owner, c.table_name, c.column_name, NULL FROM all_tab_cols c
		JOIN all_users u ON u.username = c.owner
		WHERE c.virtual_column = 'YES' AND c.hidden_column = 'NO' AND u.oracle_maintained = 'N'`,
}

// sqliteGeneratedQuery lists a table's generated columns (hidden 2 and 3 in
// table_xinfo). SQLite does not give their expression.
const sqliteGeneratedQuery = `SELECT name FROM pragma_table_xinfo(?) WHERE hidden IN (2, 3)`

// generatedRules masks the generated columns computed from masked columns
// of their table (see mask.GeneratedRules).
func (s *session) generatedRules(ctx context.Context, pol *mask.Policy) ([]mask.Rule, error) {
	var gens []mask.Generated
	var err error
	if s.dbType == model.SQLite {
		gens, err = s.sqliteGenerated(ctx, pol)
	} else {
		gens, err = s.readGenerated(ctx, generatedQueries[s.dbType])
	}
	if err != nil {
		return nil, err
	}
	return mask.GeneratedRules(s.dbType, pol, gens), nil
}

func (s *session) readGenerated(ctx context.Context, q string) ([]mask.Generated, error) {
	rows, err := s.conn.QueryContext(ctx, q)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "42703" {
		return nil, nil // PostgreSQL before 12: no attgenerated, no generated columns
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []mask.Generated
	for rows.Next() {
		var g mask.Generated
		var expr sql.NullString
		if err := rows.Scan(&g.Schema, &g.Table, &g.Column, &expr); err != nil {
			return nil, err
		}
		g.Expr, g.Known = expr.String, expr.Valid
		if out = append(out, g); len(out) > maxCatalogObjects {
			return nil, errCatalogTooBig
		}
	}
	return out, rows.Err()
}

func (s *session) sqliteGenerated(ctx context.Context, pol *mask.Policy) ([]mask.Generated, error) {
	var out []mask.Generated
	for table := range pol.Tables() {
		cols, err := s.sqliteGeneratedOf(ctx, table)
		if err != nil {
			return nil, err
		}
		for _, c := range cols {
			out = append(out, mask.Generated{Table: table, Column: c})
		}
	}
	return out, nil
}

func (s *session) sqliteGeneratedOf(ctx context.Context, table string) ([]string, error) {
	rows, err := s.conn.QueryContext(ctx, sqliteGeneratedQuery, table)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
