package db

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/slipalison/comporta/internal/model"
)

func TestSensitiveColumnName(t *testing.T) {
	cases := map[string]bool{
		"cpf":             true,
		"user_email":      true,
		"emailAddress":    true,
		"EmailAddress":    true,
		"e_mail":          true,
		"emails":          true,
		"home_addresses":  true,
		"phone2":          true,
		"Telefone":        true,
		"nome_mãe":        true,
		"endereço":        true,
		"cartão_numero":   true,
		"data-nascimento": true,
		"api_key":         true,
		"apiKey":          true,
		"APIKey":          true,
		"apikey":          true,
		"client_ip":       true,
		"IPAddress":       true,
		"zip_code":        true,
		"geo_location":    true,
		"CardNumber":      true,
		"salário":         true,
		"rg":              true,
		// Whole parts only: these contain a term inside a word.
		"description": false,
		"recipe":      false,
		"charge":      false,
		"shipping":    false,
		"geography":   false,
		"mailbox":     false,
		"api":         false,
		"key":         false,
		"keyapi":      false,
		"cardinality": false,
		"tokenizer":   false,
		"id":          false,
		"name":        false,
		"created_at":  false,
		"":            false,
		"__":          false,
	}
	for name, want := range cases {
		if got := SensitiveColumnName(name); got != want {
			t.Errorf("SensitiveColumnName(%q) = %t, want %t (parts %q)", name, got, want, nameParts(name))
		}
	}
}

func TestNameParts(t *testing.T) {
	cases := map[string][]string{
		"emailAddress":     {"email", "address"},
		"HTTPServer":       {"http", "server"},
		"user_ID2":         {"user", "id", "2"},
		"Nome Mãe":         {"nome", "mae"},
		"customer.phone":   {"customer", "phone"},
		"x":                {"x"},
		"ÉRegistroGeral99": {"e", "registro", "geral", "99"},
	}
	for in, want := range cases {
		if got := nameParts(in); !slices.Equal(got, want) {
			t.Errorf("nameParts(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestListColumnsOnSQLite(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	r := NewRegistry(filepath.Join(dir, "comporta.db"))
	defer r.Close()
	c := model.Connection{ID: 1, Name: "loja", Type: model.SQLite, DSN: filepath.Join(dir, "loja.db")}
	pool, err := r.SQL(c)
	failIf(t, err != nil, "%v", err)
	for _, ddl := range []string{
		"CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, cpf TEXT, emailAddress TEXT, description TEXT)",
		"CREATE TABLE orders (id INTEGER, user_id INTEGER, card_number TEXT, total REAL)",
		"CREATE VIEW contacts AS SELECT name, emailAddress FROM users",
	} {
		_, err := RunSQL(ctx, pool, c.Type, SQLRequest{Query: ddl, Write: true})
		failIf(t, err != nil, "%s: %v", ddl, err)
	}

	got, err := r.ListColumns(ctx, c, ColumnQuery{Q: "", Limit: 300})
	failIf(t, err != nil, "%v", err)
	failIf(t, got.Truncated || len(got.Columns) != 11, "all columns: %+v", got)
	// Suggested first, each group by object then field.
	var order []string
	for _, col := range got.Columns {
		order = append(order, col.Object+"."+col.Field)
	}
	want := []string{"contacts.emailAddress", "orders.card_number", "users.cpf", "users.emailAddress",
		"contacts.name", "orders.id", "orders.total", "orders.user_id", "users.description", "users.id", "users.name"}
	failIf(t, !slices.Equal(order, want), "order:\n got %q\nwant %q", order, want)
	failIf(t, !got.Columns[0].Suggested || got.Columns[4].Suggested, "suggested flags: %+v", got.Columns)
	failIf(t, got.Columns[2].Type != "TEXT", "type: %+v", got.Columns[2])

	// Search in field or object, case-insensitive; the limit truncates.
	got, err = r.ListColumns(ctx, c, ColumnQuery{Q: "EMAIL", Limit: 300})
	failIf(t, err != nil || len(got.Columns) != 2, "search field: %+v %v", got, err)
	got, err = r.ListColumns(ctx, c, ColumnQuery{Q: "order", Limit: 300})
	failIf(t, err != nil || len(got.Columns) != 4, "search object: %+v %v", got, err)
	got, err = r.ListColumns(ctx, c, ColumnQuery{Q: "", Limit: 3})
	failIf(t, err != nil || len(got.Columns) != 3 || !got.Truncated, "limit: %+v %v", got, err)
	got, err = r.ListColumns(ctx, c, ColumnQuery{Q: "nothing-like-this", Limit: 300})
	failIf(t, err != nil || got.Columns == nil || len(got.Columns) != 0, "no match must be an empty list: %+v %v", got, err)

	// The catalog read is read-only and leaves the registry's pools alone.
	failIf(t, len(r.handles) != 1, "handles: %d", len(r.handles))

	_, err = r.ListColumns(ctx, model.Connection{Type: model.Redis, DSN: "redis://h:6379/0"}, ColumnQuery{})
	failIf(t, err == nil, "Redis has no SQL catalog")
	_, err = ListColumns(ctx, pool, model.MongoDB, ColumnQuery{})
	failIf(t, err == nil, "MongoDB has no SQL catalog")
	_, err = r.ListColumns(ctx, model.Connection{Type: model.SQLite, DSN: filepath.Join(dir, "comporta.db")}, ColumnQuery{})
	failIf(t, err == nil, "the gateway's own store must stay out of reach")
}

// Every SQL type has a catalog query.
func TestCatalogQueriesCoverSQLTypes(t *testing.T) {
	for typ, info := range model.DBTypes {
		if _, ok := catalogQueries[typ]; info.SQL != ok {
			t.Errorf("%s: SQL=%t but catalog query present=%t", typ, info.SQL, ok)
		}
	}
}

func TestLikePattern(t *testing.T) {
	cases := []struct {
		dbType  model.DBType
		q, want string
	}{
		{model.Postgres, "", "%%"},
		{model.Postgres, " User_Email ", `%user\_email%`},
		{model.MySQL, `100%\`, `%100\%\\%`},
		{model.SQLServer, "[x]_", `%\[x]\_%`},
		{model.Oracle, "[x]", "%[x]%"},
	}
	for _, tc := range cases {
		if got := likePattern(tc.dbType, tc.q); got != tc.want {
			t.Errorf("likePattern(%s, %q) = %q, want %q", tc.dbType, tc.q, got, tc.want)
		}
	}
}

// The search is a bound LIKE pattern: wildcards the user types match only
// themselves, and the catalog cap applies to matches only.
func TestListColumnsSearchInCatalog(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	r := NewRegistry(filepath.Join(dir, "comporta.db"))
	defer r.Close()
	c := model.Connection{ID: 1, Name: "loja", Type: model.SQLite, DSN: filepath.Join(dir, "loja.db")}
	pool, err := r.SQL(c)
	failIf(t, err != nil, "%v", err)
	_, err = RunSQL(ctx, pool, c.Type, SQLRequest{Query: `CREATE TABLE t (a_b TEXT, axb TEXT, "pct%" TEXT, "it's" TEXT)`, Write: true})
	failIf(t, err != nil, "%v", err)
	for q, want := range map[string][]string{"a_b": {"a_b"}, "%": {"pct%"}, "'": {"it's"}, "T": {"a_b", "axb", "it's", "pct%"}} {
		got, err := r.ListColumns(ctx, c, ColumnQuery{Q: q})
		failIf(t, err != nil, "%q: %v", q, err)
		var fields []string
		for _, col := range got.Columns {
			fields = append(fields, col.Field)
		}
		slices.Sort(fields)
		failIf(t, !slices.Equal(fields, want), "q %q: got %q, want %q", q, fields, want)
	}
}

func TestMissingMasks(t *testing.T) {
	rows := [][]any{
		{"public", "users", "CPF", "text"},
		{"sales", "orders", "card", "text"},
		{"", "logs", "ip", "text"}, // SQLite: no schema
		{"x"},
	}
	masks := []model.Mask{
		{Object: "public.users", Field: "cpf"}, // case-insensitive
		{Object: "Users", Field: "cpf"},        // no schema: any schema
		{Object: `"sales"."orders"`, Field: "card"},
		{Object: "main.logs", Field: "ip"},       // catalog without schema
		{Object: "public.orders", Field: "card"}, // wrong schema
		{Object: "users", Field: "email"},        // no such column
		{Object: "main.", Field: "cpf"},          // the engine drops it
	}
	got := missingMasks(rows, masks)
	want := []model.Mask{masks[4], masks[5], masks[6]}
	failIf(t, !slices.Equal(got, want), "missing:\n got %+v\nwant %+v", got, want)
	failIf(t, missingMasks(rows, []model.Mask{masks[0]}) == nil, "none missing is an empty list, not nil")
}

func TestListColumnsMissing(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	r := NewRegistry(filepath.Join(dir, "comporta.db"))
	defer r.Close()
	c := model.Connection{ID: 1, Name: "loja", Type: model.SQLite, DSN: filepath.Join(dir, "loja.db")}
	pool, err := r.SQL(c)
	failIf(t, err != nil, "%v", err)
	_, err = RunSQL(ctx, pool, c.Type, SQLRequest{Query: "CREATE TABLE users (id INTEGER, cpf TEXT)", Write: true})
	failIf(t, err != nil, "%v", err)
	masks := []model.Mask{{Object: "users", Field: "cpf"}, {Object: "users", Field: "rg"}}

	// Not asked: no missing.
	got, err := r.ListColumns(ctx, c, ColumnQuery{})
	failIf(t, err != nil || got.Missing != nil, "not asked: %+v %v", got, err)
	// Judged against the whole catalog, whatever the search.
	for _, q := range []string{"", "id", "nothing"} {
		got, err = r.ListColumns(ctx, c, ColumnQuery{Q: q, Masks: masks})
		failIf(t, err != nil || got.Missing == nil || !slices.Equal(*got.Missing, masks[1:]), "q %q: %+v %v", q, got, err)
	}
	got, err = r.ListColumns(ctx, c, ColumnQuery{Masks: masks[:1]})
	failIf(t, err != nil || got.Missing == nil || len(*got.Missing) != 0, "none missing: %+v %v", got, err)
}

func TestSortColumnsKeepsCatalogTruncation(t *testing.T) {
	rows := [][]any{{"public", "cadastro", "endereço", "text"}, {"public", "pedidos", "id", "int"}, {"x"}}
	got := sortColumns(rows, 10, true)
	failIf(t, len(got.Columns) != 2 || !got.Truncated || !got.Columns[0].Suggested, "a truncated catalog stays truncated: %+v", got)
	got = sortColumns(rows, 1, false)
	failIf(t, len(got.Columns) != 1 || !got.Truncated, "limit: %+v", got)
}
