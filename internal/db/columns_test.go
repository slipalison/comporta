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

	got, err := r.ListColumns(ctx, c, "", 300)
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
	got, err = r.ListColumns(ctx, c, "EMAIL", 300)
	failIf(t, err != nil || len(got.Columns) != 2, "search field: %+v %v", got, err)
	got, err = r.ListColumns(ctx, c, "order", 300)
	failIf(t, err != nil || len(got.Columns) != 4, "search object: %+v %v", got, err)
	got, err = r.ListColumns(ctx, c, "", 3)
	failIf(t, err != nil || len(got.Columns) != 3 || !got.Truncated, "limit: %+v %v", got, err)
	got, err = r.ListColumns(ctx, c, "nothing-like-this", 300)
	failIf(t, err != nil || got.Columns == nil || len(got.Columns) != 0, "no match must be an empty list: %+v %v", got, err)

	// The catalog read is read-only and leaves the registry's pools alone.
	failIf(t, len(r.handles) != 1, "handles: %d", len(r.handles))

	_, err = r.ListColumns(ctx, model.Connection{Type: model.Redis, DSN: "redis://h:6379/0"}, "", 10)
	failIf(t, err == nil, "Redis has no SQL catalog")
	_, err = ListColumns(ctx, pool, model.MongoDB, "", 10)
	failIf(t, err == nil, "MongoDB has no SQL catalog")
	_, err = r.ListColumns(ctx, model.Connection{Type: model.SQLite, DSN: filepath.Join(dir, "comporta.db")}, "", 10)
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

func TestFilterColumnsAccents(t *testing.T) {
	rows := [][]any{{"public", "cadastro", "endereço", "text"}, {"public", "pedidos", "id", "int"}, {"x"}}
	got := filterColumns(rows, "ENDERECO", 10, false)
	failIf(t, len(got.Columns) != 1 || got.Columns[0].Object != "public.cadastro" || !got.Columns[0].Suggested, "%+v", got)
	got = filterColumns(rows, "", 10, true)
	failIf(t, len(got.Columns) != 2 || !got.Truncated, "a truncated catalog stays truncated: %+v", got)
}
