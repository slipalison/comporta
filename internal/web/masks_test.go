package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"

	"github.com/slipalison/comporta/internal/db"
	"github.com/slipalison/comporta/internal/entramock"
	"github.com/slipalison/comporta/internal/mask"
	"github.com/slipalison/comporta/internal/model"
)

// connBody is a create/update body for a connection; masks is raw JSON, or
// "" to leave the key out.
func connBody(name, typ, dsn, masks string) string {
	b := `{"name":"` + name + `","type":"` + typ + `","dsn":"` + dsn + `","enabled":true`
	if masks != "" {
		b += `,"masks":` + masks
	}
	return b + "}"
}

func TestMasksSavedAndAudited(t *testing.T) {
	e := newEnv(t)

	// No masks: the view still sends an array.
	rec := e.do(t, http.MethodPost, "/api/connections", connBody("plain", "sqlite", e.target, ""))
	failIf(t, rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"masks":[]`), "no masks: %d %s", rec.Code, rec.Body.String())

	// Trimmed, de-duplicated case-insensitively, first spelling kept.
	rec = e.do(t, http.MethodPost, "/api/connections", connBody("loja", "sqlite", e.target,
		`[{"object":" users ","field":" cpf "},{"object":"USERS","field":"CPF"},{"object":"main.orders","field":"card"}]`))
	failIf(t, rec.Code != http.StatusCreated, "create: %d %s", rec.Code, rec.Body.String())
	created := decodeBody[connView](t, rec)
	want := []model.Mask{{Object: "users", Field: "cpf"}, {Object: "main.orders", Field: "card"}}
	failIf(t, fmt.Sprint(created.Masks) != fmt.Sprint(want), "created masks: %+v", created.Masks)
	path := "/api/connections/" + itoa(created.ID)
	saved := func() model.Connection {
		c, err := e.st.GetConnection(context.Background(), created.ID)
		failIf(t, err != nil, "%v", err)
		return c
	}

	// A PUT without masks (the card toggles) keeps them.
	rec = e.do(t, http.MethodPut, path, connBody("loja", "sqlite", "", ""))
	failIf(t, rec.Code != http.StatusOK || len(saved().Masks) != 2, "kept: %d %s", rec.Code, rec.Body.String())
	// With masks, they replace the list.
	rec = e.do(t, http.MethodPut, path, connBody("loja", "sqlite", "", `[{"object":"users","field":"cpf"},{"object":"users","field":"email"}]`))
	failIf(t, rec.Code != http.StatusOK, "replace: %d %s", rec.Code, rec.Body.String())
	got := saved().Masks
	failIf(t, len(got) != 2 || got[1].Field != "email", "replaced: %+v", got)
	// A change of case only is saved and audited.
	rec = e.do(t, http.MethodPut, path, connBody("loja", "sqlite", "", `[{"object":"users","field":"cpf"},{"object":"users","field":"EMAIL"}]`))
	failIf(t, rec.Code != http.StatusOK || saved().Masks[1].Field != "EMAIL", "case change: %d %s", rec.Code, rec.Body.String())
	// The key separates object and field: these two are not duplicates.
	rec = e.do(t, http.MethodPut, path, connBody("loja", "sqlite", "", `[{"object":"a.b","field":"c"},{"object":"a","field":"bc"},{"object":"users","field":"cpf"},{"object":"users","field":"EMAIL"}]`))
	failIf(t, rec.Code != http.StatusOK || len(saved().Masks) != 4, "distinct keys: %d %s", rec.Code, rec.Body.String())
	rec = e.do(t, http.MethodPut, path, connBody("loja", "sqlite", "", `[{"object":"users","field":"cpf"},{"object":"users","field":"EMAIL"}]`))
	failIf(t, rec.Code != http.StatusOK, "back: %d %s", rec.Code, rec.Body.String())

	// Changing to a type that cannot mask, while columns are masked, is
	// refused; whether the masks are kept or sent again.
	for _, masks := range []string{"", `[{"object":"users","field":"cpf"}]`} {
		rec = e.do(t, http.MethodPut, path, connBody("loja", "redis", "redis://h:6379/0", masks))
		bad := decodeBody[apiError](t, rec)
		failIf(t, rec.Code != http.StatusBadRequest || bad.Code != "mask_unsupported" || bad.Field != "masks" || bad.Params["type"] != "Redis / Valkey",
			"type change with masks %q: %d %s", masks, rec.Code, rec.Body.String())
	}
	failIf(t, saved().Type != model.SQLite, "nothing saved")
	// An empty list clears them, and then the type can change.
	rec = e.do(t, http.MethodPut, path, connBody("loja", "sqlite", "", `[]`))
	failIf(t, rec.Code != http.StatusOK || len(saved().Masks) != 0 || !strings.Contains(rec.Body.String(), `"masks":[]`), "cleared: %s", rec.Body.String())
	rec = e.do(t, http.MethodPut, path, connBody("loja", "redis", "redis://h:6379/0", ""))
	failIf(t, rec.Code != http.StatusOK, "type change without masks: %d %s", rec.Code, rec.Body.String())

	entries := decodeBody[[]model.AuditEntry](t, e.do(t, http.MethodGet, "/api/audit?tool=admin&connection=loja", ""))
	var all []string
	for _, en := range entries {
		all = append(all, en.Statement)
	}
	joined := strings.Join(all, "\n")
	for _, w := range []string{"masked: users.cpf, main.orders.card", "masks: added users.email; removed main.orders.card",
		"masks: added users.EMAIL; removed users.email", "masks: removed users.cpf, users.EMAIL"} {
		failIf(t, !strings.Contains(joined, w), "audit lacks %q:\n%s", w, joined)
	}

	list := decodeBody[[]connView](t, e.do(t, http.MethodGet, "/api/connections", ""))
	failIf(t, len(list) != 2 || list[0].Masks == nil || list[1].Masks == nil, "list: %+v", list)
}

func TestMasksValidation(t *testing.T) {
	e := newEnv(t)
	long := strings.Repeat("x", mask.MaxNameChars+1)
	var many []string
	for i := range maxMasks + 1 {
		many = append(many, fmt.Sprintf(`{"object":"t","field":"c%d"}`, i))
	}
	// maxMasks distinct entries plus duplicates are fine: duplicates do not count.
	var atCap []string
	for i := range maxMasks {
		atCap = append(atCap, fmt.Sprintf(`{"object":"t","field":"c%d"},{"object":"T","field":"C%d"}`, i, i))
	}
	cases := []struct {
		name, typ, dsn, masks, code, index string
	}{
		{"redis", "redis", "redis://h:6379/0", `[{"object":"session:*"}]`, "mask_unsupported", ""},
		{"mongodb", "mongodb", "mongodb://h/db", `[{"object":"users","field":"cpf"}]`, "mask_unsupported", ""},
		{"too many", "sqlite", e.target, "[" + strings.Join(many, ",") + "]", "mask_too_many", ""},
		{"empty object", "sqlite", e.target, `[{"object":"t","field":"a"},{"object":"  ","field":"cpf"}]`, "mask_invalid", "1"},
		{"no field", "sqlite", e.target, `[{"object":"users"}]`, "mask_invalid", "0"},
		{"long object", "sqlite", e.target, `[{"object":"` + long + `","field":"cpf"}]`, "mask_invalid", "0"},
		{"long field", "sqlite", e.target, `[{"object":"t","field":"` + long + `"}]`, "mask_invalid", "0"},
		{"control character", "sqlite", e.target, `[{"object":"t","field":"c\u0000pf"}]`, "mask_invalid", "0"},
		{"newline", "sqlite", e.target, `[{"object":"t\nx","field":"cpf"}]`, "mask_invalid", "0"},
		{"two dots", "postgres", "postgres://h/db", `[{"object":"db.public.users","field":"cpf"}]`, "mask_invalid", "0"},
		// What the engine (mask.Compile) would drop after splitting and
		// unquoting: saving them would show columns as protected that are not.
		{"trailing dot", "sqlite", e.target, `[{"object":"main.","field":"cpf"}]`, "mask_invalid", "0"},
		{"empty quoted field", "sqlite", e.target, `[{"object":"users","field":"\"\""}]`, "mask_invalid", "0"},
		{"empty brackets", "sqlserver", "sqlserver://h?database=x", `[{"object":"[]","field":"cpf"}]`, "mask_invalid", "0"},
		{"empty schema", "postgres", "postgres://h/db", `[{"object":".users","field":"cpf"}]`, "mask_invalid", "0"},
		{"dot in field", "postgres", "postgres://h/db", `[{"object":"t","field":"a"},{"object":"users","field":"a.cpf"}]`, "mask_invalid", "1"},
	}
	for _, tc := range cases {
		rec := e.do(t, http.MethodPost, "/api/connections", connBody("x_"+strings.ReplaceAll(tc.name, " ", "_"), tc.typ, tc.dsn, tc.masks))
		got := decodeBody[apiError](t, rec)
		if rec.Code != http.StatusBadRequest || got.Field != "masks" || got.Code != tc.code || got.Error == "" || got.Params["index"] != tc.index {
			t.Errorf("%s: %d %+v, want code %s index %q", tc.name, rec.Code, got, tc.code, tc.index)
		}
		if tc.code == "mask_too_many" && got.Params["max"] != "200" {
			t.Errorf("too many: params %v", got.Params)
		}
	}
	// Redis and MongoDB with an empty list are fine.
	rec := e.do(t, http.MethodPost, "/api/connections", connBody("cache", "redis", "redis://h:6379/0", `[]`))
	failIf(t, rec.Code != http.StatusCreated, "redis without masks: %d %s", rec.Code, rec.Body.String())
	rec = e.do(t, http.MethodPost, "/api/connections", connBody("cap", "postgres", "postgres://h/db", "["+strings.Join(atCap, ",")+"]"))
	failIf(t, rec.Code != http.StatusCreated || len(decodeBody[connView](t, rec).Masks) != maxMasks, "at the cap with duplicates: %d", rec.Code)
	// One dot on SQL, a full-length name: fine.
	rec = e.do(t, http.MethodPost, "/api/connections", connBody("dots", "postgres", "postgres://h/db",
		`[{"object":"public.users","field":"`+strings.Repeat("y", mask.MaxNameChars)+`"}]`))
	failIf(t, rec.Code != http.StatusCreated, "one dot: %d %s", rec.Code, rec.Body.String())
}

// seedTarget adds tables with sensitive and plain columns to the test
// database (which already has t(id)).
func seedTarget(t *testing.T, path string) {
	t.Helper()
	tdb, err := sql.Open("sqlite", path)
	failIf(t, err != nil, "%v", err)
	defer func() { _ = tdb.Close() }()
	_, err = tdb.ExecContext(context.Background(), `CREATE TABLE users (id INTEGER, name TEXT, cpf TEXT, user_email TEXT, description TEXT)`)
	failIf(t, err != nil, "%v", err)
}

type columnsBody struct {
	OK        bool           `json:"ok"`
	Supported bool           `json:"supported"`
	Columns   []db.ColumnRef `json:"columns"`
	Truncated bool           `json:"truncated"`
	Missing   *[]model.Mask  `json:"missing"`
	Error     string         `json:"error"`
	Code      string         `json:"code"`
	Field     string         `json:"field"`
}

func TestColumnsEndpoint(t *testing.T) {
	e := newEnv(t)
	seedTarget(t, e.target)

	res := decodeBody[columnsBody](t, e.do(t, http.MethodPost, "/api/columns", `{"type":"sqlite","dsn":"`+e.target+`"}`))
	failIf(t, !res.OK || !res.Supported || res.Truncated || len(res.Columns) != 6, "all: %+v", res)
	first := res.Columns[0]
	failIf(t, first.Object != "users" || first.Field != "cpf" || !first.Suggested || first.Type != "TEXT", "suggested first: %+v", res.Columns)
	failIf(t, !res.Columns[1].Suggested || res.Columns[1].Field != "user_email" || res.Columns[2].Suggested, "order: %+v", res.Columns)

	res = decodeBody[columnsBody](t, e.do(t, http.MethodPost, "/api/columns", `{"type":"sqlite","dsn":"`+e.target+`","q":"MAIL"}`))
	failIf(t, !res.OK || len(res.Columns) != 1 || res.Columns[0].Field != "user_email", "search: %+v", res)

	// By id: the saved DSN is used.
	rec := e.do(t, http.MethodPost, "/api/connections", connBody("loja", "sqlite", e.target, ""))
	created := decodeBody[connView](t, rec)
	res = decodeBody[columnsBody](t, e.do(t, http.MethodPost, "/api/columns", `{"id":`+itoa(created.ID)+`,"type":"sqlite","q":"desc"}`))
	failIf(t, !res.OK || len(res.Columns) != 1 || res.Columns[0].Field != "description" || res.Columns[0].Suggested, "by id: %+v", res)

	// Masks in the body: those matching no column come back, whatever q.
	raw := e.do(t, http.MethodPost, "/api/columns", `{"type":"sqlite","dsn":"`+e.target+`","q":"name",`+
		`"masks":[{"object":"USERS","field":"cpf"},{"object":"main.users","field":"rg"},{"object":"t","field":"id"}]}`)
	res = decodeBody[columnsBody](t, raw)
	failIf(t, !res.OK || len(res.Columns) != 1 || res.Missing == nil || len(*res.Missing) != 1 || (*res.Missing)[0] != (model.Mask{Object: "main.users", Field: "rg"}),
		"missing: %s", raw.Body.String())
	raw = e.do(t, http.MethodPost, "/api/columns", `{"type":"sqlite","dsn":"`+e.target+`","masks":[]}`)
	failIf(t, !strings.Contains(raw.Body.String(), `"missing":[]`), "none missing: %s", raw.Body.String())
	raw = e.do(t, http.MethodPost, "/api/columns", `{"type":"sqlite","dsn":"`+e.target+`"}`)
	failIf(t, strings.Contains(raw.Body.String(), `"missing"`), "not asked: %s", raw.Body.String())

	// A type that cannot mask: no connection is made.
	raw = e.do(t, http.MethodPost, "/api/columns", `{"type":"redis","dsn":"redis://127.0.0.1:1/0","masks":[{"object":"a","field":"b"}]}`)
	res = decodeBody[columnsBody](t, raw)
	failIf(t, !res.OK || res.Supported || res.Columns == nil || len(res.Columns) != 0 || !strings.Contains(raw.Body.String(), `"columns":[]`) || res.Missing != nil, "redis: %s", raw.Body.String())

	// Failures answer like a failed test.
	res = decodeBody[columnsBody](t, e.do(t, http.MethodPost, "/api/columns", `{"type":"sqlite","dsn":"`+e.st.Path+`"}`))
	failIf(t, res.OK || res.Error == "", "own store: %+v", res)
	res = decodeBody[columnsBody](t, e.do(t, http.MethodPost, "/api/columns", `{"type":"postgres","dsn":"postgres://h/db","auth":"entra","entra":{"tenant_id":"`+tenantGUID+`","client_id":"`+clientGUID+`","credential":"secret","secret":"","username":"app"}}`))
	failIf(t, res.OK || res.Code != "entra_secret_required" || res.Field != "entra.secret", "field error: %+v", res)
	for body, code := range map[string]int{
		`{"type":"db2","dsn":"x"}`:          http.StatusBadRequest,
		`{"id":999,"type":"sqlite"}`:        http.StatusNotFound,
		`not json`:                          http.StatusBadRequest,
		`{"type":"sqlite","dsn":"x","q":1}`: http.StatusBadRequest,
	} {
		if rec := e.do(t, http.MethodPost, "/api/columns", body); rec.Code != code {
			t.Errorf("%s: %d, want %d", body, rec.Code, code)
		}
	}
}

// The column picker by id signs in with the saved Entra ID secret, like the
// connection test: it stays with its server and every use is audited.
func TestColumnsSavedEntraSecret(t *testing.T) {
	e := newEnv(t)
	m, err := entramock.New()
	failIf(t, err != nil, "%v", err)
	defer m.Close()
	m.AllowSecret(clientGUID, "saved~secret")
	e.reg.SetEntraOptions(db.EntraOptions{ClientOptions: azcore.ClientOptions{
		Cloud:     cloud.Configuration{ActiveDirectoryAuthorityHost: m.AuthorityHost()},
		Transport: m.Client(),
	}})
	rec := e.do(t, http.MethodPost, "/api/connections", entraBody("postgres", "postgres://127.0.0.1:1/db", "secret", "saved~secret", "app"))
	failIf(t, rec.Code != http.StatusCreated, "create: %d %s", rec.Code, rec.Body.String())
	id := itoa(decodeBody[connView](t, rec).ID)

	// Another host: refused before any token is fetched.
	res := decodeBody[columnsBody](t, e.do(t, http.MethodPost, "/api/columns", `{"id":`+id+`,"type":"postgres","dsn":"postgres://evil.example.com:1/db"}`))
	failIf(t, res.OK || res.Code != "entra_secret_required" || m.Issued() != 0, "other host: %+v, issued %d", res, m.Issued())

	// The saved server: a token is issued, dialling fails, the use is audited.
	res = decodeBody[columnsBody](t, e.do(t, http.MethodPost, "/api/columns", `{"id":`+id+`,"type":"postgres"}`))
	failIf(t, res.OK || res.Code != "" || m.Issued() != 1, "saved server: %+v, issued %d", res, m.Issued())
	entries := decodeBody[[]model.AuditEntry](t, e.do(t, http.MethodGet, "/api/audit?operation=connection.columns_saved_entra_secret", ""))
	failIf(t, len(entries) != 1, "audit entries: %+v", entries)
	en := entries[0]
	failIf(t, en.Connection != "az_postgres" || !strings.HasPrefix(en.Statement, "listed the columns of postgres with the saved Entra ID secret") ||
		!strings.Contains(en.Statement, "failed: ") || strings.Contains(en.Statement, "saved~secret"), "audit entry: %+v", en)
	// The test endpoint keeps its own action name.
	tests := decodeBody[[]model.AuditEntry](t, e.do(t, http.MethodGet, "/api/audit?operation=connection.test_saved_entra_secret", ""))
	failIf(t, len(tests) != 0, "test entries: %+v", tests)
}

// The body limit leaves room for the largest valid list of masks.
func TestMaxBodyFitsMasks(t *testing.T) {
	// Four-byte characters at full length, the worst case the validation
	// accepts.
	wide := func(n int) string { return strings.Repeat("\U0001F600", n) }
	masks := make([]model.Mask, maxMasks)
	for i := range masks {
		masks[i] = model.Mask{Object: wide(90) + "." + wide(mask.MaxNameChars-91), Field: wide(mask.MaxNameChars)}
	}
	b, _ := json.Marshal(masks)
	failIf(t, len(b)+4096 > maxBody, "maxBody %d is too small for %d bytes of masks", maxBody, len(b))
}
