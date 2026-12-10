// Package web serves the admin UI and its JSON API: connection management and
// audit log browsing. Everything here sits behind HTTP basic auth.
package web

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/slipalison/comporta/internal/db"
	"github.com/slipalison/comporta/internal/mask"
	"github.com/slipalison/comporta/internal/model"
	"github.com/slipalison/comporta/internal/store"
)

//go:embed static
var static embed.FS

type Meta struct {
	Version       string                            `json:"version"`
	RetentionDays int                               `json:"retention_days"`
	MaxRowsCap    int                               `json:"max_rows_cap"`
	Clients       []string                          `json:"mcp_clients"`
	DBTypes       map[model.DBType]model.DBTypeInfo `json:"db_types"`
	Storage       store.Storage                     `json:"storage"`
}

type Server struct {
	store    *store.Store
	reg      *db.Registry
	onChange func()
	user     string
	pass     string
	meta     Meta
	limiter  *loginLimiter
}

func New(st *store.Store, reg *db.Registry, user, pass string, meta Meta, onChange func()) *Server {
	meta.DBTypes = model.DBTypes
	return &Server{store: st, reg: reg, user: user, pass: pass, meta: meta, onChange: onChange, limiter: newLoginLimiter()}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	assets, _ := fs.Sub(static, "static")
	files := http.FileServerFS(assets)
	mux.Handle("GET /", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Embedded files have no modification time: revalidate on every load
		// so a new release is never served from a stale cache.
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	}))
	mux.HandleFunc("GET /api/meta", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, s.meta) })
	mux.HandleFunc("GET /api/connections", s.listConnections)
	mux.HandleFunc("POST /api/connections", s.createConnection)
	mux.HandleFunc("PUT /api/connections/{id}", s.updateConnection)
	mux.HandleFunc("DELETE /api/connections/{id}", s.deleteConnection)
	mux.HandleFunc("POST /api/test", s.testConnection)
	mux.HandleFunc("POST /api/columns", s.listColumns)
	mux.HandleFunc("GET /api/audit", s.listAudit)
	mux.HandleFunc("GET /api/audit/stats", s.auditStats)
	mux.HandleFunc("GET /api/audit/export", s.exportAudit)
	// CrossOriginProtection rejects cross-site POST/PUT/DELETE (CSRF), which
	// matters because browsers resend basic-auth credentials automatically.
	return s.basicAuth(http.NewCrossOriginProtection().Handler(securityHeaders(mux)))
}

func (s *Server) basicAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := clientIP(r)
		if wait := s.limiter.blocked(host); wait > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			http.Error(w, "too many failed logins, try again later", http.StatusTooManyRequests)
			return
		}
		u, p, ok := r.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(u), []byte(s.user)) != 1 ||
			subtle.ConstantTimeCompare([]byte(p), []byte(s.pass)) != 1 {
			if ok {
				s.limiter.fail(host)
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="comporta", charset="UTF-8"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Error("writing response", "err", err)
	}
}

// apiError is the JSON body of every error. Field, Code and Params are set for
// validation errors: the UI translates Code (see srv.* in static/i18n.js) and
// falls back to Error, which is always in English.
type apiError struct {
	Error  string            `json:"error"`
	Field  string            `json:"field,omitempty"`
	Code   string            `json:"code,omitempty"`
	Params map[string]string `json:"params,omitempty"`
}

func writeErr(w http.ResponseWriter, status int, err error) {
	body := apiError{Error: err.Error()}
	var fe *fieldError
	if errors.As(err, &fe) {
		body.Field, body.Code, body.Params = fe.Field, fe.Code, fe.Params
	}
	writeJSON(w, status, body)
}

// connView is a connection as the API shows it: the DSN masked, the
// Entra ID secret replaced by whether there is one, and masks always an
// array (never null), so the UI can read it without a check.
type connView struct {
	model.Connection
	Entra     *entraView `json:"entra,omitempty"` // shadows Connection.Entra
	DSNMasked string     `json:"dsn_masked"`
}

type entraView struct {
	TenantID   string `json:"tenant_id"`
	ClientID   string `json:"client_id"`
	Credential string `json:"credential"`
	Username   string `json:"username"`
	HasSecret  bool   `json:"has_secret"`
}

func view(c model.Connection) connView {
	v := connView{Connection: c, DSNMasked: db.MaskDSN(c.DSN)}
	if v.Masks == nil {
		v.Masks = []model.Mask{}
	}
	if e := c.Entra; e != nil {
		v.Entra = &entraView{TenantID: e.TenantID, ClientID: e.ClientID, Credential: e.Credential,
			Username: e.Username, HasSecret: e.Secret != ""}
	}
	return v
}

func (s *Server) listConnections(w http.ResponseWriter, r *http.Request) {
	conns, err := s.store.ListConnections(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	out := make([]connView, len(conns))
	for i, c := range conns {
		out[i] = view(c)
	}
	writeJSON(w, http.StatusOK, out)
}

type connInput struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Description string `json:"description"`
	DSN         string `json:"dsn"`
	Database    string `json:"database"`
	Enabled     bool   `json:"enabled"`
	AllowInsert bool   `json:"allow_insert"`
	AllowUpdate bool   `json:"allow_update"`
	AllowDelete bool   `json:"allow_delete"`
	AllowDDL    bool   `json:"allow_ddl"`
	MaxRows     int    `json:"max_rows"`
	TimeoutSec  int    `json:"timeout_sec"`
	// Auth is "" (credentials in the DSN) or "entra". A body without the key
	// (an older client) keeps the connection's current sign-in.
	Auth  *string     `json:"auth"`
	Entra *entraInput `json:"entra"`
	// Masks replaces the masked columns; a body without the key (the card
	// toggles, an older client) keeps them.
	Masks *[]model.Mask `json:"masks"`
}

// entraInput is the service principal as the form sends it. A blank Secret
// keeps the saved one, if the connection already used the same credential.
type entraInput struct {
	TenantID   string `json:"tenant_id"`
	ClientID   string `json:"client_id"`
	Credential string `json:"credential"`
	Secret     string `json:"secret"`
	Username   string `json:"username"`
}

var (
	nameRe    = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)
	nameSepRe = regexp.MustCompile(`[\s.-]+`)
	guidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	domainRe  = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

// Form fields the validation errors point at (fieldError.Field), as the UI
// names them (FIELDS in static/app.js).
const (
	fieldAuth          = "auth"
	fieldDSN           = "dsn"
	fieldEntraSecret   = "entra.secret"
	fieldEntraUsername = "entra.username"
	fieldMasks         = "masks"
)

const (
	// maxMasks is how many columns one connection may mask: the list goes
	// to the AI in list_connections and is checked on every statement.
	maxMasks = 200
)

// fieldError is a validation error the UI shows next to one form field.
type fieldError struct {
	Field  string
	Code   string
	Msg    string
	Params map[string]string
}

func (e *fieldError) Error() string { return e.Msg }

// NormalizeName accepts what people type ("Pagamentos Prod", "pagamentos-prod")
// and returns the canonical connection name ("pagamentos_prod").
func NormalizeName(s string) string {
	return nameSepRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), "_")
}

// apply validates the input onto c. An empty DSN keeps the current one.
func (s *Server) apply(in connInput, c *model.Connection) error {
	saved := *c
	in.Name = NormalizeName(in.Name)
	if !nameRe.MatchString(in.Name) {
		return &fieldError{Field: "name", Code: "name_invalid",
			Msg: "use 2 to 63 characters: unaccented letters, digits and _, starting with a letter (e.g. payments_prod)"}
	}
	t := model.DBType(in.Type)
	if !t.Valid() {
		return &fieldError{Field: "type", Code: "type_invalid", Msg: fmt.Sprintf("unknown database type %q", in.Type),
			Params: map[string]string{"type": in.Type}}
	}
	if in.DSN = strings.TrimSpace(in.DSN); in.DSN != "" {
		c.DSN = in.DSN
	}
	if c.DSN == "" {
		return &fieldError{Field: fieldDSN, Code: "dsn_required", Msg: "enter the connection string, e.g. " + t.Info().DSNExample,
			Params: map[string]string{"example": t.Info().DSNExample}}
	}
	if in.MaxRows <= 0 {
		in.MaxRows = 100
	}
	if in.TimeoutSec <= 0 {
		in.TimeoutSec = 30
	}
	if in.MaxRows > s.meta.MaxRowsCap {
		return &fieldError{Field: "max_rows", Code: "max_rows_cap", Msg: fmt.Sprintf("this server allows at most %d rows per query", s.meta.MaxRowsCap),
			Params: map[string]string{"cap": strconv.Itoa(s.meta.MaxRowsCap)}}
	}
	if in.TimeoutSec > 600 {
		return &fieldError{Field: "timeout_sec", Code: "timeout_max", Msg: "the maximum timeout is 600 seconds"}
	}
	if err := applyAuth(in.Auth, in.Entra, t, saved, c); err != nil {
		return err
	}
	masks, err := applyMasks(in.Masks, t, saved.Masks)
	if err != nil {
		return err
	}
	c.Masks = masks
	c.Name, c.Type, c.Description, c.Database = in.Name, t, strings.TrimSpace(in.Description), strings.TrimSpace(in.Database)
	c.Enabled, c.AllowInsert, c.AllowUpdate, c.AllowDelete, c.AllowDDL = in.Enabled, in.AllowInsert, in.AllowUpdate, in.AllowDelete, in.AllowDDL
	c.MaxRows, c.TimeoutSec = in.MaxRows, in.TimeoutSec
	return s.validateDSN(*c)
}

// validateDSN checks the connection string for its type and sign-in.
func (s *Server) validateDSN(c model.Connection) error {
	err := s.reg.Validate(c)
	if err == nil {
		return nil
	}
	info := c.Type.Info()
	example := map[string]string{"example": info.EntraDSNExample}
	switch {
	case errors.Is(err, db.ErrEntraDSNPassword):
		return &fieldError{Field: fieldDSN, Code: "entra_dsn_password", Params: example,
			Msg: "with Entra ID leave the user and password out of the connection string (the token is the password), e.g. " + info.EntraDSNExample}
	case errors.Is(err, db.ErrEntraTLS):
		return &fieldError{Field: fieldDSN, Code: "entra_tls", Params: example,
			Msg: err.Error() + "; e.g. " + info.EntraDSNExample}
	case errors.Is(err, db.ErrEntraUsername):
		msg := "enter the database user created for the service principal"
		if c.Type == model.Redis {
			msg = "enter the Object ID of the service principal (Enterprise applications in the Entra admin center)"
		}
		return &fieldError{Field: fieldEntraUsername, Code: "entra_username_required", Msg: msg}
	case errors.Is(err, db.ErrEntraObjectID):
		return &fieldError{Field: fieldEntraUsername, Code: "entra_object_id",
			Msg: "on Redis the user is the Object ID of the service principal: a GUID"}
	case errors.Is(err, db.ErrEntraCertificate):
		return &fieldError{Field: fieldEntraSecret, Code: "entra_certificate", Msg: err.Error()}
	case errors.Is(err, db.ErrEntraUnsupported):
		return &fieldError{Field: fieldAuth, Code: "entra_unsupported", Msg: fmt.Sprintf("%s does not support Entra ID sign-in", info.Label),
			Params: map[string]string{"type": info.Label}}
	}
	return &fieldError{Field: fieldDSN, Code: "dsn_invalid", Msg: fmt.Sprintf("invalid connection string for %s: %v", info.Label, err),
		Params: map[string]string{"type": info.Label, "detail": err.Error()}}
}

// applyAuth validates the sign-in method onto c, of type t. saved is the
// connection as stored (empty for a new one) and c starts as a copy of it,
// with the new connection string: a nil auth keeps its sign-in, and a blank
// secret keeps its secret when the credential kind is the same. Either way
// the saved secret stays with the server it was saved for: with another type
// or other hosts in the connection string it must be entered again, or an
// admin could have Comporta hand the service principal's token to any host.
func applyAuth(auth *string, in *entraInput, t model.DBType, saved model.Connection, c *model.Connection) error {
	if auth == nil {
		if c.Auth == model.AuthEntra && !db.SameEntraServer(saved.Type, saved.DSN, t, c.DSN) {
			return errSecretAgain()
		}
		return nil
	}
	switch model.AuthMethod(strings.TrimSpace(*auth)) {
	case model.AuthPassword:
		c.Auth, c.Entra = model.AuthPassword, nil
		return nil
	case model.AuthEntra:
	default:
		return &fieldError{Field: fieldAuth, Code: "entra_unsupported", Msg: fmt.Sprintf("unknown sign-in method %q: use \"\" (in the connection string) or \"entra\"", *auth),
			Params: map[string]string{"type": t.Info().Label}}
	}
	if !t.SupportsEntra() {
		return &fieldError{Field: fieldAuth, Code: "entra_unsupported", Msg: fmt.Sprintf("%s does not support Entra ID sign-in", t.Info().Label),
			Params: map[string]string{"type": t.Info().Label}}
	}
	e, err := entraFromInput(in)
	if err != nil {
		return err
	}
	if err := entraSecret(e, t, saved, c.DSN); err != nil {
		return err
	}
	if t == model.SQLServer {
		e.Username = "" // the identity comes from the token
	}
	// The user is checked for the type by validateDSN (db.validateEntra),
	// also when the sign-in is kept.
	c.Auth, c.Entra = model.AuthEntra, e
	return nil
}

// entraFromInput trims the service principal the form sent and checks its
// IDs and credential kind.
func entraFromInput(in *entraInput) (*model.Entra, error) {
	if in == nil {
		in = &entraInput{}
	}
	e := &model.Entra{
		TenantID:   strings.TrimSpace(in.TenantID),
		ClientID:   strings.TrimSpace(in.ClientID),
		Credential: strings.TrimSpace(in.Credential),
		Secret:     strings.TrimSpace(in.Secret),
		Username:   strings.TrimSpace(in.Username),
	}
	switch {
	case !guidRe.MatchString(e.TenantID) && !domainRe.MatchString(e.TenantID):
		return nil, &fieldError{Field: "entra.tenant_id", Code: "entra_tenant",
			Msg: "enter the tenant ID (a GUID) or the tenant domain, e.g. contoso.onmicrosoft.com"}
	case !guidRe.MatchString(e.ClientID):
		return nil, &fieldError{Field: "entra.client_id", Code: "entra_client_id",
			Msg: "enter the application (client) ID of the app registration: a GUID"}
	case e.Credential != model.EntraSecret && e.Credential != model.EntraCertificate:
		return nil, &fieldError{Field: "entra.credential", Code: "entra_credential",
			Msg: `choose how the app authenticates: "secret" or "certificate"`}
	}
	return e, nil
}

// entraSecret fills a blank secret with the saved one, when the saved
// connection used the same credential kind on the same server (of type t,
// at dsn), and checks a certificate.
func entraSecret(e *model.Entra, t model.DBType, saved model.Connection, dsn string) error {
	if e.Secret == "" {
		old := saved.Entra
		if saved.Auth != model.AuthEntra || old == nil || old.Credential != e.Credential || old.Secret == "" {
			return &fieldError{Field: fieldEntraSecret, Code: "entra_secret_required",
				Msg: "enter the client secret, or the certificate PEM with its private key"}
		}
		if !db.SameEntraServer(saved.Type, saved.DSN, t, dsn) {
			return errSecretAgain()
		}
		e.Secret = old.Secret
	}
	if e.Credential == model.EntraCertificate {
		if err := db.CheckEntraCertificate(e.Secret); err != nil {
			return &fieldError{Field: fieldEntraSecret, Code: "entra_certificate", Msg: err.Error()}
		}
	}
	return nil
}

// applyMasks validates the masked columns for a connection of type t. A nil
// list keeps the saved ones, which must still fit the type: changing the type
// to one that cannot mask is refused while columns are masked, rather than
// dropping the protection silently. Entries are trimmed and duplicates
// (case-insensitive) dropped; the result is never nil.
func applyMasks(in *[]model.Mask, t model.DBType, saved []model.Mask) ([]model.Mask, error) {
	masks := saved
	if in != nil {
		masks = *in
	}
	if len(masks) > 0 && t.MaskMode() == "" {
		return nil, errMaskUnsupported(t)
	}
	if in == nil {
		if masks == nil {
			masks = []model.Mask{}
		}
		return masks, nil
	}
	return cleanMasks(masks, t)
}

// cleanMasks trims, checks and de-duplicates the masks the form sent.
func cleanMasks(in []model.Mask, t model.DBType) ([]model.Mask, error) {
	out := make([]model.Mask, 0, len(in))
	seen := map[string]bool{}
	for i, m := range in {
		m = model.Mask{Object: strings.TrimSpace(m.Object), Field: strings.TrimSpace(m.Field)}
		// The engine's own parser decides: a mask it would drop (an empty
		// name once unquoted, a trailing dot) must not be saved and shown
		// as protected while nothing is masked.
		if err := mask.ValidRule(t, m); err != nil {
			return nil, errMaskInvalid(i, err)
		}
		key := maskKey(m)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, m)
	}
	if len(out) > maxMasks {
		return nil, errMaskTooMany()
	}
	return out, nil
}

// maskKey identifies a mask regardless of case: names compare
// case-insensitively (see model.Mask). The NUL separator keeps "a.b"+"c"
// apart from "a"+"b.c".
func maskKey(m model.Mask) string { return strings.ToLower(m.Object + "\x00" + m.Field) }

// maskLabel is a mask as people read it: object.field.
func maskLabel(m model.Mask) string { return m.Object + "." + m.Field }

func errMaskUnsupported(t model.DBType) error {
	label := t.Info().Label
	return &fieldError{Field: fieldMasks, Code: "mask_unsupported", Msg: fmt.Sprintf("%s cannot mask columns: remove the masked columns first", label),
		Params: map[string]string{"type": label}}
}

func errMaskTooMany() error {
	return &fieldError{Field: fieldMasks, Code: "mask_too_many", Msg: fmt.Sprintf("mask at most %d columns per connection", maxMasks),
		Params: map[string]string{"max": strconv.Itoa(maxMasks)}}
}

// errMaskInvalid points at the entry by its 0-based position in the list;
// the English message also says why (see mask.ValidRule).
func errMaskInvalid(index int, why error) error {
	return &fieldError{Field: fieldMasks, Code: "mask_invalid",
		Msg: fmt.Sprintf("masked column %d is invalid (%v): give the table (or schema.table) and the column, up to %d characters each",
			index+1, why, mask.MaxNameChars),
		Params: map[string]string{"index": strconv.Itoa(index)}}
}

func errSecretAgain() error {
	return &fieldError{Field: fieldEntraSecret, Code: "entra_secret_required",
		Msg: "the connection now goes to another server: enter the client secret, or the certificate PEM, again"}
}

func decodeInput(w http.ResponseWriter, r *http.Request) (connInput, error) {
	var in connInput
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&in)
	return in, err
}

// maxBody bounds a request body: maxMasks masks with both names at full
// length in four-byte characters (about 320 KiB of JSON), plus the rest.
const maxBody = 512 << 10

func pathID(r *http.Request) (int64, error) {
	return strconv.ParseInt(r.PathValue("id"), 10, 64)
}

func (s *Server) adminAudit(r *http.Request, op string, c model.Connection, detail string) {
	host := clientIP(r)
	err := s.store.InsertAudit(context.WithoutCancel(r.Context()), model.AuditEntry{
		Client: "admin-ui (" + s.user + "@" + host + ")", Connection: c.Name, DBType: string(c.Type),
		Tool: "admin", Operation: op, Statement: detail, Status: model.StatusOK,
	})
	if err != nil {
		slog.Error("audit write failed", "err", err)
	}
}

func (s *Server) changed() {
	if s.onChange != nil {
		s.onChange()
	}
}

func (s *Server) createConnection(w http.ResponseWriter, r *http.Request) {
	in, err := decodeInput(w, r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	var c model.Connection
	if err := s.apply(in, &c); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.store.CreateConnection(r.Context(), &c); err != nil {
		writeErr(w, http.StatusConflict, conflictErr(err))
		return
	}
	detail := fmt.Sprintf("created %s connection; enabled=%t; allowed: %s", c.Type, c.Enabled, joinOps(c.AllowedOps()))
	if c.Auth == model.AuthEntra && c.Entra != nil {
		detail += fmt.Sprintf("; auth: entra (%s, tenant %s, client %s)", c.Entra.Credential, c.Entra.TenantID, c.Entra.ClientID)
	}
	if len(c.Masks) > 0 {
		detail += "; masked: " + maskLabels(c.Masks)
	}
	s.adminAudit(r, "connection.create", c, detail)
	s.changed()
	writeJSON(w, http.StatusCreated, view(c))
}

func (s *Server) updateConnection(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	old, err := s.store.GetConnection(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	in, err := decodeInput(w, r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	c := old
	if err := s.apply(in, &c); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.store.UpdateConnection(r.Context(), &c); err != nil {
		writeErr(w, http.StatusConflict, conflictErr(err))
		return
	}
	s.reg.Forget(id)
	if d := diff(old, c); d != "" {
		s.adminAudit(r, "connection.update", c, d)
	}
	s.changed()
	writeJSON(w, http.StatusOK, view(c))
}

func (s *Server) deleteConnection(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	c, err := s.store.GetConnection(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	if err := s.store.DeleteConnection(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	s.reg.Forget(id)
	s.adminAudit(r, "connection.delete", c, "deleted")
	s.changed()
	w.WriteHeader(http.StatusNoContent)
}

// conflictErr points a duplicate-name error at the name field.
func conflictErr(err error) error {
	var dup *store.DuplicateNameError
	if errors.As(err, &dup) {
		return &fieldError{Field: "name", Code: "name_taken", Msg: err.Error(), Params: map[string]string{"name": dup.Name}}
	}
	return err
}

func joinOps(ops []model.Op) string {
	parts := make([]string, len(ops))
	for i, op := range ops {
		parts[i] = string(op)
	}
	return strings.Join(parts, ", ")
}

func diff(a, b model.Connection) string {
	var ch []string
	add := func(field string, x, y any) {
		if x != y {
			ch = append(ch, fmt.Sprintf("%s: %v → %v", field, x, y))
		}
	}
	add("name", a.Name, b.Name)
	add("type", a.Type, b.Type)
	add("description", a.Description, b.Description)
	add("database", a.Database, b.Database)
	add("enabled", a.Enabled, b.Enabled)
	add("allow_insert", a.AllowInsert, b.AllowInsert)
	add("allow_update", a.AllowUpdate, b.AllowUpdate)
	add("allow_delete", a.AllowDelete, b.AllowDelete)
	add("allow_ddl", a.AllowDDL, b.AllowDDL)
	add("max_rows", a.MaxRows, b.MaxRows)
	add("timeout_sec", a.TimeoutSec, b.TimeoutSec)
	if a.DSN != b.DSN {
		ch = append(ch, "dsn: changed")
	}
	add("auth", authLabel(a.Auth), authLabel(b.Auth))
	var ea, eb model.Entra
	if a.Entra != nil {
		ea = *a.Entra
	}
	if b.Entra != nil {
		eb = *b.Entra
	}
	add("entra.tenant_id", ea.TenantID, eb.TenantID)
	add("entra.client_id", ea.ClientID, eb.ClientID)
	add("entra.credential", ea.Credential, eb.Credential)
	add(fieldEntraUsername, ea.Username, eb.Username)
	if ea.Secret != eb.Secret {
		if eb.Secret == "" {
			ch = append(ch, "entra.secret: removed")
		} else {
			ch = append(ch, "entra.secret: replaced")
		}
	}
	if d := maskChanges(a.Masks, b.Masks); d != "" {
		ch = append(ch, d)
	}
	return strings.Join(ch, "; ")
}

// maskChanges describes, for the audit log, the masks added and removed.
func maskChanges(before, after []model.Mask) string {
	var parts []string
	if added := masksMissing(after, before); len(added) > 0 {
		parts = append(parts, "added "+maskLabels(added))
	}
	if removed := masksMissing(before, after); len(removed) > 0 {
		parts = append(parts, "removed "+maskLabels(removed))
	}
	if len(parts) == 0 {
		return ""
	}
	return "masks: " + strings.Join(parts, "; ")
}

// masksMissing returns the masks of from that are not in other, compared
// exactly: a change of case only is still a change the audit log shows.
func masksMissing(from, other []model.Mask) []model.Mask {
	have := make(map[model.Mask]bool, len(other))
	for _, m := range other {
		have[m] = true
	}
	var out []model.Mask
	for _, m := range from {
		if !have[m] {
			out = append(out, m)
		}
	}
	return out
}

func maskLabels(masks []model.Mask) string {
	labels := make([]string, len(masks))
	for i, m := range masks {
		labels[i] = maskLabel(m)
	}
	return strings.Join(labels, ", ")
}

func authLabel(a model.AuthMethod) string {
	if a == model.AuthPassword {
		return "password"
	}
	return string(a)
}

// probeInput is the body of /api/test and /api/columns: the connection as
// the form has it, and the search of the column picker.
type probeInput struct {
	ID       int64       `json:"id"`
	Type     string      `json:"type"`
	DSN      string      `json:"dsn"`
	Database string      `json:"database"`
	Auth     *string     `json:"auth"`
	Entra    *entraInput `json:"entra"`
	Q        string      `json:"q"`
	// Masks, for /api/columns: the masks in the form, to report those that
	// match no column of the database.
	Masks []model.Mask `json:"masks"`
}

// probe is a connection resolved from the form, to test it or read its
// catalog. saved is the stored connection (empty without an id), and
// savedSecret is true when the stored Entra ID secret signs in.
type probe struct {
	c, saved    model.Connection
	savedSecret bool
}

func decodeProbe(w http.ResponseWriter, r *http.Request) (probeInput, bool) {
	var in probeInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return in, false
	}
	return in, true
}

// resolveProbe builds the connection the form describes. With an id, what
// the form leaves blank comes from the saved connection: the DSN, the Entra
// ID secret, and the sign-in itself when the body has no auth. On failure it
// has answered the request and returns false.
func (s *Server) resolveProbe(w http.ResponseWriter, r *http.Request, in probeInput) (probe, bool) {
	var p probe
	if in.ID > 0 {
		old, err := s.store.GetConnection(r.Context(), in.ID)
		if err != nil {
			writeErr(w, http.StatusNotFound, err)
			return p, false
		}
		p.saved = old
		p.c = model.Connection{DSN: old.DSN, Auth: old.Auth, Entra: old.Entra}
	}
	p.c.Type, p.c.Database = model.DBType(in.Type), in.Database
	if dsn := strings.TrimSpace(in.DSN); dsn != "" {
		p.c.DSN = dsn
	}
	if !p.c.Type.Valid() {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("unknown database type %q", in.Type))
		return p, false
	}
	err := applyAuth(in.Auth, in.Entra, p.c.Type, p.saved, &p.c)
	if err == nil && p.c.Auth == model.AuthEntra {
		err = s.validateDSN(p.c)
	}
	if err != nil {
		testFailed(w, err)
		return p, false
	}
	p.savedSecret = in.ID > 0 && p.c.Auth == model.AuthEntra &&
		(in.Auth == nil || in.Entra == nil || strings.TrimSpace(in.Entra.Secret) == "")
	return p, true
}

// auditSavedSecret records that the saved Entra ID secret signed in: who
// used it, for what (action, and what in the detail) and where.
func (s *Server) auditSavedSecret(r *http.Request, p probe, action, what string, err error) {
	if !p.savedSecret {
		return
	}
	result := "ok"
	if err != nil {
		result = "failed: " + err.Error()
	}
	c := p.c
	s.adminAudit(r, action, p.saved, fmt.Sprintf("%s %s with the saved Entra ID %s (tenant %s, client %s) at %s: %s",
		what, c.Type, c.Entra.Credential, c.Entra.TenantID, c.Entra.ClientID, db.MaskDSN(c.DSN), result))
}

func (s *Server) testConnection(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeProbe(w, r)
	if !ok {
		return
	}
	p, ok := s.resolveProbe(w, r, in)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	start := time.Now()
	err := s.reg.Test(ctx, p.c)
	s.auditSavedSecret(r, p, "connection.test_saved_entra_secret", "tested", err)
	if err != nil {
		testFailed(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ms": time.Since(start).Milliseconds()})
}

const (
	// columnsLimit is how many columns the picker gets for one search.
	columnsLimit = 300
	// columnsTimeout bounds connecting and reading the catalog.
	columnsTimeout = 20 * time.Second
)

// columnsResponse is the answer of /api/columns. Supported is false for a
// type that cannot mask (and then Columns is empty). Missing is there only
// when the body had masks and the whole catalog was read: the masks that
// match no column.
type columnsResponse struct {
	OK        bool           `json:"ok"`
	Supported bool           `json:"supported"`
	Columns   []db.ColumnRef `json:"columns"`
	Truncated bool           `json:"truncated"`
	Missing   *[]model.Mask  `json:"missing,omitempty"`
}

// listColumns lists the columns of the connection the form describes, for
// the picker of masked columns. It resolves the connection exactly like
// testConnection; failures answer like a failed test (ok: false).
func (s *Server) listColumns(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeProbe(w, r)
	if !ok {
		return
	}
	if t := model.DBType(in.Type); t.Valid() && t.MaskMode() == "" {
		writeJSON(w, http.StatusOK, columnsResponse{OK: true, Columns: []db.ColumnRef{}})
		return
	}
	p, ok := s.resolveProbe(w, r, in)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), columnsTimeout)
	defer cancel()
	list, err := s.reg.ListColumns(ctx, p.c, db.ColumnQuery{Q: in.Q, Limit: columnsLimit, Masks: in.Masks})
	s.auditSavedSecret(r, p, "connection.columns_saved_entra_secret", "listed the columns of", err)
	if err != nil {
		testFailed(w, err)
		return
	}
	writeJSON(w, http.StatusOK, columnsResponse{OK: true, Supported: true, Columns: list.Columns, Truncated: list.Truncated, Missing: list.Missing})
}

// testFailed answers a connection test that failed. A validation error
// also carries field, code and params, like apiError.
func testFailed(w http.ResponseWriter, err error) {
	body := map[string]any{"ok": false, "error": err.Error()}
	var fe *fieldError
	if errors.As(err, &fe) {
		body["field"], body["code"] = fe.Field, fe.Code
		if fe.Params != nil {
			body["params"] = fe.Params
		}
	}
	writeJSON(w, http.StatusOK, body)
}

func auditFilter(r *http.Request, defLimit, maxLimit int) store.AuditFilter {
	q := r.URL.Query()
	f := store.AuditFilter{
		Connection: q.Get("connection"),
		Status:     q.Get("status"),
		Operation:  q.Get("operation"),
		Tool:       q.Get("tool"),
		Client:     q.Get("client"),
		Search:     q.Get("q"),
		Since:      parseTime(q.Get("since")),
		Until:      parseTime(q.Get("until")),
		Limit:      defLimit,
	}
	f.BeforeID, _ = strconv.ParseInt(q.Get("before_id"), 10, 64)
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		f.Limit = min(n, maxLimit)
	}
	return f
}

func parseTime(s string) time.Time {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t
		}
	}
	return time.Time{}
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	entries, err := s.store.ListAudit(r.Context(), auditFilter(r, 100, 500))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) auditStats(w http.ResponseWriter, r *http.Request) {
	since := time.Now().Add(-24 * time.Hour)
	st, err := s.store.Stats(r.Context(), since)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	act, err := s.store.ConnectionActivity(r.Context(), since)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		store.AuditStats
		Connections map[string]store.Activity `json:"connections"`
	}{st, act})
}

func (s *Server) exportAudit(w http.ResponseWriter, r *http.Request) {
	entries, err := s.store.ListAudit(r.Context(), auditFilter(r, 50000, 50000))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="comporta-audit-%s.csv"`, time.Now().Format("20060102-150405")))
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "timestamp", "client", "connection", "db_type", "tool", "operation", "status", "rows", "duration_ms", "statement", "params", "message"})
	for _, e := range entries {
		// csv.Writer keeps the first error; it is reported by cw.Error below.
		_ = cw.Write([]string{strconv.FormatInt(e.ID, 10), e.Time.Format(time.RFC3339), csvSafe(e.Client), csvSafe(e.Connection), e.DBType, e.Tool,
			e.Operation, e.Status, strconv.FormatInt(e.Rows, 10), strconv.FormatInt(e.DurationMS, 10),
			csvSafe(e.Statement), csvSafe(e.Params), csvSafe(e.Message)})
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		slog.Error("audit export interrupted", "err", err)
	}
}

// csvSafe defuses spreadsheet formula injection in exported text.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}
