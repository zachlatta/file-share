package web

import (
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zachlatta/file-share/internal/auth"
	"github.com/zachlatta/file-share/internal/files"
)

//go:embed admin
var adminAssets embed.FS

// The dashboard never keeps the admin token in a cookie or web storage:
// uploaded HTML runs on this origin and could read either. The page holds the
// token in memory and sends it as a bearer header. COOP severs any opener, so
// an uploaded page cannot open the dashboard and script it, and frame-ancestors
// stops it from framing it.
const adminCSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; " +
	"form-action 'none'; frame-ancestors 'none'; base-uri 'none'"

func (h *Handler) adminEnabled() bool {
	return h.adminToken != "" || (h.auth != nil && !h.auth.SingleUserMode())
}

func (h *Handler) registerAdmin(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin", h.adminAsset("admin/index.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /admin/app.js", h.adminAsset("admin/app.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /admin/app.css", h.adminAsset("admin/app.css", "text/css; charset=utf-8"))
	mux.Handle("GET /api/admin/me", h.requireAdmin(h.adminMe))
	mux.Handle("GET /api/admin/access", h.requireAdmin(h.adminAccess))
	mux.Handle("GET /api/admin/files", h.requireAdmin(h.adminFiles))
	mux.Handle("GET /api/admin/listening", h.requireAdmin(h.adminListening))
	mux.Handle("GET /api/admin/users", h.requireAdmin(h.adminUsersList))
	mux.Handle("POST /api/admin/users", h.requireAdmin(h.adminUsersCreate))
	mux.Handle("PATCH /api/admin/users/{id}", h.requireAdmin(h.adminUsersUpdate))
	mux.Handle("POST /api/admin/users/{id}/token", h.requireAdmin(h.adminUsersRotateToken))
	mux.Handle("DELETE /api/admin/users/{id}", h.requireAdmin(h.adminUsersDelete))
}

func (h *Handler) adminAsset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.adminEnabled() {
			http.NotFound(w, r)
			return
		}
		data, err := adminAssets.ReadFile(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		header := w.Header()
		header.Set("Content-Type", contentType)
		header.Set("Content-Security-Policy", adminCSP)
		header.Set("Cross-Origin-Opener-Policy", "same-origin")
		header.Set("X-Frame-Options", "DENY")
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	}
}

// requireAdmin checks "Authorization: Bearer <token>" in constant time against
// ADMIN_TOKEN (root super_admin) or, in multi-user mode, an active admin or
// super_admin user's secret token.
func (h *Handler) requireAdmin(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.adminEnabled() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		header := r.Header.Get("Authorization")
		token, ok := strings.CutPrefix(header, "Bearer ")
		token = strings.TrimSpace(token)
		if !ok || token == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="file-share-admin"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid admin token"})
			return
		}
		// Accept either "<token>" or "<client-name>:<token>" (matching /mcp and /api).
		candidates := []string{token}
		if prefix, rest, hasColon := strings.Cut(token, ":"); hasColon && rest != "" {
			if _, validName := auth.ValidateClientName(prefix); validName {
				candidates = append(candidates, rest)
			}
		}
		if h.adminToken != "" {
			want := sha256.Sum256([]byte(h.adminToken))
			for _, cand := range candidates {
				got := sha256.Sum256([]byte(cand))
				if subtle.ConstantTimeCompare(got[:], want[:]) == 1 {
					p := auth.Principal{IsRoot: true, Role: string(files.RoleSuperAdmin)}
					next(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
					return
				}
			}
		}
		if h.auth != nil {
			for _, cand := range candidates {
				if p, valid := h.auth.VerifyUserSecret(r.Context(), cand); valid {
					if !p.IsAdmin() {
						writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin role required"})
						return
					}
					next(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
					return
				}
			}
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="file-share-admin"`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid admin token"})
	})
}

func (h *Handler) adminMe(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	single := h.auth == nil || h.auth.SingleUserMode()
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":          p.UserID,
		"email":            p.Email,
		"role":             p.Role,
		"is_root":          p.IsRoot,
		"single_user_mode": single,
	})
}

func (h *Handler) requireMultiUser(w http.ResponseWriter) bool {
	if h.auth == nil || h.auth.SingleUserMode() {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "instance is in single-user mode"})
		return false
	}
	return true
}

func (h *Handler) adminUsersList(w http.ResponseWriter, r *http.Request) {
	if !h.requireMultiUser(w) {
		return
	}
	users, err := h.files.ListUsers(r.Context())
	if users == nil {
		users = []files.User{}
	}
	respond(w, http.StatusOK, map[string]any{"users": users}, err)
}

func (h *Handler) adminUsersCreate(w http.ResponseWriter, r *http.Request) {
	if !h.requireMultiUser(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var body struct {
		Email string `json:"email"`
		Name  string `json:"name"`
		Role  string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	role := files.Role(strings.TrimSpace(body.Role))
	if role == "" {
		role = files.RoleUser
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	if role == files.RoleAdmin && !p.IsSuperAdmin() {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "only super_admin can create admin users"})
		return
	}
	createdBy := p.Email
	if createdBy == "" {
		createdBy = "admin-token"
	}
	u, err := h.files.CreateUser(r.Context(), files.CreateUserInput{
		Email: body.Email, Name: body.Name, Role: role, CreatedBy: createdBy,
	})
	if err != nil {
		respond(w, 0, nil, err)
		return
	}
	tok, err := h.auth.SignUserSecret(u.ID, u.Email, u.TokenVersion)
	if err != nil {
		respond(w, 0, nil, err)
		return
	}
	h.logger.InfoContext(r.Context(), "user created", "user_id", u.ID, "email", u.Email, "role", u.Role, "by", createdBy)
	writeJSON(w, http.StatusCreated, map[string]any{"user": u, "token": tok})
}

func (h *Handler) adminUsersUpdate(w http.ResponseWriter, r *http.Request) {
	if !h.requireMultiUser(w) {
		return
	}
	id := r.PathValue("id")
	target, err := h.files.GetUser(r.Context(), id)
	if err != nil {
		respond(w, 0, nil, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var body struct {
		Name   *string `json:"name"`
		Role   *string `json:"role"`
		Active *bool   `json:"active"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	if !p.IsSuperAdmin() {
		if target.Role != files.RoleUser {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "only super_admin can modify admin or super_admin users"})
			return
		}
		if body.Role != nil && files.Role(*body.Role) != files.RoleUser {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "only super_admin can change user roles"})
			return
		}
	}
	var rolePtr *files.Role
	if body.Role != nil {
		rv := files.Role(strings.TrimSpace(*body.Role))
		rolePtr = &rv
	}
	updated, err := h.files.UpdateUser(r.Context(), target.ID, files.UpdateUserInput{
		Name: body.Name, Role: rolePtr, Active: body.Active,
	})
	if err != nil {
		respond(w, 0, nil, err)
		return
	}
	h.logger.InfoContext(r.Context(), "user updated", "user_id", updated.ID, "role", updated.Role, "active", updated.Active)
	writeJSON(w, http.StatusOK, map[string]any{"user": updated})
}

func (h *Handler) adminUsersRotateToken(w http.ResponseWriter, r *http.Request) {
	if !h.requireMultiUser(w) {
		return
	}
	target, err := h.files.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		respond(w, 0, nil, err)
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	if !p.IsSuperAdmin() && target.Role != files.RoleUser && target.ID != p.UserID {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "only super_admin can rotate tokens for other admins"})
		return
	}
	updated, err := h.files.RotateUserToken(r.Context(), target.ID)
	if err != nil {
		respond(w, 0, nil, err)
		return
	}
	tok, err := h.auth.SignUserSecret(updated.ID, updated.Email, updated.TokenVersion)
	if err != nil {
		respond(w, 0, nil, err)
		return
	}
	h.logger.InfoContext(r.Context(), "user token rotated", "user_id", updated.ID, "email", updated.Email)
	writeJSON(w, http.StatusOK, map[string]any{"user": updated, "token": tok})
}

func (h *Handler) adminUsersDelete(w http.ResponseWriter, r *http.Request) {
	if !h.requireMultiUser(w) {
		return
	}
	target, err := h.files.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		respond(w, 0, nil, err)
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	if !p.IsSuperAdmin() && target.Role != files.RoleUser {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "only super_admin can delete admin or super_admin users"})
		return
	}
	if err := h.files.DeleteUser(r.Context(), target.ID); err != nil {
		respond(w, 0, nil, err)
		return
	}
	h.logger.InfoContext(r.Context(), "user deleted", "user_id", target.ID, "email", target.Email)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) adminAccess(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	events, err := h.files.ListAccess(r.Context(), files.AccessQuery{
		FileID: q.Get("file"), Event: q.Get("event"), Search: q.Get("q"), Before: before, Limit: limit,
	})
	if events == nil {
		events = []files.AccessEvent{}
	}
	respond(w, http.StatusOK, map[string]any{"events": events}, err)
}

func (h *Handler) adminFiles(w http.ResponseWriter, r *http.Request) {
	list, err := h.files.RestrictedFiles(r.Context())
	if list == nil {
		list = []files.RestrictedFile{}
	}
	respond(w, http.StatusOK, map[string]any{"files": list}, err)
}

func (h *Handler) adminListening(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var since time.Time
	if v := q.Get("since"); v != "" {
		var err error
		if since, err = time.Parse(time.RFC3339, v); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "since must be an RFC 3339 time"})
			return
		}
	}
	buckets, _ := strconv.Atoi(q.Get("buckets"))
	list, err := h.files.Listening(r.Context(), files.ListeningQuery{FileID: q.Get("file"), Namespace: q.Get("namespace"), Since: since, Buckets: buckets})
	if list == nil {
		list = []files.FileListening{}
	}
	respond(w, http.StatusOK, map[string]any{"files": list}, err)
}
