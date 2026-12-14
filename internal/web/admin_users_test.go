package web

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zachlatta/file-share/internal/auth"
	"github.com/zachlatta/file-share/internal/blob"
	"github.com/zachlatta/file-share/internal/files"
	"github.com/zachlatta/file-share/internal/pgtest"
)

func newMultiUserHandler(t *testing.T, singleUser bool, adminToken string) (*http.ServeMux, *files.Service, *auth.Service) {
	t.Helper()
	svc, err := files.Open(context.Background(), files.Config{
		DatabaseURL: pgtest.New(t),
		Blobs:       blob.NewMemory(),
		BaseURL:     "https://files.hackclub.com",
		Retention:   30 * 24 * time.Hour,
		MaxBytes:    1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)

	authSvc := auth.NewService(auth.Config{
		Secret:         "multi-user-test-secret-0123456789",
		BaseURL:        "https://files.hackclub.com",
		SingleUserMode: singleUser,
		LookupUser: func(ctx context.Context, userID string) (auth.UserRecord, error) {
			u, err := svc.GetUser(ctx, userID)
			if err != nil {
				return auth.UserRecord{}, err
			}
			return auth.UserRecord{ID: u.ID, Email: u.Email, Role: string(u.Role), TokenVersion: u.TokenVersion, Active: u.Active}, nil
		},
	})
	mux := http.NewServeMux()
	New(Config{Files: svc, Auth: authSvc, Version: "test", AdminToken: adminToken}).Register(mux)
	return mux, svc, authSvc
}

func adminReq(t *testing.T, mux *http.ServeMux, method, path, bearer string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestAdminUsersSingleUserMode(t *testing.T) {
	adminToken := "admin-token-0123456789abcdefghij"
	mux, _, _ := newMultiUserHandler(t, true, adminToken)

	rec := adminReq(t, mux, http.MethodGet, "/api/admin/me", adminToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/admin/me status = %d: %s", rec.Code, rec.Body.String())
	}
	var me map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &me)
	if me["single_user_mode"] != true {
		t.Fatalf("me = %v", me)
	}

	// User management is refused in single-user mode.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/admin/users"},
		{http.MethodPost, "/api/admin/users"},
	} {
		rec := adminReq(t, mux, tc.method, tc.path, adminToken, map[string]any{"email": "a@hackclub.com"})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s in single-user mode: status = %d, want 403", tc.method, tc.path, rec.Code)
		}
	}
}

func TestAdminUsersMultiUserHierarchyAndFileScoping(t *testing.T) {
	mux, svc, authSvc := newMultiUserHandler(t, false, "")
	ctx := context.Background()

	// /admin works in multi-user mode even without ADMIN_TOKEN.
	pageRec := adminReq(t, mux, http.MethodGet, "/admin", "", nil)
	if pageRec.Code != http.StatusOK {
		t.Fatalf("GET /admin status = %d, want 200", pageRec.Code)
	}
	if pageRec.Header().Get("Cross-Origin-Opener-Policy") != "same-origin" || pageRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing admin security headers: %v", pageRec.Header())
	}

	// Bootstrap super admin and sign their token.
	super, err := svc.EnsureSuperAdmin(ctx, "zach@hackclub.com")
	if err != nil {
		t.Fatal(err)
	}
	superTok, err := authSvc.SignUserSecret(super.ID, super.Email, super.TokenVersion)
	if err != nil {
		t.Fatal(err)
	}

	// Super admin checks /api/admin/me.
	meRec := adminReq(t, mux, http.MethodGet, "/api/admin/me", superTok, nil)
	if meRec.Code != http.StatusOK {
		t.Fatalf("/api/admin/me status = %d: %s", meRec.Code, meRec.Body.String())
	}
	var me map[string]any
	_ = json.Unmarshal(meRec.Body.Bytes(), &me)
	if me["role"] != "super_admin" || me["email"] != "zach@hackclub.com" || me["single_user_mode"] != false {
		t.Fatalf("me = %v", me)
	}

	// Super admin creates an admin (bob) and a regular user (alice).
	createUser := func(bearer, email, name, role string) (int, files.User, string) {
		t.Helper()
		rec := adminReq(t, mux, http.MethodPost, "/api/admin/users", bearer, map[string]any{
			"email": email, "name": name, "role": role,
		})
		var resp struct {
			User  files.User `json:"user"`
			Token string     `json:"token"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		return rec.Code, resp.User, resp.Token
	}

	code, bob, bobTok := createUser(superTok, "bob@hackclub.com", "Bob", "admin")
	if code != http.StatusCreated || bob.Role != files.RoleAdmin || bobTok == "" {
		t.Fatalf("create bob: code=%d user=%+v tok=%q", code, bob, bobTok)
	}
	code, alice, aliceTok := createUser(superTok, "alice@hackclub.com", "Alice", "user")
	if code != http.StatusCreated || alice.Role != files.RoleUser || aliceTok == "" {
		t.Fatalf("create alice: code=%d user=%+v tok=%q", code, alice, aliceTok)
	}

	// Regular user (alice) is forbidden from /api/admin/*.
	if rec := adminReq(t, mux, http.MethodGet, "/api/admin/users", aliceTok, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("regular user /api/admin/users status = %d, want 403", rec.Code)
	}

	// Admin (bob) CAN create a regular user (carol), but CANNOT create an admin or modify super_admin.
	code, carol, carolTok := createUser(bobTok, "carol@hackclub.com", "Carol", "user")
	if code != http.StatusCreated || carol.Role != files.RoleUser || carolTok == "" {
		t.Fatalf("admin create user: code=%d user=%+v", code, carol)
	}
	if code, _, _ := createUser(bobTok, "dave@hackclub.com", "Dave", "admin"); code != http.StatusForbidden {
		t.Fatalf("admin create admin: code=%d, want 403", code)
	}
	if rec := adminReq(t, mux, http.MethodPatch, "/api/admin/users/"+carol.ID, bobTok, map[string]any{"role": "admin"}); rec.Code != http.StatusForbidden {
		t.Fatalf("admin promote user: code=%d, want 403", rec.Code)
	}
	if rec := adminReq(t, mux, http.MethodDelete, "/api/admin/users/"+super.ID, bobTok, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("admin delete super_admin: code=%d, want 403", rec.Code)
	}

	// Admin (bob) CAN rotate carol's token, revoking carol's old token.
	rotRec := adminReq(t, mux, http.MethodPost, "/api/admin/users/"+carol.ID+"/token", bobTok, nil)
	if rotRec.Code != http.StatusOK {
		t.Fatalf("rotate carol token: %d %s", rotRec.Code, rotRec.Body.String())
	}
	if _, ok := authSvc.VerifyUserSecret(ctx, carolTok); ok {
		t.Fatal("carol's old token should be revoked after rotation")
	}

	// File ownership scoping on /api/files: alice uploads a file; carol cannot see or delete it.
	uploadViaAPI := func(bearer, filename, content, namespace string) (int, files.File) {
		t.Helper()
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		if namespace != "" {
			_ = mw.WriteField("namespace", namespace)
		}
		fw, _ := mw.CreateFormFile("file", filename)
		_, _ = fw.Write([]byte(content))
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, "/api/files", &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Authorization", "Bearer cli:"+bearer)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var f files.File
		_ = json.Unmarshal(rec.Body.Bytes(), &f)
		return rec.Code, f
	}

	var rotResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rotRec.Body.Bytes(), &rotResp)
	carolNewTok := rotResp.Token

	upCode, aliceFile := uploadViaAPI(aliceTok, "secret.txt", "alice-only", "")
	if upCode != http.StatusCreated || aliceFile.OwnerUserID != alice.ID {
		t.Fatalf("alice upload: code=%d file=%+v", upCode, aliceFile)
	}

	// Carol lists files -> sees 0.
	listReq := httptest.NewRequest(http.MethodGet, "/api/files", nil)
	listReq.Header.Set("Authorization", "Bearer cli:"+carolNewTok)
	listRec := httptest.NewRecorder()
	mux.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK || strings.Contains(listRec.Body.String(), aliceFile.ID) {
		t.Fatalf("carol list leaked alice file: %d %s", listRec.Code, listRec.Body.String())
	}

	// Carol tries to GET alice's file -> 404.
	getReq := httptest.NewRequest(http.MethodGet, "/api/files/"+aliceFile.ID, nil)
	getReq.Header.Set("Authorization", "Bearer cli:"+carolNewTok)
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusNotFound {
		t.Fatalf("carol GET alice file status = %d, want 404", getRec.Code)
	}

	// Carol tries to upload into alice's namespace -> 403.
	if nsCode, _ := uploadViaAPI(carolNewTok, "inject.txt", "bad", aliceFile.Namespace); nsCode != http.StatusForbidden {
		t.Fatalf("carol upload into alice namespace status = %d, want 403", nsCode)
	}

	// Super admin (zach) CAN see alice's file in /api/files.
	supListReq := httptest.NewRequest(http.MethodGet, "/api/files", nil)
	supListReq.Header.Set("Authorization", "Bearer cli:"+superTok)
	supListRec := httptest.NewRecorder()
	mux.ServeHTTP(supListRec, supListReq)
	if supListRec.Code != http.StatusOK || !strings.Contains(supListRec.Body.String(), aliceFile.ID) {
		t.Fatalf("super admin should see alice's file: %d %s", supListRec.Code, supListRec.Body.String())
	}

	// Admin (bob) deletes carol.
	if delRec := adminReq(t, mux, http.MethodDelete, "/api/admin/users/"+carol.ID, bobTok, nil); delRec.Code != http.StatusOK {
		t.Fatalf("delete carol: %d %s", delRec.Code, delRec.Body.String())
	}
}

func TestUserTokenRevealEndpoint(t *testing.T) {
	mux, svc, authSvc := newMultiUserHandler(t, false, "admin-token-0123456789abcdefghij")
	ctx := context.Background()

	u, err := svc.CreateUser(ctx, files.CreateUserInput{Email: "user@example.com", Role: files.RoleUser})
	if err != nil {
		t.Fatal(err)
	}
	reveal, _, err := authSvc.SignUserTokenReveal(u.ID, u.TokenVersion, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// First GET returns 200 text/plain with Cache-Control: no-store and a working user_secret.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/user-token/"+reveal, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("first GET /api/user-token: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain*", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	secret := strings.TrimSpace(rec.Body.String())
	apiReq := httptest.NewRequest(http.MethodGet, "/api/files", nil)
	apiReq.Header.Set("Authorization", "Bearer cli:"+secret)
	apiRec := httptest.NewRecorder()
	mux.ServeHTTP(apiRec, apiReq)
	if apiRec.Code != http.StatusOK {
		t.Fatalf("revealed token failed to authenticate on /api/files: %d %s", apiRec.Code, apiRec.Body.String())
	}

	// Second GET returns 410 Gone.
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/user-token/"+reveal, nil))
	if rec2.Code != http.StatusGone {
		t.Fatalf("second GET /api/user-token: status=%d, want 410", rec2.Code)
	}

	// Post-rotation reveal returns 401.
	reveal2, _, err := authSvc.SignUserTokenReveal(u.ID, u.TokenVersion, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RotateUserToken(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	rec3 := httptest.NewRecorder()
	mux.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/api/user-token/"+reveal2, nil))
	if rec3.Code != http.StatusUnauthorized {
		t.Fatalf("post-rotation GET /api/user-token: status=%d, want 401", rec3.Code)
	}
}

func TestAdminAPIClientPrefixedBearer(t *testing.T) {
	const adminToken = "admin-token-0123456789abcdefghij"
	mux, svc, authSvc := newMultiUserHandler(t, false, adminToken)
	ctx := context.Background()

	admin, err := svc.CreateUser(ctx, files.CreateUserInput{Email: "admin@example.com", Role: files.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	user, err := svc.CreateUser(ctx, files.CreateUserInput{Email: "user@example.com", Role: files.RoleUser})
	if err != nil {
		t.Fatal(err)
	}
	adminTok, err := authSvc.SignUserSecret(admin.ID, admin.Email, admin.TokenVersion)
	if err != nil {
		t.Fatal(err)
	}
	userTok, err := authSvc.SignUserSecret(user.ID, user.Email, user.TokenVersion)
	if err != nil {
		t.Fatal(err)
	}

	// Prefixed admin user token returns 200.
	if rec := adminReq(t, mux, http.MethodGet, "/api/admin/me", "cli:"+adminTok, nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/admin/me with cli:<admin token>: status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Prefixed ADMIN_TOKEN also returns 200.
	if rec := adminReq(t, mux, http.MethodGet, "/api/admin/me", "cli:"+adminToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/admin/me with cli:<ADMIN_TOKEN>: status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Prefixed regular user token returns 403.
	if rec := adminReq(t, mux, http.MethodGet, "/api/admin/me", "cli:"+userTok, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("GET /api/admin/me with cli:<user token>: status=%d, want 403", rec.Code)
	}
	// Invalid client name prefix returns 401.
	if rec := adminReq(t, mux, http.MethodGet, "/api/admin/me", "bad/client:"+adminTok, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/admin/me with invalid client prefix: status=%d, want 401", rec.Code)
	}
}
