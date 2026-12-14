package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zachlatta/file-share/internal/auth"
	"github.com/zachlatta/file-share/internal/files"
)

func TestSingleUserModeServesActiveContentUnsandboxed(t *testing.T) {
	mux, svc, _ := newMultiUserHandler(t, true, "admin-token-0123456789abcdefghij")
	ctx := context.Background()

	for _, tc := range []struct {
		name        string
		contentType string
		body        string
	}{
		{"page.html", "text/html; charset=utf-8", "<html><body>hello</body></html>"},
		{"icon.svg", "image/svg+xml", "<svg xmlns='http://www.w3.org/2000/svg'></svg>"},
	} {
		f, err := svc.Upload(ctx, files.UploadInput{
			Name: tc.name, ContentType: tc.contentType, Body: strings.NewReader(tc.body), Size: int64(len(tc.body)),
		})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/"+f.Namespace+"/"+f.Name, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d", tc.name, rec.Code)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); csp != "" {
			t.Fatalf("%s in single-user mode should not set CSP, got %q", tc.name, csp)
		}
		if coop := rec.Header().Get("Cross-Origin-Opener-Policy"); coop != "" {
			t.Fatalf("%s in single-user mode should not set COOP, got %q", tc.name, coop)
		}
	}
}

func TestMultiUserActiveContentSandbox(t *testing.T) {
	mux, svc, authSvc := newMultiUserHandler(t, false, "admin-token-0123456789abcdefghij")
	ctx := context.Background()

	super, err := svc.EnsureSuperAdmin(ctx, "zach@hackclub.com")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := svc.CreateUser(ctx, files.CreateUserInput{Email: "admin@hackclub.com", Role: files.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	user, err := svc.CreateUser(ctx, files.CreateUserInput{Email: "user@hackclub.com", Role: files.RoleUser})
	if err != nil {
		t.Fatal(err)
	}

	const wantCSP = "sandbox allow-scripts allow-forms allow-popups"

	checkSandbox := func(t *testing.T, label, path string, wantSandboxed bool) {
		t.Helper()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s (%s): status = %d", label, path, rec.Code)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		coop := rec.Header().Get("Cross-Origin-Opener-Policy")
		if wantSandboxed {
			if csp != wantCSP {
				t.Fatalf("%s: CSP = %q, want %q", label, csp, wantCSP)
			}
			if strings.Contains(csp, "allow-same-origin") {
				t.Fatalf("%s: CSP must never include allow-same-origin: %q", label, csp)
			}
			if coop != "same-origin" {
				t.Fatalf("%s: COOP = %q, want same-origin", label, coop)
			}
		} else {
			if csp != "" {
				t.Fatalf("%s: expected no sandbox CSP, got %q", label, csp)
			}
			if coop != "" {
				t.Fatalf("%s: expected no COOP, got %q", label, coop)
			}
		}
	}

	// 1. User-owned active content types MUST be sandboxed.
	activeTypes := []struct {
		name        string
		contentType string
		body        string
	}{
		{"a.html", "text/html", "<html>hi</html>"},
		{"b.html", "text/html; charset=utf-8", "<html>hi</html>"},
		{"c.xhtml", "application/xhtml+xml", "<html xmlns='http://www.w3.org/1999/xhtml'/>"},
		{"d.svg", "image/svg+xml", "<svg xmlns='http://www.w3.org/2000/svg'/>"},
		{"e.xml", "application/xml", "<root/>"},
		{"f.xml", "text/xml; charset=utf-8", "<root/>"},
		{"g.rss", "application/rss+xml", "<rss/>"},
	}
	var userHTML files.File
	for _, tc := range activeTypes {
		f, err := svc.Upload(ctx, files.UploadInput{
			Name: tc.name, ContentType: tc.contentType, Body: strings.NewReader(tc.body),
			Size: int64(len(tc.body)), OwnerUserID: user.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		if tc.name == "a.html" {
			userHTML = f
		}
		checkSandbox(t, "user "+tc.contentType, "/"+f.Namespace+"/"+f.Name, true)
	}

	// 2. Signed download URL for user-owned HTML MUST also be sandboxed.
	dlTok := authSvc.SignDownload(auth.DownloadGrant{FileID: userHTML.ID}, time.Hour)
	checkSandbox(t, "signed download user html", "/download/"+dlTok, true)

	// 3. Admin-owned HTML MUST be sandboxed.
	adminHTML, err := svc.Upload(ctx, files.UploadInput{
		Name: "admin.html", ContentType: "text/html", Body: strings.NewReader("<html>admin</html>"),
		Size: 18, OwnerUserID: admin.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkSandbox(t, "admin html", "/"+adminHTML.Namespace+"/"+adminHTML.Name, true)

	// 4. NULL-owner HTML (MCP_SECRET upload without a user) MUST be sandboxed.
	nullHTML, err := svc.Upload(ctx, files.UploadInput{
		Name: "null.html", ContentType: "text/html", Body: strings.NewReader("<html>null</html>"),
		Size: 17,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkSandbox(t, "null-owner html", "/"+nullHTML.Namespace+"/"+nullHTML.Name, true)

	// 5. Deleted user's HTML (owner_user_id becomes NULL) MUST remain sandboxed.
	if err := svc.DeleteUser(ctx, user.ID); err != nil {
		t.Fatal(err)
	}
	checkSandbox(t, "deleted-user html", "/"+userHTML.Namespace+"/"+userHTML.Name, true)

	// 6. Active super_admin-owned HTML is served unsandboxed.
	superHTML, err := svc.Upload(ctx, files.UploadInput{
		Name: "deck.html", ContentType: "text/html; charset=utf-8", Body: strings.NewReader("<html>deck</html>"),
		Size: 17, OwnerUserID: super.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkSandbox(t, "active super_admin html", "/"+superHTML.Namespace+"/"+superHTML.Name, false)

	// 7. Non-active content owned by non-super-admin does NOT get sandbox CSP.
	for _, tc := range []struct {
		name        string
		contentType string
		body        string
	}{
		{"note.txt", "text/plain; charset=utf-8", "hello"},
		{"img.png", "image/png", "\x89PNG\r\n\x1a\n"},
		{"doc.pdf", "application/pdf", "%PDF-1.4"},
	} {
		f, err := svc.Upload(ctx, files.UploadInput{
			Name: tc.name, ContentType: tc.contentType, Body: strings.NewReader(tc.body),
			Size: int64(len(tc.body)), OwnerUserID: admin.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		checkSandbox(t, "non-active "+tc.contentType, "/"+f.Namespace+"/"+f.Name, false)
	}

	// 8. Rendered Markdown keeps its own strict CSP (not overwritten by sandbox CSP).
	mdFile, err := svc.Upload(ctx, files.UploadInput{
		Name: "readme.md", ContentType: "text/markdown", Body: strings.NewReader("# Hello\n\nWorld"),
		Size: 14, OwnerUserID: admin.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	mdReq := httptest.NewRequest(http.MethodGet, "/"+mdFile.Namespace+"/"+mdFile.Name, nil)
	mdReq.Header.Set("Sec-Fetch-Dest", "document")
	mdRec := httptest.NewRecorder()
	mux.ServeHTTP(mdRec, mdReq)
	if mdRec.Code != http.StatusOK {
		t.Fatalf("markdown status = %d", mdRec.Code)
	}
	if csp := mdRec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'none'") {
		t.Fatalf("rendered markdown lost its strict CSP: %q", csp)
	}
}

func TestShouldSandboxFailClosedOnInvalidContentType(t *testing.T) {
	_, svc, authSvc := newMultiUserHandler(t, false, "admin-token-0123456789abcdefghij")
	h := New(Config{Files: svc, Auth: authSvc, Version: "test"})
	ctx := context.Background()

	user, err := svc.CreateUser(ctx, files.CreateUserInput{Email: "user@example.com", Role: files.RoleUser})
	if err != nil {
		t.Fatal(err)
	}
	super, err := svc.EnsureSuperAdmin(ctx, "super@example.com")
	if err != nil {
		t.Fatal(err)
	}

	userFile := files.File{OwnerUserID: user.ID}
	superFile := files.File{OwnerUserID: super.ID}

	for _, raw := range []string{
		"image/png,text/html",
		"text/html,",
		"text/plain, text/html",
		"",
		"notamimetype",
	} {
		if !h.shouldSandbox(ctx, userFile, raw) {
			t.Errorf("shouldSandbox(user, %q) = false, want true (fail closed)", raw)
		}
		if h.shouldSandbox(ctx, superFile, raw) {
			t.Errorf("shouldSandbox(super_admin, %q) = true, want false", raw)
		}
	}
}

func TestMultiUserRawUploadInvalidContentType(t *testing.T) {
	mux, svc, authSvc := newMultiUserHandler(t, false, "admin-token-0123456789abcdefghij")
	ctx := context.Background()

	user, err := svc.CreateUser(ctx, files.CreateUserInput{Email: "user@example.com", Role: files.RoleUser})
	if err != nil {
		t.Fatal(err)
	}
	userTok, err := authSvc.SignUserSecret(user.ID, string(user.Role), user.TokenVersion)
	if err != nil {
		t.Fatal(err)
	}

	for _, badType := range []string{"image/png,text/html", "text/html,", "text/plain, text/html"} {
		req := httptest.NewRequest(http.MethodPost, "/api/files?name=evil.html", strings.NewReader("<html><body>xss</body></html>"))
		req.Header.Set("Authorization", "Bearer cli:"+userTok)
		req.Header.Set("Content-Type", badType)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /api/files with Content-Type %q: status = %d, want 400 (body=%s)", badType, rec.Code, rec.Body.String())
		}
	}

	// Valid upload, then invalid replace via PUT /api/files/{id}/content.
	f, err := svc.Upload(ctx, files.UploadInput{
		Name: "ok.html", ContentType: "text/html", Body: strings.NewReader("<html>ok</html>"), Size: 15, OwnerUserID: user.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPut, "/api/files/"+f.ID+"/content", strings.NewReader("<html>evil</html>"))
	req.Header.Set("Authorization", "Bearer cli:"+userTok)
	req.Header.Set("Content-Type", "image/png,text/html")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT /api/files/{id}/content with invalid Content-Type: status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}

	// GET of the user's file still carries the sandbox CSP.
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/"+f.Namespace+"/"+f.Name, nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET status = %d", getRec.Code)
	}
	if got := getRec.Header().Get("Content-Security-Policy"); got != multiUserSandboxCSP {
		t.Fatalf("GET CSP = %q, want %q", got, multiUserSandboxCSP)
	}
}

func TestAdminCannotReplaceSuperAdminFile(t *testing.T) {
	mux, svc, authSvc := newMultiUserHandler(t, false, "admin-token-0123456789abcdefghij")
	ctx := context.Background()

	super, err := svc.EnsureSuperAdmin(ctx, "super@example.com")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := svc.CreateUser(ctx, files.CreateUserInput{Email: "admin@example.com", Role: files.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	superTok, err := authSvc.SignUserSecret(super.ID, string(super.Role), super.TokenVersion)
	if err != nil {
		t.Fatal(err)
	}
	adminTok, err := authSvc.SignUserSecret(admin.ID, string(admin.Role), admin.TokenVersion)
	if err != nil {
		t.Fatal(err)
	}

	origBody := "<html>original</html>"
	f, err := svc.Upload(ctx, files.UploadInput{
		Name: "deck.html", ContentType: "text/html", Body: strings.NewReader(origBody), Size: int64(len(origBody)), OwnerUserID: super.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	const wantMsg = "only a super_admin can change the content of a super_admin's file"

	// 1. Admin PUT /api/files/{id}/content must return 403.
	req := httptest.NewRequest(http.MethodPut, "/api/files/"+f.ID+"/content", strings.NewReader("<html>pwned</html>"))
	req.Header.Set("Authorization", "Bearer cli:"+adminTok)
	req.Header.Set("Content-Type", "text/html")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), wantMsg) {
		t.Fatalf("admin PUT content: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Signed upload grant created by a non-super_admin (e.g. before owner was promoted) must return 403 on completion.
	promoted, err := svc.CreateUser(ctx, files.CreateUserInput{Email: "promoted@example.com", Role: files.RoleUser})
	if err != nil {
		t.Fatal(err)
	}
	pf, err := svc.Upload(ctx, files.UploadInput{
		Name: "promoted.html", ContentType: "text/html", Body: strings.NewReader(origBody), Size: int64(len(origBody)), OwnerUserID: promoted.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	link, err := svc.CreateUploadLink(ctx, files.UploadLinkInput{
		FileID: pf.ID, OwnerUserID: admin.ID, ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnsureSuperAdmin(ctx, "promoted@example.com"); err != nil {
		t.Fatal(err)
	}
	uploadTok := authSvc.SignUpload(link.ID, time.Hour)
	upReq := httptest.NewRequest(http.MethodPut, "/upload/"+uploadTok, strings.NewReader("<html>pwned-via-link</html>"))
	upReq.Header.Set("Content-Type", "text/html")
	upRec := httptest.NewRecorder()
	mux.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusForbidden || !strings.Contains(upRec.Body.String(), wantMsg) {
		t.Fatalf("admin upload link completion on super_admin file: status=%d body=%s", upRec.Code, upRec.Body.String())
	}
	// Served bytes of both files are unchanged.
	for _, target := range []files.File{f, pf} {
		getRec := httptest.NewRecorder()
		mux.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/"+target.Namespace+"/"+target.Name, nil))
		if getRec.Code != http.StatusOK || getRec.Body.String() != origBody {
			t.Fatalf("GET %s: status=%d body=%q, want %q", target.Name, getRec.Code, getRec.Body.String(), origBody)
		}
	}

	// 3. Admin keeps read, metadata update, delete, and restore on super_admin's file.
	getMeta := httptest.NewRequest(http.MethodGet, "/api/files/"+f.ID, nil)
	getMeta.Header.Set("Authorization", "Bearer cli:"+adminTok)
	getMetaRec := httptest.NewRecorder()
	mux.ServeHTTP(getMetaRec, getMeta)
	if getMetaRec.Code != http.StatusOK {
		t.Fatalf("admin GET metadata: status=%d", getMetaRec.Code)
	}
	delReq := httptest.NewRequest(http.MethodDelete, "/api/files/"+f.ID, nil)
	delReq.Header.Set("Authorization", "Bearer cli:"+adminTok)
	delRec := httptest.NewRecorder()
	mux.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("admin DELETE: status=%d body=%s", delRec.Code, delRec.Body.String())
	}
	resReq := httptest.NewRequest(http.MethodPost, "/api/files/"+f.ID+"/restore", nil)
	resReq.Header.Set("Authorization", "Bearer cli:"+adminTok)
	resRec := httptest.NewRecorder()
	mux.ServeHTTP(resRec, resReq)
	if resRec.Code != http.StatusOK {
		t.Fatalf("admin restore: status=%d body=%s", resRec.Code, resRec.Body.String())
	}

	// 4. Super_admin replace still works.
	newBody := "<html>updated</html>"
	saReq := httptest.NewRequest(http.MethodPut, "/api/files/"+f.ID+"/content", strings.NewReader(newBody))
	saReq.Header.Set("Authorization", "Bearer cli:"+superTok)
	saReq.Header.Set("Content-Type", "text/html")
	saRec := httptest.NewRecorder()
	mux.ServeHTTP(saRec, saReq)
	if saRec.Code != http.StatusOK {
		t.Fatalf("super_admin PUT content: status=%d body=%s", saRec.Code, saRec.Body.String())
	}
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/"+f.Namespace+"/"+f.Name, nil))
	if getRec.Code != http.StatusOK || getRec.Body.String() != newBody {
		t.Fatalf("GET after super_admin replace: status=%d body=%q, want %q", getRec.Code, getRec.Body.String(), newBody)
	}
}
