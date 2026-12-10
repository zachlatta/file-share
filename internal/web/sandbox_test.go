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
