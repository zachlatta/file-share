package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zachlatta/file-share/internal/auth"
	"github.com/zachlatta/file-share/internal/files"
)

// Every response carrying a stored file's bytes says no-transform, so a proxy
// (Cloudflare Web Analytics injects a beacon into HTML) cannot change bytes
// whose SHA-256 the service reports.
func TestRawFileBytesAreNotTransformed(t *testing.T) {
	e := newEnv(t)
	page := e.upload(t, "index.html", "<!doctype html><p>hi</p>", "")
	audio := e.upload(t, "episode.mp3", strings.Repeat("a", 1000), "")
	notes := e.upload(t, "notes.md", sampleMarkdown, "")
	secret := e.upload(t, "secret.html", "<p>classified</p>", "opensesame")

	htmlGet := func(target string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Accept", "text/html")
		return req
	}
	ranged := htmlGet(urlPath(audio))
	ranged.Header.Set("Range", "bytes=0-9")
	conditional := htmlGet(urlPath(page))
	conditional.Header.Set("If-None-Match", `"`+page.SHA256+`"`)
	token := e.auth.SignDownload(auth.DownloadGrant{FileID: page.ID}, time.Hour)

	cases := []struct {
		name   string
		req    *http.Request
		status int
	}{
		{"public html", htmlGet(urlPath(page)), http.StatusOK},
		{"head", httptest.NewRequest(http.MethodHead, urlPath(page), nil), http.StatusOK},
		{"range", ranged, http.StatusPartialContent},
		{"not modified", conditional, http.StatusNotModified},
		{"raw markdown", httptest.NewRequest(http.MethodGet, urlPath(notes), nil), http.StatusOK},
		{"markdown ?raw=1", browser(urlPath(notes) + "?raw=1"), http.StatusOK},
		{"password query", htmlGet(urlPath(secret) + "?password=opensesame"), http.StatusOK},
		{"download url", htmlGet("/download/" + token), http.StatusOK},
		{"api download", apiGet("/api/files/" + page.ID + "/content"), http.StatusOK},
	}
	for _, c := range cases {
		rec := e.do(c.req)
		if rec.Code != c.status {
			t.Fatalf("%s: status %d, want %d", c.name, rec.Code, c.status)
		}
		if cc := rec.Header().Get("Cache-Control"); !hasDirective(cc, "no-transform") {
			t.Errorf("%s: Cache-Control %q lacks no-transform", c.name, cc)
		}
	}
}

// Every response the service builds itself also says no-transform, so
// Cloudflare does not inject its analytics beacon into the pages that take
// passwords, sign-ins and the admin token. Pages keep their own directives.
func TestEveryResponseSaysNoTransform(t *testing.T) {
	e := newEmailEnv(t)
	notes := e.upload(t, "notes.md", sampleMarkdown, "")
	pw := e.upload(t, "secret.txt", "classified", "opensesame")
	emailOnly := e.uploadFor(t, "list.txt", "names", "", "visitor@example.com")
	admin := func(target string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Authorization", "Bearer "+adminToken)
		return req
	}
	uploadStatus := e.link(t, files.UploadLinkInput{Name: "later.txt"}) + "?status"

	cases := []struct {
		name, keep string
		req        *http.Request
	}{
		{"rendered markdown", "no-store", browser(urlPath(notes))},
		{"password gate", "no-store", httptest.NewRequest(http.MethodGet, urlPath(pw), nil)},
		{"wrong password", "no-store", visitor(http.MethodPost, urlPath(pw), "password=nope")},
		{"sign-in gate", "no-store", httptest.NewRequest(http.MethodGet, urlPath(emailOnly), nil)},
		{"sign-in redirect", "no-store", httptest.NewRequest(http.MethodGet, "/oauth/hackclub?next="+urlPath(emailOnly), nil)},
		{"sign-in error", "no-store", httptest.NewRequest(http.MethodGet, "/oauth/callback?state=bogus", nil)},
		{"bad sign-in link", "no-store", httptest.NewRequest(http.MethodGet, "/oauth/hackclub?next=https://evil.example", nil)},
		{"admin page", "no-store", httptest.NewRequest(http.MethodGet, "/admin", nil)},
		{"admin script", "no-store", httptest.NewRequest(http.MethodGet, "/admin/app.js", nil)},
		{"admin styles", "no-store", httptest.NewRequest(http.MethodGet, "/admin/app.css", nil)},
		{"admin api", "no-store", admin("/api/admin/files")},
		{"admin api without token", "no-store", httptest.NewRequest(http.MethodGet, "/api/admin/access", nil)},
		{"upload status", "no-store", httptest.NewRequest(http.MethodGet, uploadStatus, nil)},
		{"missing file", "no-store", httptest.NewRequest(http.MethodGet, "/"+pw.Namespace+"/nope.txt", nil)},
		{"home", "", httptest.NewRequest(http.MethodGet, "/", nil)},
		{"health", "", httptest.NewRequest(http.MethodGet, "/healthz", nil)},
		{"namespace redirect", "", httptest.NewRequest(http.MethodGet, "/"+pw.Namespace, nil)},
		{"api", "", apiGet("/api/files")},
	}
	for _, c := range cases {
		rec := e.do(c.req)
		cc := rec.Header().Get("Cache-Control")
		if !hasDirective(cc, "no-transform") {
			t.Errorf("%s (%d): Cache-Control %q lacks no-transform", c.name, rec.Code, cc)
		}
		if c.keep != "" && !hasDirective(cc, c.keep) {
			t.Errorf("%s: Cache-Control %q lost %s", c.name, cc, c.keep)
		}
		if strings.Count(cc, "no-transform") > 1 {
			t.Errorf("%s: Cache-Control %q repeats no-transform", c.name, cc)
		}
	}
}

// Headers a handler sets after its first write never reach the client, so
// no-transform goes on whether a handler calls WriteHeader or only Write.
func TestNoTransformCoversImplicitWriteHeader(t *testing.T) {
	h := NoTransform(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		_, _ = w.Write([]byte("hi"))
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if cc := resp.Header.Get("Cache-Control"); cc != "private, no-store, no-transform" {
		t.Fatalf("Cache-Control %q", cc)
	}
}

func apiGet(target string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header.Set("Authorization", "Bearer curl:"+secret)
	return req
}

// The password and sign-in pages hold what a visitor types. Uploaded HTML
// runs on this origin unsandboxed, so these pages cut any opener (COOP) and
// refuse framing, inline script, foreign form targets and base rewrites.
func TestGatePagesAreIsolated(t *testing.T) {
	e := newEmailEnv(t)
	pw := e.upload(t, "secret.txt", "classified", "opensesame")
	both := e.uploadFor(t, "plan.txt", "the plan", "opensesame", "visitor@example.com")
	emailOnly := e.uploadFor(t, "list.txt", "names", "", "visitor@example.com")
	wrong := visitor(http.MethodPost, urlPath(pw), "password=nope")

	cases := map[string]*http.Request{
		"password gate":       httptest.NewRequest(http.MethodGet, urlPath(pw), nil),
		"wrong password":      wrong,
		"sign-in gate":        httptest.NewRequest(http.MethodGet, urlPath(emailOnly), nil),
		"sign-in or password": httptest.NewRequest(http.MethodGet, urlPath(both), nil),
		"sign-in error":       httptest.NewRequest(http.MethodGet, "/oauth/callback?state=bogus", nil),
		"bad sign-in link":    httptest.NewRequest(http.MethodGet, "/oauth/hackclub?next=https://evil.example", nil),
	}
	for name, req := range cases {
		rec := e.do(req)
		if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("%s: not a page: %d %v", name, rec.Code, rec.Header())
		}
		if coop := rec.Header().Get("Cross-Origin-Opener-Policy"); coop != "same-origin" {
			t.Errorf("%s: Cross-Origin-Opener-Policy %q", name, coop)
		}
		checkStrictCSP(t, name, rec.Header().Get("Content-Security-Policy"))
		if body := rec.Body.String(); strings.Contains(body, "<script") || strings.Contains(body, "javascript:") {
			t.Errorf("%s: page has script the CSP would block: %s", name, body)
		}
	}
}

func checkStrictCSP(t *testing.T, name, csp string) {
	t.Helper()
	for _, want := range []string{"default-src 'none'", "script-src 'none'", "frame-ancestors 'none'", "form-action 'self'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("%s: CSP %q lacks %q", name, csp, want)
		}
	}
	for _, bad := range []string{"unsafe-inline", "unsafe-eval", "*"} {
		if strings.Contains(csp, bad) {
			t.Errorf("%s: CSP %q allows %q", name, csp, bad)
		}
	}
}

// The style hash in the CSP must match the inline style the pages use, or
// the pages lose their styling.
func TestGatePageStyleMatchesCSPHash(t *testing.T) {
	e := newEnv(t)
	f := e.upload(t, "secret.txt", "classified", "opensesame")
	rec := e.do(httptest.NewRequest(http.MethodGet, urlPath(f), nil))
	body := rec.Body.String()
	start, end := strings.Index(body, "<style>"), strings.Index(body, "</style>")
	if start < 0 || end < start {
		t.Fatalf("no inline style: %s", body)
	}
	if want := "style-src " + styleHash(body[start+len("<style>"):end]); !strings.Contains(rec.Header().Get("Content-Security-Policy"), want) {
		t.Fatalf("CSP %q lacks %q", rec.Header().Get("Content-Security-Policy"), want)
	}
}
