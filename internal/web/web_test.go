package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zachlatta/file-share/internal/auth"
	"github.com/zachlatta/file-share/internal/blob"
	"github.com/zachlatta/file-share/internal/files"
	"github.com/zachlatta/file-share/internal/hcauth"
	"github.com/zachlatta/file-share/internal/mcpserver"
	"github.com/zachlatta/file-share/internal/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

const (
	secret     = "web-test-secret-0123456789-abcdef"
	adminToken = "web-test-admin-token-0123456789-xyz"
)

type env struct {
	files   *files.Service
	auth    *auth.Service
	handler http.Handler
	limiter *failureLimiter
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, nil)
}

// newEnvWith builds a handler; hca, if set, enables Hack Club Auth sign-in.
func newEnvWith(t *testing.T, hca *hcauth.Client) *env {
	t.Helper()
	svc, err := files.Open(context.Background(), files.Config{
		DatabaseURL: pgtest.New(t), Blobs: blob.NewMemory(), BaseURL: "https://files.example.com",
		Retention: 30 * 24 * time.Hour, MaxBytes: 1 << 20, EmailLogin: hca != nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	a := auth.NewService(auth.Config{Secret: secret, BaseURL: "https://files.example.com"})
	mux := http.NewServeMux()
	h := New(Config{Files: svc, Auth: a, HCA: hca, Version: "test", AdminToken: adminToken, ClientIPHeader: "CF-Connecting-IP"})
	h.Register(mux)
	return &env{files: svc, auth: a, handler: NoTransform(mux), limiter: h.passwords}
}

func (e *env) do(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *env) upload(t *testing.T, name, body, password string) files.File {
	t.Helper()
	f, err := e.files.Upload(context.Background(), files.UploadInput{Name: name, Body: strings.NewReader(body), Size: -1, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func urlPath(f files.File) string { return strings.TrimPrefix(f.URL, "https://files.example.com") }

func TestServesFiles(t *testing.T) {
	e := newEnv(t)
	f := e.upload(t, "hello world.txt", "hello there", "")
	rec := e.do(httptest.NewRequest(http.MethodGet, urlPath(f), nil))
	if rec.Code != 200 || rec.Body.String() != "hello there" {
		t.Fatalf("get: %d %q", rec.Code, rec.Body)
	}
	if rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("headers: %v", rec.Header())
	}
	if !strings.Contains(rec.Header().Get("Content-Disposition"), "inline") || rec.Header().Get("ETag") == "" {
		t.Fatalf("headers: %v", rec.Header())
	}
	// Range requests.
	req := httptest.NewRequest(http.MethodGet, urlPath(f), nil)
	req.Header.Set("Range", "bytes=6-")
	if rec := e.do(req); rec.Code != http.StatusPartialContent || rec.Body.String() != "there" {
		t.Fatalf("range: %d %q", rec.Code, rec.Body)
	}
	// Download disposition.
	if rec := e.do(httptest.NewRequest(http.MethodGet, urlPath(f)+"?download=1", nil)); !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("download disposition: %q", rec.Header().Get("Content-Disposition"))
	}
	// Unknown namespace or name.
	for _, p := range []string{"/" + f.Namespace + "/nope.txt", "/00000000-0000-4000-8000-000000000000/hello%20world.txt", "/not-a-uuid/x"} {
		if rec := e.do(httptest.NewRequest(http.MethodGet, p, nil)); rec.Code != 404 {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
	// Deleted files disappear.
	_, _ = e.files.Delete(context.Background(), f.ID)
	if rec := e.do(httptest.NewRequest(http.MethodGet, urlPath(f), nil)); rec.Code != 404 {
		t.Fatalf("deleted: %d", rec.Code)
	}
}

func TestHTMLRunsNormallyAndIndexServed(t *testing.T) {
	e := newEnv(t)
	f := e.upload(t, "index.html", "<h1>site</h1>", "")
	rec := e.do(httptest.NewRequest(http.MethodGet, "/"+f.Namespace+"/", nil))
	if rec.Code != 200 || rec.Body.String() != "<h1>site</h1>" {
		t.Fatalf("index: %d %q", rec.Code, rec.Body)
	}
	// Uploaded pages must run as ordinary pages: a CSP sandbox gives them an
	// opaque origin, which disables Cache Storage and broke a MapLibre map.
	if csp := rec.Header().Get("Content-Security-Policy"); strings.Contains(csp, "sandbox") {
		t.Fatalf("html is sandboxed: csp = %q", csp)
	}
	if rec := e.do(httptest.NewRequest(http.MethodGet, "/"+f.Namespace, nil)); rec.Code != http.StatusMovedPermanently {
		t.Fatalf("namespace without slash: %d", rec.Code)
	}
}

func TestPasswordProtectedFiles(t *testing.T) {
	e := newEnv(t)
	f := e.upload(t, "secret.txt", "classified", "opensesame")
	rec := e.do(httptest.NewRequest(http.MethodGet, urlPath(f), nil))
	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "classified") || !strings.Contains(rec.Body.String(), `name="password"`) {
		t.Fatalf("no password: %d %q", rec.Code, rec.Body)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("cache-control = %q", cc)
	}
	// Wrong password via form.
	post := func(pw string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, urlPath(f), strings.NewReader(url.Values{"password": {pw}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return e.do(req)
	}
	if rec := post("nope"); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "Wrong password") {
		t.Fatalf("wrong password: %d", rec.Code)
	}
	rec = post("opensesame")
	if rec.Code != http.StatusSeeOther || len(rec.Result().Cookies()) != 1 {
		t.Fatalf("right password: %d %v", rec.Code, rec.Result().Cookies())
	}
	cookie := rec.Result().Cookies()[0]
	if !cookie.HttpOnly || !cookie.Secure {
		t.Fatalf("cookie flags: %+v", cookie)
	}
	req := httptest.NewRequest(http.MethodGet, urlPath(f), nil)
	req.AddCookie(cookie)
	if rec := e.do(req); rec.Code != 200 || rec.Body.String() != "classified" || !strings.Contains(rec.Header().Get("Cache-Control"), "private") {
		t.Fatalf("with cookie: %d %q", rec.Code, rec.Body)
	}
	// Query parameter and basic auth work for scripts.
	if rec := e.do(httptest.NewRequest(http.MethodGet, urlPath(f)+"?password=opensesame", nil)); rec.Code != 200 {
		t.Fatalf("query password: %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, urlPath(f), nil)
	req.SetBasicAuth("", "opensesame")
	if rec := e.do(req); rec.Code != 200 {
		t.Fatalf("basic auth: %d", rec.Code)
	}
	// Changing the password invalidates old cookies.
	_, _ = e.files.SetPassword(context.Background(), f.ID, "newpass")
	req = httptest.NewRequest(http.MethodGet, urlPath(f), nil)
	req.AddCookie(cookie)
	if rec := e.do(req); rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale cookie: %d", rec.Code)
	}
	// A cookie for one file does not open another.
	g := e.upload(t, "other.txt", "other secret", "opensesame")
	req = httptest.NewRequest(http.MethodGet, urlPath(g), nil)
	req.AddCookie(&http.Cookie{Name: cookieName(g.ID), Value: cookie.Value})
	if rec := e.do(req); rec.Code != http.StatusUnauthorized {
		t.Fatalf("cross-file cookie: %d", rec.Code)
	}
}

func multipartBody(t *testing.T, filename, content string, fields map[string]string) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for k, v := range fields {
		_ = w.WriteField(k, v)
	}
	part, _ := w.CreateFormFile("file", filename)
	_, _ = io.WriteString(part, content)
	_ = w.Close()
	return &buf, w.FormDataContentType()
}

func decodeFile(t *testing.T, rec *httptest.ResponseRecorder) files.File {
	t.Helper()
	var f files.File
	if err := json.Unmarshal(rec.Body.Bytes(), &f); err != nil {
		t.Fatalf("decode %s: %v", rec.Body, err)
	}
	return f
}

func TestAPIUploadReplaceDelete(t *testing.T) {
	e := newEnv(t)
	authz := "Bearer curl:" + secret

	// Multipart upload.
	body, ct := multipartBody(t, "photo.png", "\x89PNG fake", map[string]string{"password": "pw"})
	req := httptest.NewRequest(http.MethodPost, "/api/files", body)
	req.Header.Set("Content-Type", ct)
	req.Header.Set("Authorization", authz)
	rec := e.do(req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("multipart upload: %d %s", rec.Code, rec.Body)
	}
	f := decodeFile(t, rec)
	if f.Name != "photo.png" || f.ContentType != "image/png" || !f.HasPassword {
		t.Fatalf("uploaded = %+v", f)
	}

	// Raw upload into the same namespace.
	req = httptest.NewRequest(http.MethodPost, "/api/files?name=notes/a.txt&namespace="+f.Namespace, strings.NewReader("raw body"))
	req.Header.Set("Authorization", authz)
	rec = e.do(req)
	if rec.Code != http.StatusCreated || decodeFile(t, rec).Namespace != f.Namespace {
		t.Fatalf("raw upload: %d %s", rec.Code, rec.Body)
	}
	// Duplicate name conflicts.
	req = httptest.NewRequest(http.MethodPost, "/api/files?name=notes/a.txt&namespace="+f.Namespace, strings.NewReader("again"))
	req.Header.Set("Authorization", authz)
	if rec := e.do(req); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate: %d", rec.Code)
	}

	// Replace.
	req = httptest.NewRequest(http.MethodPut, "/api/files/"+f.ID+"/content", strings.NewReader("\x89PNG v2"))
	req.Header.Set("Authorization", authz)
	rec = e.do(req)
	if rec.Code != 200 || decodeFile(t, rec).Version != 2 {
		t.Fatalf("replace: %d %s", rec.Code, rec.Body)
	}

	// List and get.
	req = httptest.NewRequest(http.MethodGet, "/api/files", nil)
	req.Header.Set("Authorization", authz)
	rec = e.do(req)
	var list struct{ Files []files.File }
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if rec.Code != 200 || len(list.Files) != 2 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}

	// Delete.
	req = httptest.NewRequest(http.MethodDelete, "/api/files/"+f.ID, nil)
	req.Header.Set("Authorization", authz)
	if rec := e.do(req); rec.Code != 200 || decodeFile(t, rec).DeletedAt == nil {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}

	// Unauthenticated calls are refused.
	if rec := e.do(httptest.NewRequest(http.MethodPost, "/api/files?name=x", strings.NewReader("x"))); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous upload: %d", rec.Code)
	}
}

// Empty files (a .nojekyll placeholder, a blanked file) work over HTTP too.
func TestAPIEmptyFiles(t *testing.T) {
	e := newEnv(t)
	rec := e.api(http.MethodPost, "/api/files?name=.nojekyll", "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("empty raw upload: %d %s", rec.Code, rec.Body)
	}
	f := decodeFile(t, rec)
	if f.Size != 0 {
		t.Fatalf("empty raw upload = %+v", f)
	}
	body, ct := multipartBody(t, "empty.txt", "", map[string]string{"namespace": f.Namespace})
	req := httptest.NewRequest(http.MethodPost, "/api/files", body)
	req.Header.Set("Content-Type", ct)
	req.Header.Set("Authorization", "Bearer curl:"+secret)
	if rec := e.do(req); rec.Code != http.StatusCreated || decodeFile(t, rec).Size != 0 {
		t.Fatalf("empty multipart upload: %d %s", rec.Code, rec.Body)
	}
	g := e.uploadFor(t, "page.html", "<p>v1</p>", "")
	if rec := e.api(http.MethodPut, "/api/files/"+g.ID+"/content", ""); rec.Code != 200 || decodeFile(t, rec).Version != 2 || decodeFile(t, rec).Size != 0 {
		t.Fatalf("blank replace: %d %s", rec.Code, rec.Body)
	}
	for _, target := range []string{"/" + f.Namespace + "/.nojekyll", "/api/files/" + g.ID + "/content"} {
		if rec := e.api(http.MethodGet, target, ""); rec.Code != 200 || rec.Body.Len() != 0 {
			t.Fatalf("GET %s: %d %q", target, rec.Code, rec.Body)
		}
	}
}

func TestAPIMultipartFieldsAfterFile(t *testing.T) {
	e := newEnv(t)
	// curl -F file=@x -F password=pw sends the password after the file part.
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, _ := w.CreateFormFile("file", "late.txt")
	_, _ = io.WriteString(part, "late fields")
	_ = w.WriteField("password", "pw")
	_ = w.WriteField("name", "renamed.txt")
	_ = w.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/files", &buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("Authorization", "Bearer curl:"+secret)
	rec := e.do(req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	f := decodeFile(t, rec)
	if !f.HasPassword || f.Name != "renamed.txt" || f.Size != 11 {
		t.Fatalf("fields after the file part were ignored: %+v", f)
	}
}

func TestAPIRejectsOversizeUpload(t *testing.T) {
	e := newEnv(t)
	req := httptest.NewRequest(http.MethodPost, "/api/files?name=big.bin", strings.NewReader(strings.Repeat("x", 1<<20+10)))
	req.Header.Set("Authorization", "Bearer curl:"+secret)
	if rec := e.do(req); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize: %d %s", rec.Code, rec.Body)
	}
}

// link makes a single-use upload URL path, as create_upload_url does.
func (e *env) link(t *testing.T, in files.UploadLinkInput) string {
	t.Helper()
	in.ExpiresAt = time.Now().Add(time.Hour)
	link, err := e.files.CreateUploadLink(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return "/upload/" + e.auth.SignUpload(link.ID, time.Hour)
}

func TestSignedUploadURL(t *testing.T) {
	e := newEnv(t)
	path := e.link(t, files.UploadLinkInput{Name: "video.mp4", Client: "agent", Password: "pw"})
	rec := e.do(httptest.NewRequest(http.MethodPut, path, strings.NewReader("fake mp4 bytes")))
	if rec.Code != http.StatusCreated {
		t.Fatalf("signed upload: %d %s", rec.Code, rec.Body)
	}
	f := decodeFile(t, rec)
	if f.Name != "video.mp4" || f.ContentType != "video/mp4" || !f.HasPassword {
		t.Fatalf("file = %+v", f)
	}
	// One-off: the link stops working once used.
	if rec := e.do(httptest.NewRequest(http.MethodPut, path, strings.NewReader("again"))); rec.Code != http.StatusGone || !strings.Contains(rec.Body.String(), "?status") {
		t.Fatalf("reused link: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(httptest.NewRequest(http.MethodGet, path+"?status", nil)); rec.Code != http.StatusOK ||
		rec.Header().Get("Cache-Control") != "private, no-store, no-transform" || !strings.Contains(rec.Body.String(), f.SHA256) {
		t.Fatalf("completed status: %d %s %s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body)
	}
	// Replace link; multipart works too.
	path = e.link(t, files.UploadLinkInput{FileID: f.ID})
	body, ct := multipartBody(t, "ignored.mp4", "v2 bytes", nil)
	req := httptest.NewRequest(http.MethodPost, path, body)
	req.Header.Set("Content-Type", ct)
	if rec := e.do(req); rec.Code != 200 || decodeFile(t, rec).Version != 2 {
		t.Fatalf("signed replace: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(httptest.NewRequest(http.MethodPut, "/upload/garbage", strings.NewReader("x"))); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", rec.Code)
	}
}

func TestFileMissIsNotCacheableBeforeUpload(t *testing.T) {
	e := newEnv(t)
	link, err := e.files.CreateUploadLink(t.Context(), files.UploadLinkInput{
		Name: "index.html", ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	path := "/" + link.Namespace + "/"
	for _, target := range []string{path, path + "index.html"} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			rec := e.do(httptest.NewRequest(method, target, nil))
			if rec.Code != http.StatusNotFound || rec.Header().Get("Cache-Control") != "no-store, no-transform" {
				t.Errorf("%s %s: got %d, Cache-Control %q", method, target, rec.Code, rec.Header().Get("Cache-Control"))
			}
		}
	}
	uploadPath := "/upload/" + e.auth.SignUpload(link.ID, time.Hour)
	if rec := e.do(httptest.NewRequest(http.MethodPut, uploadPath, strings.NewReader("<h1>Ready</h1>"))); rec.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(httptest.NewRequest(http.MethodGet, path, nil)); rec.Code != http.StatusOK ||
		!strings.HasPrefix(rec.Header().Get("Cache-Control"), "public,") {
		t.Fatalf("published index: %d %v", rec.Code, rec.Header())
	}
}

func TestSignedUploadURLWithoutName(t *testing.T) {
	e := newEnv(t)
	path := e.link(t, files.UploadLinkInput{})
	// Access settings belong to the link, not the request.
	body, ct := multipartBody(t, "photo.png", "\x89PNG fake", map[string]string{"password": "pw"})
	req := httptest.NewRequest(http.MethodPost, path, body)
	req.Header.Set("Content-Type", ct)
	if rec := e.do(req); rec.Code != http.StatusBadRequest {
		t.Fatalf("password in request: %d %s", rec.Code, rec.Body)
	}
	body, ct = multipartBody(t, "photo.png", "\x89PNG fake", nil)
	req = httptest.NewRequest(http.MethodPost, path, body)
	req.Header.Set("Content-Type", ct)
	rec := e.do(req)
	if rec.Code != http.StatusCreated || decodeFile(t, rec).Name != "photo.png" {
		t.Fatalf("multipart name: %d %s", rec.Code, rec.Body)
	}
	path = e.link(t, files.UploadLinkInput{})
	if rec := e.do(httptest.NewRequest(http.MethodPut, path+"?name=a%20b.txt", strings.NewReader("x"))); rec.Code != http.StatusCreated || decodeFile(t, rec).Name != "a b.txt" {
		t.Fatalf("raw ?name=: %d %s", rec.Code, rec.Body)
	}
}

func TestSignedDownloadURL(t *testing.T) {
	e := newEnv(t)
	f := e.upload(t, "doc.txt", "one", "pw")
	_, _ = e.files.Replace(context.Background(), f.ID, files.ReplaceInput{Body: strings.NewReader("two"), Size: -1})
	token := e.auth.SignDownload(auth.DownloadGrant{FileID: f.ID, Version: 1}, time.Hour)
	rec := e.do(httptest.NewRequest(http.MethodGet, "/download/"+token, nil))
	if rec.Code != 200 || rec.Body.String() != "one" {
		t.Fatalf("signed download of v1 (password bypassed by signature): %d %q", rec.Code, rec.Body)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "private, no-store, no-transform" {
		t.Fatalf("signed download cache-control = %q", cc)
	}
	_, _ = e.files.Delete(context.Background(), f.ID)
	if rec := e.do(httptest.NewRequest(http.MethodGet, "/download/"+token, nil)); rec.Code != 200 {
		t.Fatalf("signed download of deleted file should work for recovery: %d", rec.Code)
	}
}

func TestHealthAndHome(t *testing.T) {
	e := newEnv(t)
	rec := e.do(httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"storage":"ok"`) || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("healthz: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(httptest.NewRequest(http.MethodGet, "/", nil)); rec.Code != 200 {
		t.Fatalf("home: %d", rec.Code)
	}
}

// downStore is a blob store whose backend is unreachable. Its error names a
// private address and the bucket, as the S3 client's does.
type downStore struct{ *blob.Memory }

func (downStore) Ping(context.Context) error {
	return &url.Error{Op: "Head", URL: "http://100.64.0.7:3900/secret-bucket/", Err: &net.OpError{
		Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("100.64.0.7"), Port: 3900},
		Err: os.NewSyscallError("connect", syscall.ECONNREFUSED),
	}}
}

func TestHealthReportsDegradedStorage(t *testing.T) {
	svc, err := files.Open(context.Background(), files.Config{
		DatabaseURL: pgtest.New(t), Blobs: downStore{blob.NewMemory()}, BaseURL: "https://files.example.com",
		Retention: 30 * 24 * time.Hour, MaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	mux := http.NewServeMux()
	New(Config{Files: svc, Auth: auth.NewService(auth.Config{Secret: secret, BaseURL: "https://files.example.com"}), Version: "test"}).Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	// Still 200 so the container is not restarted, but the body must not claim "ok".
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, `"status":"degraded"`) || !strings.Contains(body, `"storage":"object store: connection refused"`) {
		t.Fatalf("healthz with storage down: %d %s", rec.Code, body)
	}
	// /healthz is public: it says which part is down, never where it lives.
	for _, leak := range []string{"100.64.0.7", "3900", "secret-bucket"} {
		if strings.Contains(body, leak) {
			t.Fatalf("healthz leaks %q: %s", leak, body)
		}
	}
}

func TestChunkedSignedUpload(t *testing.T) {
	e := newEnv(t)
	path := e.link(t, files.UploadLinkInput{})
	for i, chunk := range []string{"one-", "two-", "three"} {
		rec := e.do(httptest.NewRequest(http.MethodPut, fmt.Sprintf("%s?part=%d", path, i+1), strings.NewReader(chunk)))
		if rec.Code != http.StatusOK {
			t.Fatalf("part %d: %d %s", i+1, rec.Code, rec.Body)
		}
	}
	if rec := e.do(httptest.NewRequest(http.MethodPost, path+"?complete=4&name=movie.mp4", nil)); rec.Code != http.StatusBadRequest {
		t.Fatalf("complete with missing part: %d", rec.Code)
	}
	rec := e.do(httptest.NewRequest(http.MethodPost, path+"?complete=3&name=movie.mp4", nil))
	if rec.Code != http.StatusCreated {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body)
	}
	f := decodeFile(t, rec)
	if f.Name != "movie.mp4" || f.Size != 13 || f.ContentType != "video/mp4" {
		t.Fatalf("file = %+v", f)
	}
	if got := e.do(httptest.NewRequest(http.MethodGet, urlPath(f), nil)); got.Body.String() != "one-two-three" {
		t.Fatalf("content = %q", got.Body)
	}
	if rec := e.do(httptest.NewRequest(http.MethodPut, path+"?part=1", strings.NewReader("x"))); rec.Code != http.StatusGone {
		t.Fatalf("part after use: %d", rec.Code)
	}
	// Chunked replace.
	path = e.link(t, files.UploadLinkInput{FileID: f.ID})
	_ = e.do(httptest.NewRequest(http.MethodPut, path+"?part=1", strings.NewReader("v2")))
	if rec := e.do(httptest.NewRequest(http.MethodPost, path+"?complete=1", nil)); rec.Code != 200 || decodeFile(t, rec).Version != 2 {
		t.Fatalf("chunked replace: %d %s", rec.Code, rec.Body)
	}
}

type gatedBlobs struct {
	*blob.Memory
	gate       <-chan struct{}
	once       sync.Once
	onFirstGet func()
	// partsDeleted, if set, is closed when the first part is deleted, which
	// a completion does only after the link has recorded its file.
	partsDeleted chan struct{}
	deleteOnce   sync.Once
}

func (g *gatedBlobs) Delete(ctx context.Context, key string) error {
	err := g.Memory.Delete(ctx, key)
	if strings.HasPrefix(key, "uploads/") && g.partsDeleted != nil {
		g.deleteOnce.Do(func() { close(g.partsDeleted) })
	}
	return err
}

func (g *gatedBlobs) Get(ctx context.Context, key string) (blob.Object, error) {
	if strings.HasPrefix(key, "uploads/") {
		if g.onFirstGet != nil {
			g.once.Do(g.onFirstGet)
		}
		select {
		case <-g.gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return g.Memory.Get(ctx, key)
}

func TestChunkedSignedUploadPolls202UntilComplete(t *testing.T) {
	gate, partsDeleted := make(chan struct{}), make(chan struct{})
	svc, err := files.Open(context.Background(), files.Config{
		DatabaseURL: pgtest.New(t), Blobs: &gatedBlobs{Memory: blob.NewMemory(), gate: gate, partsDeleted: partsDeleted},
		BaseURL: "https://files.example.com", Retention: 30 * 24 * time.Hour, MaxBytes: 1 << 20,
		CompleteWait: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	a := auth.NewService(auth.Config{Secret: secret, BaseURL: "https://files.example.com"})
	mux := http.NewServeMux()
	New(Config{Files: svc, Auth: a, Version: "test"}).Register(mux)
	e := &env{files: svc, auth: a, handler: mux}

	path := e.link(t, files.UploadLinkInput{})
	for i, chunk := range []string{"slow-", "join"} {
		rec := e.do(httptest.NewRequest(http.MethodPut, fmt.Sprintf("%s?part=%d", path, i+1), strings.NewReader(chunk)))
		if rec.Code != http.StatusOK {
			t.Fatalf("part %d: %d %s", i+1, rec.Code, rec.Body)
		}
	}

	// First completion request exceeds CompleteWait while the background join is running.
	rec := e.do(httptest.NewRequest(http.MethodPost, path+"?complete=2&name=big.zip", nil))
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"status":"assembling"`) {
		t.Fatalf("poll 1: %d %s", rec.Code, rec.Body)
	}

	// Release the join and wait until it has finished: it records the file
	// on the link, then deletes the parts. The join runs in the background, so
	// the next poll must not depend on it finishing within CompleteWait.
	close(gate)
	select {
	case <-partsDeleted:
	case <-time.After(30 * time.Second):
		t.Fatal("background join did not finish")
	}
	// The next poll receives 201 Created with the assembled File.
	rec = e.do(httptest.NewRequest(http.MethodPost, path+"?complete=2&name=big.zip", nil))
	if rec.Code != http.StatusCreated {
		t.Fatalf("poll 2: %d %s", rec.Code, rec.Body)
	}
	f := decodeFile(t, rec)
	if f.Name != "big.zip" || f.Size != 9 {
		t.Fatalf("file = %+v", f)
	}

	// Retrying ?complete= after completion still returns 201 Created with the File,
	// even though the parts have already been deleted.
	rec = e.do(httptest.NewRequest(http.MethodPost, path+"?complete=2&name=big.zip", nil))
	if rec.Code != http.StatusCreated || decodeFile(t, rec).ID != f.ID {
		t.Fatalf("idempotent complete retry: %d %s", rec.Code, rec.Body)
	}

	// Single-request upload and part PUT still return 410 Gone once used.
	if rec := e.do(httptest.NewRequest(http.MethodPut, path, strings.NewReader("x"))); rec.Code != http.StatusGone {
		t.Fatalf("single upload after complete: %d", rec.Code)
	}

	// Execute the generated curl_chunked shell command end-to-end across a 202 -> 201 transition,
	// using a pending namespace created by a prior unused upload link.
	if _, err := exec.LookPath("curl"); err == nil {
		shellGate := make(chan struct{})
		srv := httptest.NewServer(mux)
		defer srv.Close()
		svc2, err := files.Open(context.Background(), files.Config{
			DatabaseURL: pgtest.New(t),
			Blobs: &gatedBlobs{
				Memory: blob.NewMemory(),
				gate:   shellGate,
				onFirstGet: func() {
					go func() {
						time.Sleep(150 * time.Millisecond)
						close(shellGate)
					}()
				},
			},
			BaseURL: srv.URL, Retention: 30 * 24 * time.Hour, MaxBytes: 1 << 20,
			CompleteWait: 30 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(svc2.Close)
		mux2 := http.NewServeMux()
		a2 := auth.NewService(auth.Config{Secret: secret, BaseURL: srv.URL})
		New(Config{Files: svc2, Auth: a2, Version: "test"}).Register(mux2)
		var completePolls atomic.Int32
		var uploadedParts atomic.Int32
		srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				uploadedParts.Add(1)
			}
			if r.Method == http.MethodPost && r.URL.Query().Get("complete") != "" {
				completePolls.Add(1)
			}
			mux2.ServeHTTP(w, r)
		})

		firstLink, err := svc2.CreateUploadLink(context.Background(), files.UploadLinkInput{Name: "first.bin", ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		secondLink, err := svc2.CreateUploadLink(context.Background(), files.UploadLinkInput{Namespace: firstLink.Namespace, Name: "second.bin", ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil || secondLink.Namespace != firstLink.Namespace {
			t.Fatalf("second link in pending namespace: %+v, %v", secondLink, err)
		}
		token := a2.SignUpload(secondLink.ID, time.Hour)
		samplePath := filepath.Join(t.TempDir(), "it's multi.bin")
		wantBody := bytes.Repeat([]byte("0123456789abcdef"), 600) // 9600 bytes -> 3 x 4KB parts
		if err := os.WriteFile(samplePath, wantBody, 0o600); err != nil {
			t.Fatal(err)
		}
		// Simulate a killed run with part 1 acknowledged before restarting.
		key := files.LinkPartKey(secondLink.ID)
		if _, err := svc2.PutPart(context.Background(), key, 1, bytes.NewReader(wantBody[:4096]), 4096); err != nil {
			t.Fatal(err)
		}
		cmdStr := strings.Replace(mcpserver.CurlChunked(srv.URL+"/upload/"+token, samplePath), "split -b 20m", "split -b 4k", 1)
		out, err := exec.Command("sh", "-c", cmdStr).CombinedOutput()
		if err != nil {
			t.Fatalf("curl_chunked sh failed: %v\n%s", err, out)
		}
		if uploadedParts.Load() != 2 {
			t.Fatalf("resume uploaded %d parts, want 2", uploadedParts.Load())
		}
		again, err := exec.Command("sh", "-c", cmdStr).CombinedOutput()
		var resumed uploadedFile
		if err != nil || json.Unmarshal(again, &resumed) != nil || resumed.ID == "" || resumed.Verify.ExpectedStatus != http.StatusOK {
			t.Fatalf("rerun after done: %v\n%s", err, again)
		}
		if uploadedParts.Load() != 2 {
			t.Fatal("done upload resent parts")
		}
		if completePolls.Load() < 2 {
			t.Fatalf("completePolls = %d, want >= 2 (202 then 201)", completePolls.Load())
		}
		var uploaded files.File
		if err := json.Unmarshal(out, &uploaded); err != nil || uploaded.Namespace != firstLink.Namespace || uploaded.Size != int64(len(wantBody)) {
			t.Fatalf("curl_chunked output = %s, err = %v", out, err)
		}
		resp, err := http.Get(uploaded.URL)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET uploaded.URL: %v, %v", resp, err)
		}
		gotBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !bytes.Equal(gotBody, wantBody) {
			t.Fatalf("downloaded body len=%d, want %d", len(gotBody), len(wantBody))
		}
	}
}

type canceledReader struct{ cancel context.CancelFunc }

func (c canceledReader) Read([]byte) (int, error) {
	c.cancel()
	return 0, context.Canceled
}

func TestClientCanceledUploadReturns499(t *testing.T) {
	e := newEnv(t)
	path := e.link(t, files.UploadLinkInput{Name: "aborted.bin"})
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodPut, path, canceledReader{cancel: cancel}).WithContext(ctx)
	if rec := e.do(req); rec.Code != StatusClientClosedRequest {
		t.Fatalf("canceled raw upload: %d %s, want 499", rec.Code, rec.Body)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	req2 := httptest.NewRequest(http.MethodPost, "/api/files", canceledReader{cancel: cancel2}).WithContext(ctx2)
	req2.Header.Set("Content-Type", "multipart/form-data; boundary=abc")
	req2.Header.Set("Authorization", "Bearer curl:"+secret)
	if rec := e.do(req2); rec.Code != StatusClientClosedRequest {
		t.Fatalf("canceled multipart upload: %d %s, want 499", rec.Code, rec.Body)
	}
}

// Exercise the actual generated script and real curl processes, including a
// killed process group, rather than pre-populating the first part.
func TestCurlChunkedKilledRunResumesAfterPurge(t *testing.T) {
	ctx := context.Background()
	var clock atomic.Int64
	clock.Store(time.Now().Unix())
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	mem := blob.NewMemory()
	mem.Now = now
	srv := httptest.NewUnstartedServer(nil)
	svc, err := files.Open(ctx, files.Config{
		DatabaseURL: pgtest.New(t), Blobs: mem, Now: now,
		Retention: 30 * 24 * time.Hour, MaxBytes: 60 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	a := auth.NewService(auth.Config{Secret: secret})
	mux := http.NewServeMux()
	New(Config{Files: svc, Auth: a}).Register(mux)
	second := make(chan struct{})
	release := make(chan struct{})
	var puts atomic.Int32
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			if puts.Add(1) == 2 {
				close(second)
				<-release
				return // interrupted request never reaches part storage
			}
		}
		mux.ServeHTTP(w, r)
	})
	srv.Start()
	defer srv.Close()
	link, err := svc.CreateUploadLink(ctx, files.UploadLinkInput{Name: "resume.bin", ExpiresAt: now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "resume.bin")
	body := bytes.Repeat([]byte("0123456789abcdef"), 3<<20) // 48 MiB, three real 20 MiB chunks
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	script := mcpserver.CurlChunked(srv.URL+"/upload/"+a.SignUpload(link.ID, time.Hour), path)
	cmd := exec.Command("sh", "-c", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-second:
	case <-time.After(30 * time.Second):
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		cmd.Wait()
		close(release)
		t.Fatal("second part did not start")
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	close(release)
	clock.Add(int64((61 * time.Minute) / time.Second))
	if _, err := svc.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	status, err := svc.UploadLinkStatus(ctx, link.ID)
	if err != nil || len(status.Parts) != 1 || status.Parts[0].N != 1 {
		t.Fatalf("interrupted: %+v %v", status, err)
	}
	before := puts.Load()
	out, err := exec.Command("sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("resume: %v %s", err, out)
	}
	if puts.Load()-before != 2 {
		t.Fatalf("rerun sent %d parts, want 2", puts.Load()-before)
	}
	var f files.File
	if err := json.Unmarshal(out, &f); err != nil {
		t.Fatal(err)
	}
	obj, _, err := svc.Open(ctx, f.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(obj)
	obj.Close()
	if err != nil {
		t.Fatal(err)
	}
	wantHash, gotHash := sha256.Sum256(body), sha256.Sum256(got)
	if wantHash != gotHash {
		t.Fatal("SHA-256 mismatch")
	}
	t.Logf("killed at part 2; purge at +61m retained part 1; rerun sent only parts 2 and 3; SHA-256=%x", gotHash)
}

func TestChunkedPartsOverTheCapGet413(t *testing.T) {
	e := newEnv(t) // MaxBytes 1 MiB
	path := e.link(t, files.UploadLinkInput{})
	put := func(n, size int) *httptest.ResponseRecorder {
		return e.do(httptest.NewRequest(http.MethodPut, fmt.Sprintf("%s?part=%d", path, n), strings.NewReader(strings.Repeat("x", size))))
	}
	if rec := put(1, 700<<10); rec.Code != http.StatusOK {
		t.Fatalf("part 1: %d %s", rec.Code, rec.Body)
	}
	rec := put(2, 400<<10)
	if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "per-file cap of 1 MiB") {
		t.Fatalf("part 2 over the cap: %d %s", rec.Code, rec.Body)
	}
	if rec := put(2, 300<<10); rec.Code != http.StatusOK {
		t.Fatalf("part 2 under the cap: %d %s", rec.Code, rec.Body)
	}
	rec = e.do(httptest.NewRequest(http.MethodPost, path+"?complete=2&name=big.bin", nil))
	if rec.Code != http.StatusCreated || decodeFile(t, rec).Size != 1000<<10 {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body)
	}
}

// curl -F labels the part application/octet-stream; a type set on the link
// wins, for the single-request and the chunked commands alike.
func TestUploadLinkContentTypeOverHTTP(t *testing.T) {
	e := newEnv(t)
	const typ = "application/vnd.example+json"
	stored := func(rec *httptest.ResponseRecorder) string {
		t.Helper()
		f := decodeFile(t, rec)
		v, err := e.files.Versions(context.Background(), f.ID)
		if err != nil {
			t.Fatal(err)
		}
		return v[0].ContentType
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, _ := mw.CreateFormFile("file", "data.bin")
	_, _ = part.Write([]byte(`{"a":1}`))
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, e.link(t, files.UploadLinkInput{ContentType: typ}), &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if rec := e.do(req); rec.Code != http.StatusCreated || stored(rec) != typ {
		t.Fatalf("curl: %d %s", rec.Code, rec.Body)
	}

	path := e.link(t, files.UploadLinkInput{ContentType: typ})
	if rec := e.do(httptest.NewRequest(http.MethodPut, path+"?part=1", strings.NewReader(`{"b":2}`))); rec.Code != http.StatusOK {
		t.Fatalf("part: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(httptest.NewRequest(http.MethodPost, path+"?complete=1&name=big.bin", nil)); rec.Code != http.StatusCreated || stored(rec) != typ {
		t.Fatalf("curl_chunked: %d %s", rec.Code, rec.Body)
	}
}

type uploadedFile struct {
	files.File
	Verify files.Verify `json:"verify"`
}

// The file JSON an upload link returns carries a ready anonymous check: the
// status a visitor without access gets, and a curl that prints it.
func TestSignedUploadReturnsVerify(t *testing.T) {
	e := newEmailEnv(t)
	decode := func(rec *httptest.ResponseRecorder) uploadedFile {
		t.Helper()
		var u uploadedFile
		if err := json.Unmarshal(rec.Body.Bytes(), &u); err != nil {
			t.Fatalf("decode %s: %v", rec.Body, err)
		}
		return u
	}
	cases := []struct {
		name   string
		link   files.UploadLinkInput
		status int
	}{
		{"public", files.UploadLinkInput{Name: "open.txt"}, 200},
		{"password", files.UploadLinkInput{Name: "pw.txt", Password: "pw"}, 401},
		{"emails", files.UploadLinkInput{Name: "team.txt", AllowedEmails: []string{"@example.com"}}, 401},
	}
	for _, c := range cases {
		rec := e.do(httptest.NewRequest(http.MethodPut, e.link(t, c.link), strings.NewReader("hello")))
		u := decode(rec)
		if rec.Code != http.StatusCreated || u.Verify.ExpectedStatus != c.status || !strings.Contains(u.Verify.Command, "'"+u.URL+"'") {
			t.Fatalf("%s: %d %s", c.name, rec.Code, rec.Body)
		}
		if got := e.do(httptest.NewRequest(http.MethodGet, urlPath(u.File), nil)).Code; got != c.status {
			t.Fatalf("%s: anonymous GET %d, verify says %d", c.name, got, c.status)
		}
	}
	// A finished link's status carries it, for an agent resuming after the upload.
	statusPath := e.link(t, files.UploadLinkInput{Name: "done.txt", Password: "pw"})
	e.do(httptest.NewRequest(http.MethodPut, statusPath, strings.NewReader("hello")))
	var st files.UploadStatus
	if rec := e.do(httptest.NewRequest(http.MethodGet, statusPath+"?status", nil)); json.Unmarshal(rec.Body.Bytes(), &st) != nil ||
		st.State != "done" || st.Verify == nil || st.Verify.ExpectedStatus != 401 || !strings.Contains(st.Verify.Command, "'"+st.File.URL+"'") {
		t.Fatalf("done status: %s", rec.Body)
	}
	// Chunked completion carries it too.
	path := e.link(t, files.UploadLinkInput{Name: "parts.bin"})
	if rec := e.do(httptest.NewRequest(http.MethodPut, path+"?part=1", strings.NewReader("abc"))); rec.Code != http.StatusOK {
		t.Fatalf("part: %d %s", rec.Code, rec.Body)
	}
	rec := e.do(httptest.NewRequest(http.MethodPost, path+"?complete=1", nil))
	if u := decode(rec); rec.Code != http.StatusCreated || u.Verify.ExpectedStatus != 200 || !strings.Contains(u.Verify.Command, "sha256sum") {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body)
	}
	// So does a retry of a completed chunked upload.
	rec = e.do(httptest.NewRequest(http.MethodPost, path+"?complete=1", nil))
	if u := decode(rec); rec.Code != http.StatusCreated || u.Verify.ExpectedStatus != 200 {
		t.Fatalf("complete retry: %d %s", rec.Code, rec.Body)
	}
}

// The command runs as is and prints what it promises.
func TestVerifyCommandRuns(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	srv := httptest.NewServer(nil)
	defer srv.Close()
	svc, err := files.Open(context.Background(), files.Config{
		DatabaseURL: pgtest.New(t), Blobs: blob.NewMemory(), BaseURL: srv.URL, Retention: time.Hour, MaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	a := auth.NewService(auth.Config{Secret: secret, BaseURL: srv.URL})
	mux := http.NewServeMux()
	New(Config{Files: svc, Auth: a, Version: "test"}).Register(mux)
	srv.Config.Handler = NoTransform(mux)

	run := func(name, password string) (uploadedFile, string) {
		link, err := svc.CreateUploadLink(context.Background(), files.UploadLinkInput{Name: name, Password: password, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.Post(srv.URL+"/upload/"+a.SignUpload(link.ID, time.Hour), "text/plain", strings.NewReader("hello verify"))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var u uploadedFile
		if err := json.NewDecoder(resp.Body).Decode(&u); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("sh", "-c", u.Verify.Command).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", u.Verify.Command, err, out)
		}
		return u, string(out)
	}
	u, out := run("it's public.txt", "")
	if !strings.Contains(out, "200 text/plain") || !strings.Contains(out, u.SHA256) {
		t.Fatalf("public verify printed %q, want 200, type and %s", out, u.SHA256)
	}
	u, out = run("locked.txt", "pw")
	if !strings.Contains(out, "401 text/html") || strings.Contains(out, u.SHA256) {
		t.Fatalf("restricted verify printed %q", out)
	}
}
