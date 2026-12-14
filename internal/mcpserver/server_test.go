package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/zachlatta/file-share/internal/auth"
	"github.com/zachlatta/file-share/internal/blob"
	"github.com/zachlatta/file-share/internal/fetch"
	"github.com/zachlatta/file-share/internal/files"
	"github.com/zachlatta/file-share/internal/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

const testSecret = "mcp-test-secret-0123456789-abcdef"

func connect(t *testing.T) *mcp.ClientSession {
	t.Helper()
	s, _ := connectWithService(t)
	return s
}

func connectWithService(t *testing.T) (*mcp.ClientSession, *files.Service) {
	t.Helper()
	svc, err := files.Open(context.Background(), files.Config{
		DatabaseURL: pgtest.New(t), Blobs: blob.NewMemory(), BaseURL: "https://files.example.com",
		Retention: 30 * 24 * time.Hour, MaxBytes: 1 << 20, EmailLogin: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	a := auth.NewService(auth.Config{Secret: testSecret, BaseURL: "https://files.example.com"})
	server := New(Config{Files: svc, Auth: a, Fetcher: fetch.New(fetch.Options{AllowPrivate: true}), Version: "test"})
	st, ct := mcp.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = server.Run(ctx, st) }()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "test"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session, svc
}

func call(t *testing.T, s *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return res
}

func text(res *mcp.CallToolResult) string {
	var out []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			out = append(out, tc.Text)
		}
	}
	return strings.Join(out, "\n")
}

func ok(t *testing.T, res *mcp.CallToolResult, into any) {
	t.Helper()
	if res.IsError {
		t.Fatalf("tool error: %s", text(res))
	}
	reflect.ValueOf(into).Elem().SetZero() // callers reuse targets
	data, _ := json.Marshal(res.StructuredContent)
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatalf("decode %s: %v", data, err)
	}
}

func TestCatalog(t *testing.T) {
	s := connect(t)
	tools, err := s.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
		if tool.Description == "" || tool.Annotations == nil {
			t.Errorf("%s lacks description or annotations", tool.Name)
		}
	}
	for _, want := range []string{"upload_file", "create_upload_url", "replace_file", "read_file", "create_download_url",
		"get_file", "list_files", "list_versions", "rollback_file", "rename_file", "delete_file", "restore_file",
		"purge_file", "set_password", "remove_password", "set_allowed_emails", "get_access_log", "get_request_log", "get_listening", "get_stats"} {
		if !slices.Contains(names, want) {
			t.Errorf("missing tool %s", want)
		}
	}
	if !strings.Contains(s.InitializeResult().Instructions, "30 days") {
		t.Errorf("instructions should state retention: %q", s.InitializeResult().Instructions)
	}
	for _, hint := range []string{"local_path", "max_upload_bytes", "sha256", "anonymous GET"} {
		if !strings.Contains(s.InitializeResult().Instructions, hint) {
			t.Errorf("instructions should explain %s", hint)
		}
	}
}

func TestUploadReadReplaceRollback(t *testing.T) {
	s := connect(t)
	var f files.File
	ok(t, call(t, s, "upload_file", map[string]any{"name": "notes.md", "content_text": "# v1"}), &f)
	if !strings.HasPrefix(f.URL, "https://files.example.com/") || f.Version != 1 {
		t.Fatalf("upload = %+v", f)
	}
	// Second file into the same namespace, base64.
	var g files.File
	ok(t, call(t, s, "upload_file", map[string]any{"name": "img/dot.png", "namespace": f.Namespace, "content_base64": base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\nfake"))}), &g)
	if g.Namespace != f.Namespace || g.ContentType != "image/png" {
		t.Fatalf("second upload = %+v", g)
	}
	// Exactly one content source.
	if res := call(t, s, "upload_file", map[string]any{"name": "x.txt"}); !res.IsError {
		t.Fatal("upload without content accepted")
	}
	if res := call(t, s, "upload_file", map[string]any{"name": "x.txt", "content_text": "a", "content_base64": "YQ=="}); !res.IsError {
		t.Fatal("upload with two sources accepted")
	}

	ok(t, call(t, s, "replace_file", map[string]any{"file": f.URL, "content_text": "# v2"}), &f)
	if f.Version != 2 {
		t.Fatalf("replace = %+v", f)
	}
	var read readOutput
	ok(t, call(t, s, "read_file", map[string]any{"file": f.ID, "version": 1}), &read)
	if read.Text != "# v1" || read.Version != 1 {
		t.Fatalf("read v1 = %+v", read)
	}
	ok(t, call(t, s, "rollback_file", map[string]any{"file": f.ID, "version": 1}), &f)
	ok(t, call(t, s, "read_file", map[string]any{"file": f.URL}), &read)
	if f.Version != 3 || read.Text != "# v1" {
		t.Fatalf("after rollback: %+v %+v", f, read)
	}
	var versions versionsOutput
	ok(t, call(t, s, "list_versions", map[string]any{"file": f.ID}), &versions)
	if len(versions.Versions) != 3 {
		t.Fatalf("versions = %+v", versions)
	}
	// Binary reads return base64; images also as image content.
	res := call(t, s, "read_file", map[string]any{"file": g.ID})
	ok(t, res, &read)
	if read.Base64 == "" || read.Text != "" {
		t.Fatalf("binary read = %+v", read)
	}
	hasImage := false
	for _, c := range res.Content {
		if _, isImage := c.(*mcp.ImageContent); isImage {
			hasImage = true
		}
	}
	if !hasImage {
		t.Fatal("image read lacks image content")
	}
}

// An explicit empty content_text or content_base64 is a source: it makes an
// empty file (such as a .nojekyll placeholder) or blanks an existing one.
func TestEmptyContent(t *testing.T) {
	s := connect(t)
	var f files.File
	ok(t, call(t, s, "upload_file", map[string]any{"name": ".nojekyll", "content_text": ""}), &f)
	if f.Size != 0 || f.Version != 1 || f.SHA256 != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("empty text upload = %+v", f)
	}
	var g files.File
	ok(t, call(t, s, "upload_file", map[string]any{"name": "empty.bin", "namespace": f.Namespace, "content_base64": ""}), &g)
	if g.Size != 0 || g.Namespace != f.Namespace {
		t.Fatalf("empty base64 upload = %+v", g)
	}
	var read readOutput
	ok(t, call(t, s, "read_file", map[string]any{"file": f.ID}), &read)
	if read.Text != "" || read.Base64 != "" || read.Size != 0 {
		t.Fatalf("read empty = %+v", read)
	}

	var h files.File
	ok(t, call(t, s, "upload_file", map[string]any{"name": "notes.md", "content_text": "# v1"}), &h)
	ok(t, call(t, s, "replace_file", map[string]any{"file": h.ID, "content_text": ""}), &h)
	if h.Version != 2 || h.Size != 0 {
		t.Fatalf("blank replace = %+v", h)
	}
	ok(t, call(t, s, "read_file", map[string]any{"file": h.ID, "version": 1}), &read)
	if read.Text != "# v1" {
		t.Fatalf("old version after blanking = %+v", read)
	}
	ok(t, call(t, s, "replace_file", map[string]any{"file": h.ID, "content_base64": ""}), &h)
	if h.Version != 3 || h.Size != 0 {
		t.Fatalf("blank base64 replace = %+v", h)
	}

	// Empty still counts toward "exactly one"; null and omitted do not.
	for _, args := range []map[string]any{
		{"name": "x.txt", "content_text": "", "content_base64": ""},
		{"name": "x.txt", "content_text": "", "source_url": "https://example.com/x.txt"},
		{"name": "x.txt", "content_text": nil},
	} {
		if res := call(t, s, "upload_file", args); !res.IsError || !strings.Contains(text(res), "exactly one") {
			t.Errorf("upload %v: %s", args, text(res))
		}
	}
	if res := call(t, s, "replace_file", map[string]any{"file": h.ID}); !res.IsError || !strings.Contains(text(res), "exactly one") {
		t.Errorf("replace without content: %s", text(res))
	}
}

func TestDeleteRestorePurgeAndPasswords(t *testing.T) {
	s := connect(t)
	var f files.File
	ok(t, call(t, s, "upload_file", map[string]any{"name": "a.txt", "content_text": "a", "password": "pw1"}), &f)
	if !f.HasPassword {
		t.Fatal("password not set on upload")
	}
	ok(t, call(t, s, "remove_password", map[string]any{"file": f.ID}), &f)
	if f.HasPassword {
		t.Fatal("password not removed")
	}
	ok(t, call(t, s, "set_password", map[string]any{"file": f.ID, "password": "pw2"}), &f)
	if !f.HasPassword {
		t.Fatal("password not set")
	}
	ok(t, call(t, s, "delete_file", map[string]any{"file": f.URL}), &f)
	if f.DeletedAt == nil || f.PurgeAt == nil {
		t.Fatalf("delete = %+v", f)
	}
	var list listOutput
	ok(t, call(t, s, "list_files", map[string]any{"deleted": true}), &list)
	if len(list.Files) != 1 {
		t.Fatalf("trash = %+v", list)
	}
	ok(t, call(t, s, "restore_file", map[string]any{"file": f.ID}), &f)
	if f.DeletedAt != nil {
		t.Fatal("not restored")
	}
	ok(t, call(t, s, "rename_file", map[string]any{"file": f.ID, "new_name": "b.txt"}), &f)
	if f.Name != "b.txt" {
		t.Fatal("not renamed")
	}
	if res := call(t, s, "purge_file", map[string]any{"file": f.ID}); !res.IsError {
		t.Fatal("purge without confirm accepted")
	}
	var done okOutput
	ok(t, call(t, s, "purge_file", map[string]any{"file": f.ID, "confirm": true}), &done)
	if res := call(t, s, "get_file", map[string]any{"file": f.ID}); !res.IsError {
		t.Fatal("purged file still exists")
	}
}

func TestSignedURLsAndSourceURL(t *testing.T) {
	s := connect(t)
	var metadata map[string]any
	ok(t, call(t, s, "create_upload_url", map[string]any{"name": "example.txt"}), &metadata)
	if metadata["max_upload_bytes"] != float64(1<<20) || metadata["max_single_request_bytes"] != float64(20<<20) {
		t.Fatal("upload grant should expose distinct upload and single-request limits in bytes")
	}
	var up uploadURLOutput
	ok(t, call(t, s, "create_upload_url", map[string]any{"name": "big.mov", "password": "pw", "allowed_emails": []string{"@hackclub.com"}}), &up)
	if !strings.HasPrefix(up.UploadURL, "https://files.example.com/upload/") || !strings.Contains(up.Curl, "curl -sS --fail-with-body -F 'file=@") ||
		!strings.Contains(up.CurlChunked, "?part=") || !strings.Contains(up.CurlChunked, "complete=") || up.MaxSingleRequestMB != 20 ||
		!strings.Contains(up.CurlChunked, "split -b 20m") || !strings.Contains(up.CurlChunked, "--retry 5 --retry-all-errors --retry-delay 2") ||
		!strings.Contains(up.CurlChunked, `[ "$c" = 202 ]`) ||
		!up.SingleUse || up.URL != "https://files.example.com/"+up.Namespace+"/big.mov" {
		t.Fatalf("upload url = %+v", up)
	}
	if !strings.Contains(up.Curl, "-F 'file=@./LOCAL_FILE' ") || !strings.HasPrefix(up.CurlChunked, "f=./LOCAL_FILE; ") {
		t.Fatalf("without local_path the commands need a placeholder: %+v", up)
	}
	ok(t, call(t, s, "create_upload_url", map[string]any{"local_path": "/tmp/it's here/big.mov"}), &up)
	if !strings.Contains(up.Curl, `-F 'file=@/tmp/it'\''s here/big.mov'`) || !strings.Contains(up.CurlChunked, `f='/tmp/it'\''s here/big.mov';`) ||
		strings.Contains(up.Curl+up.CurlChunked, "LOCAL_FILE") {
		t.Fatalf("local_path not filled in, shell-quoted: %+v", up)
	}
	if res := call(t, s, "create_upload_url", map[string]any{"name": "x.txt", "allowed_emails": []string{"nope"}}); !res.IsError {
		t.Fatal("bad allowed_emails accepted")
	}
	ok(t, call(t, s, "create_upload_url", map[string]any{}), &up)
	if up.URL != "" || up.Namespace == "" {
		t.Fatalf("nameless upload url = %+v", up)
	}
	if up.Verify.ExpectedStatus != 200 || up.Verify.Command != "" {
		t.Fatalf("nameless grant verify = %+v", up.Verify)
	}
	var f files.File
	ok(t, call(t, s, "upload_file", map[string]any{"name": "a.txt", "content_text": "a"}), &f)
	var down downloadURLOutput
	ok(t, call(t, s, "create_download_url", map[string]any{"file": f.ID}), &down)
	if !strings.HasPrefix(down.DownloadURL, "https://files.example.com/download/") {
		t.Fatalf("download url = %+v", down)
	}

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("from the web")) }))
	defer origin.Close()
	var g files.File
	ok(t, call(t, s, "upload_file", map[string]any{"source_url": origin.URL + "/page.txt"}), &g)
	var read readOutput
	ok(t, call(t, s, "read_file", map[string]any{"file": g.ID}), &read)
	if g.Name != "page.txt" || read.Text != "from the web" {
		t.Fatalf("source url upload: %+v %+v", g, read)
	}
	var st statsOutput
	ok(t, call(t, s, "get_stats", nil), &st)
	if st.Files != 2 || st.RetentionDays != 30 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestAllowedEmails(t *testing.T) {
	s := connect(t)
	var f files.File
	ok(t, call(t, s, "upload_file", map[string]any{"name": "plan.txt", "content_text": "x", "allowed_emails": []string{"Zach@HackClub.com"}}), &f)
	if !slices.Equal(f.AllowedEmails, []string{"zach@hackclub.com"}) {
		t.Fatalf("upload allowed_emails = %q", f.AllowedEmails)
	}
	ok(t, call(t, s, "set_allowed_emails", map[string]any{"file": f.URL, "emails": []string{"@hackclub.com", "friend@gmail.com"}}), &f)
	if !slices.Equal(f.AllowedEmails, []string{"@hackclub.com", "friend@gmail.com"}) {
		t.Fatalf("set_allowed_emails = %q", f.AllowedEmails)
	}
	ok(t, call(t, s, "set_allowed_emails", map[string]any{"file": f.ID, "emails": []string{}}), &f)
	if len(f.AllowedEmails) != 0 {
		t.Fatalf("clear = %q", f.AllowedEmails)
	}
	if res := call(t, s, "set_allowed_emails", map[string]any{"file": f.ID, "emails": []string{"nope"}}); !res.IsError {
		t.Fatal("invalid email accepted")
	}
}

func TestAllowedEmailsStringOrArray(t *testing.T) {
	s, svc := connectWithService(t)
	var f files.File
	ok(t, call(t, s, "upload_file", map[string]any{
		"name": "str-emails.txt", "content_text": "hello", "allowed_emails": "a@example.com, b@example.com",
	}), &f)
	if !slices.Equal(f.AllowedEmails, []string{"a@example.com", "b@example.com"}) {
		t.Fatalf("upload_file string allowed_emails = %q, want [a@example.com b@example.com]", f.AllowedEmails)
	}

	ok(t, call(t, s, "set_allowed_emails", map[string]any{
		"file": f.ID, "emails": "b@example.com, a@example.com",
	}), &f)
	if !slices.Equal(f.AllowedEmails, []string{"a@example.com", "b@example.com"}) {
		t.Fatalf("set_allowed_emails string = %q, want [a@example.com b@example.com]", f.AllowedEmails)
	}

	ok(t, call(t, s, "set_allowed_emails", map[string]any{
		"file": f.ID, "emails": "c@example.com   d@example.com",
	}), &f)
	if !slices.Equal(f.AllowedEmails, []string{"c@example.com", "d@example.com"}) {
		t.Fatalf("set_allowed_emails space-separated = %q, want [c@example.com d@example.com]", f.AllowedEmails)
	}

	ok(t, call(t, s, "set_allowed_emails", map[string]any{
		"file": f.ID, "emails": "",
	}), &f)
	if len(f.AllowedEmails) != 0 {
		t.Fatalf("set_allowed_emails empty string = %q, want empty", f.AllowedEmails)
	}

	var up uploadURLOutput
	ok(t, call(t, s, "create_upload_url", map[string]any{
		"name": "grant.txt", "allowed_emails": "a@example.com, b@example.com",
	}), &up)
	if up.Verify.ExpectedStatus != 401 {
		t.Fatalf("create_upload_url verify expected_status = %d, want 401", up.Verify.ExpectedStatus)
	}
	tok := strings.TrimPrefix(up.UploadURL, "https://files.example.com/upload/")
	linkID, err := auth.NewService(auth.Config{Secret: testSecret, BaseURL: "https://files.example.com"}).VerifyUpload(tok)
	if err != nil {
		t.Fatalf("VerifyUpload: %v", err)
	}
	uploaded, err := svc.UploadWithLink(t.Context(), linkID, files.LinkUpload{
		Body: strings.NewReader("granted"), Size: 7,
	})
	if err != nil {
		t.Fatalf("UploadWithLink: %v", err)
	}
	if !slices.Equal(uploaded.AllowedEmails, []string{"a@example.com", "b@example.com"}) {
		t.Fatalf("create_upload_url allowed_emails = %q, want [a@example.com b@example.com]", uploaded.AllowedEmails)
	}
}

func TestAccessLogTool(t *testing.T) {
	s, svc := connectWithService(t)
	var f files.File
	ok(t, call(t, s, "upload_file", map[string]any{"name": "plan.txt", "content_text": "x", "password": "pw-123"}), &f)
	_ = svc.RecordAccess(t.Context(), files.AccessEvent{FileID: f.ID, Name: f.Name, Event: "view", Via: "password_query", IP: "203.0.113.9", UserAgent: "curl/8"})
	_ = svc.RecordAccess(t.Context(), files.AccessEvent{Event: "denied", IP: "198.51.100.1"})
	var out struct {
		Events []files.AccessEvent `json:"events"`
	}
	ok(t, call(t, s, "get_access_log", map[string]any{"file": f.URL}), &out)
	if len(out.Events) != 1 || out.Events[0].IP != "203.0.113.9" || out.Events[0].UserAgent != "curl/8" {
		t.Fatalf("by file: %+v", out.Events)
	}
	ok(t, call(t, s, "purge_file", map[string]any{"file": f.ID, "confirm": true}), &struct{}{})
	ok(t, call(t, s, "get_access_log", map[string]any{"file": f.ID}), &out)
	if len(out.Events) != 1 {
		t.Fatalf("purged file by ID: %+v", out.Events)
	}
	ok(t, call(t, s, "get_access_log", map[string]any{}), &out)
	if len(out.Events) != 2 {
		t.Fatalf("all: %+v", out.Events)
	}
}

func TestRequestLogAndListeningTools(t *testing.T) {
	s, svc := connectWithService(t)
	var f files.File
	ok(t, call(t, s, "upload_file", map[string]any{"name": "ep.mp3", "content_text": strings.Repeat("a", 100)}), &f)
	_ = svc.RecordRequest(t.Context(), files.FileRequest{FileID: f.ID, Namespace: f.Namespace, Name: f.Name, Method: "GET",
		Status: 206, RangeStart: 50, BytesSent: 50, Size: 100, IP: "203.0.113.9", UserAgent: "AppleCoreMedia/1.0"})
	var log struct {
		Requests []files.FileRequest `json:"requests"`
	}
	ok(t, call(t, s, "get_request_log", map[string]any{"file": f.URL}), &log)
	if len(log.Requests) != 1 || log.Requests[0].RangeStart != 50 {
		t.Fatalf("log: %+v", log.Requests)
	}
	ok(t, call(t, s, "get_request_log", map[string]any{"namespace": f.Namespace, "since": "2999-01-01T00:00:00Z"}), &log)
	if len(log.Requests) != 0 {
		t.Fatalf("since: %+v", log.Requests)
	}
	var out struct {
		Files []files.FileListening `json:"files"`
	}
	ok(t, call(t, s, "get_listening", map[string]any{"namespace": f.Namespace, "buckets": 4}), &out)
	if len(out.Files) != 1 || out.Files[0].Listeners != 1 || fmt.Sprint(out.Files[0].Coverage) != "[0 0 1 1]" {
		t.Fatalf("listening: %+v", out.Files)
	}
}

func TestReplaceWithExpectedVersion(t *testing.T) {
	s := connect(t)
	var f files.File
	ok(t, call(t, s, "upload_file", map[string]any{"name": "db.json", "content_text": "{}"}), &f)
	collision := call(t, s, "create_upload_url", map[string]any{"namespace": f.Namespace, "name": f.Name})
	if body := text(collision); !collision.IsError || !strings.Contains(body, "get_file") || !strings.Contains(body, "expected_version") {
		t.Fatalf("name collision should explain how to replace deliberately: %s", body)
	}
	collision = call(t, s, "upload_file", map[string]any{"namespace": f.Namespace, "name": f.Name, "content_text": "{}"})
	if body := text(collision); !collision.IsError || !strings.Contains(body, "replace_file") || !strings.Contains(body, "expected_version") {
		t.Fatalf("inline name collision should explain how to replace deliberately: %s", body)
	}
	ok(t, call(t, s, "replace_file", map[string]any{"file": f.ID, "content_text": `{"a":1}`, "expected_version": 1}), &f)
	res := call(t, s, "replace_file", map[string]any{"file": f.ID, "content_text": `{"b":1}`, "expected_version": 1})
	if !res.IsError || !strings.Contains(text(res), "version 2") {
		t.Fatalf("stale replace_file: %s", text(res))
	}
	res = call(t, s, "create_upload_url", map[string]any{"file": f.ID, "expected_version": 1})
	if !res.IsError || !strings.Contains(text(res), "version 2") {
		t.Fatalf("stale create_upload_url: %s", text(res))
	}
	var up uploadURLOutput
	ok(t, call(t, s, "create_upload_url", map[string]any{"file": f.ID, "expected_version": 2}), &up)
}

func TestExpiryTools(t *testing.T) {
	s, svc := connectWithService(t)
	tools, err := s.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"upload_file", "create_upload_url", "set_expiry"} {
		found := false
		for _, tool := range tools.Tools {
			if tool.Name == name {
				found = true
				schema, _ := json.Marshal(tool.InputSchema)
				if !strings.Contains(string(schema), "expires_at") || !strings.Contains(string(schema), "expires_in_days") {
					t.Errorf("%s lacks expiry schema: %s", name, schema)
				}
			}
		}
		if !found {
			t.Errorf("missing %s", name)
		}
	}
	var f map[string]any
	deadline := "2030-01-02T03:04:05Z"
	ok(t, call(t, s, "upload_file", map[string]any{"name": "expiry.txt", "content_text": "expiry", "expires_at": deadline}), &f)
	if f["expires_at"] != deadline {
		t.Fatalf("expiry = %v", f)
	}
	id := f["id"]
	ok(t, call(t, s, "get_file", map[string]any{"file": id}), &f)
	if f["expires_at"] != deadline {
		t.Fatalf("get expiry = %v", f)
	}
	ok(t, call(t, s, "set_expiry", map[string]any{"file": id, "expires_at": nil}), &f)
	if f["expires_at"] != nil {
		t.Fatalf("clear expiry = %v", f)
	}
	before := time.Now().Add(24 * time.Hour)
	ok(t, call(t, s, "set_expiry", map[string]any{"file": id, "expires_in_days": 1}), &f)
	at, err := time.Parse(time.RFC3339Nano, f["expires_at"].(string))
	if err != nil || at.Before(before) || at.After(time.Now().Add(24*time.Hour)) {
		t.Fatalf("relative expiry = %v, %v", f, err)
	}
	for _, args := range []map[string]any{{"expires_at": "bad"}, {"expires_in_days": 0}, {"expires_in_days": -1}, {"expires_at": deadline, "expires_in_days": 1}} {
		args["name"], args["content_text"] = "invalid.txt", "x"
		if !call(t, s, "upload_file", args).IsError {
			t.Fatalf("accepted %v", args)
		}
	}
	if !call(t, s, "set_expiry", map[string]any{"file": id, "expires_at": nil, "expires_in_days": 1}).IsError {
		t.Fatal("null and days accepted")
	}
	if !call(t, s, "set_expiry", map[string]any{"file": id}).IsError {
		t.Fatal("missing expiry accepted")
	}
	var link uploadURLOutput
	ok(t, call(t, s, "create_upload_url", map[string]any{"name": "linked.txt", "expires_in_days": 1}), &link)
	a := auth.NewService(auth.Config{Secret: testSecret, BaseURL: "https://files.example.com"})
	linkID, err := a.VerifyUpload(strings.TrimPrefix(link.UploadURL, "https://files.example.com/upload/"))
	if err != nil {
		t.Fatal(err)
	}
	linked, err := svc.UploadWithLink(t.Context(), linkID, files.LinkUpload{Body: strings.NewReader("linked"), Size: 6})
	if err != nil {
		t.Fatal(err)
	}
	if linked.ExpiresAt == nil || linked.ExpiresAt.Before(before) {
		t.Fatalf("link expiry not copied: %+v", linked)
	}
	var listed listOutput
	ok(t, call(t, s, "list_files", map[string]any{}), &listed)
	for _, file := range listed.Files {
		if file.ID == linked.ID && file.ExpiresAt == nil {
			t.Fatal("list omitted expiry")
		}
	}
	if !call(t, s, "create_upload_url", map[string]any{"file": id, "expires_at": deadline}).IsError {
		t.Fatal("replacement expiry accepted")
	}
}

// schemaProperty returns a tool's input schema property, or nil.
func schemaProperty(t *testing.T, s *mcp.ClientSession, tool, property string) map[string]any {
	t.Helper()
	tools, err := s.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range tools.Tools {
		if candidate.Name != tool {
			continue
		}
		data, _ := json.Marshal(candidate.InputSchema)
		var schema struct {
			Properties map[string]map[string]any `json:"properties"`
		}
		if err := json.Unmarshal(data, &schema); err != nil {
			t.Fatal(err)
		}
		return schema.Properties[property]
	}
	t.Fatalf("no tool %s", tool)
	return nil
}

// useGrant uploads through a create_upload_url grant, as its curl would.
func useGrant(t *testing.T, svc *files.Service, up uploadURLOutput, name, body string) files.File {
	t.Helper()
	a := auth.NewService(auth.Config{Secret: testSecret, BaseURL: "https://files.example.com"})
	linkID, err := a.VerifyUpload(strings.TrimPrefix(up.UploadURL, "https://files.example.com/upload/"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := svc.UploadWithLink(t.Context(), linkID, files.LinkUpload{Name: name, ContentType: "application/octet-stream", Body: strings.NewReader(body), Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestUploadURLContentType(t *testing.T) {
	s, svc := connectWithService(t)
	if p := schemaProperty(t, s, "create_upload_url", "content_type"); p == nil || !strings.Contains(fmt.Sprint(p["description"]), "MIME") {
		t.Fatalf("create_upload_url schema lacks content_type: %v", p)
	}
	stored := func(f files.File) string {
		t.Helper()
		v, err := svc.Versions(t.Context(), f.ID)
		if err != nil {
			t.Fatal(err)
		}
		return v[0].ContentType
	}
	var up uploadURLOutput
	ok(t, call(t, s, "create_upload_url", map[string]any{"name": "data.bin", "content_type": "application/geo+json"}), &up)
	f := useGrant(t, svc, up, "", `{"type":"FeatureCollection"}`)
	if stored(f) != "application/geo+json" {
		t.Fatalf("new file type %q", stored(f))
	}
	ok(t, call(t, s, "create_upload_url", map[string]any{"file": f.ID, "content_type": "text/plain; charset=utf-8"}), &up)
	if f = useGrant(t, svc, up, "", "plain now"); stored(f) != "text/plain; charset=utf-8" || f.Version != 2 {
		t.Fatalf("replacement type %q (v%d)", stored(f), f.Version)
	}
	ok(t, call(t, s, "create_upload_url", map[string]any{"name": "notes.md"}), &up)
	if f = useGrant(t, svc, up, "", "# hi"); stored(f) != "text/markdown; charset=utf-8" {
		t.Fatalf("detected type %q", stored(f))
	}
	if res := call(t, s, "create_upload_url", map[string]any{"name": "x.bin", "content_type": "not a type"}); !res.IsError || !strings.Contains(text(res), "content_type") {
		t.Fatalf("bad content_type: %s", text(res))
	}
}

// Every tool that takes file also takes the names agents guess for it, each
// described as an alias so the canonical name stays obvious.
func TestFileAliasesInSchemas(t *testing.T) {
	s := connect(t)
	tools, err := s.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	withFile := 0
	for _, tool := range tools.Tools {
		if schemaProperty(t, s, tool.Name, "file") == nil {
			continue
		}
		withFile++
		aliases := []string{"id", "url", "namespace", "name"}
		if tool.Name == "create_upload_url" {
			aliases = []string{"id", "url"} // its namespace and name are for a new file
		}
		for _, alias := range aliases {
			p := schemaProperty(t, s, tool.Name, alias)
			if p == nil || !strings.Contains(strings.ToLower(fmt.Sprint(p["description"])), "alias of file") {
				t.Errorf("%s.%s: %v", tool.Name, alias, p)
			}
		}
	}
	if withFile < 15 {
		t.Fatalf("only %d tools take file", withFile)
	}
	for tool, alias := range map[string]string{"list_files": "q", "upload_file": "filename", "create_upload_url": "filename"} {
		canonical := map[string]string{"q": "query", "filename": "name"}[alias]
		if p := schemaProperty(t, s, tool, alias); p == nil || !strings.Contains(strings.ToLower(fmt.Sprint(p["description"])), "alias of "+canonical) {
			t.Errorf("%s.%s: %v", tool, alias, p)
		}
	}
}

func TestFileAliases(t *testing.T) {
	s := connect(t)
	var f, other files.File
	ok(t, call(t, s, "upload_file", map[string]any{"filename": "notes.txt", "content_text": "one"}), &f)
	if f.Name != "notes.txt" {
		t.Fatalf("filename alias: %+v", f)
	}
	ok(t, call(t, s, "upload_file", map[string]any{"name": "other.txt", "content_text": "two", "namespace": f.Namespace}), &other)

	var got fileDetail
	for _, args := range []map[string]any{
		{"id": f.ID},
		{"url": f.URL},
		{"namespace": f.Namespace, "name": f.Name},
		{"namespace": f.URL[:strings.LastIndex(f.URL, "/")+1], "name": f.Name}, // a namespace URL
		{"file": f.ID, "url": f.URL},                                           // two names for one file
		{"file": f.ID, "id": f.ID, "namespace": f.Namespace, "name": f.Name},
	} {
		ok(t, call(t, s, "get_file", args), &got)
		if got.ID != f.ID {
			t.Fatalf("get_file %v = %+v", args, got.File)
		}
	}
	var read readOutput
	ok(t, call(t, s, "read_file", map[string]any{"url": f.URL}), &read)
	if read.Text != "one" {
		t.Fatalf("read_file by url: %+v", read)
	}
	var down downloadURLOutput
	ok(t, call(t, s, "create_download_url", map[string]any{"namespace": f.Namespace, "name": f.Name}), &down)
	var reqs requestLogOutput
	ok(t, call(t, s, "get_request_log", map[string]any{"namespace": f.Namespace, "name": f.Name}), &reqs)
	ok(t, call(t, s, "get_request_log", map[string]any{"namespace": f.Namespace}), &reqs) // namespace alone still filters
	var events accessLogOutput
	ok(t, call(t, s, "get_access_log", map[string]any{"id": f.ID}), &events)
	var renamed files.File
	ok(t, call(t, s, "rename_file", map[string]any{"namespace": f.Namespace, "name": "notes.txt", "new_name": "renamed.txt"}), &renamed)
	if renamed.ID != f.ID || renamed.Name != "renamed.txt" {
		t.Fatalf("rename by namespace+name: %+v", renamed)
	}

	var list listOutput
	ok(t, call(t, s, "list_files", map[string]any{"q": "renamed"}), &list)
	if len(list.Files) != 1 || list.Files[0].ID != f.ID {
		t.Fatalf("list_files q: %+v", list)
	}
	var up uploadURLOutput
	ok(t, call(t, s, "create_upload_url", map[string]any{"filename": "later.bin"}), &up)
	if !strings.HasSuffix(up.URL, "/later.bin") {
		t.Fatalf("create_upload_url filename: %+v", up)
	}
	ok(t, call(t, s, "create_upload_url", map[string]any{"id": f.ID}), &up)
	if up.URL != renamed.URL {
		t.Fatalf("create_upload_url id: %+v", up)
	}

	// Conflicting values are refused, naming both.
	for _, c := range []struct {
		tool  string
		args  map[string]any
		names []string
	}{
		{"get_file", map[string]any{"file": f.ID, "id": other.ID}, []string{"file", "id"}},
		{"get_file", map[string]any{"file": f.ID, "url": other.URL}, []string{"file", "url"}},
		{"get_file", map[string]any{"id": f.ID, "namespace": other.Namespace, "name": other.Name}, []string{"id", "namespace"}},
		{"delete_file", map[string]any{"file": other.ID, "url": renamed.URL}, []string{"file", "url"}},
		{"create_upload_url", map[string]any{"file": f.ID, "id": other.ID}, []string{"file", "id"}},
		{"list_files", map[string]any{"query": "a", "q": "b"}, []string{"query", "q"}},
		{"upload_file", map[string]any{"name": "a.txt", "filename": "b.txt", "content_text": "x"}, []string{"name", "filename"}},
		{"create_upload_url", map[string]any{"name": "a.txt", "filename": "b.txt"}, []string{"name", "filename"}},
	} {
		res := call(t, s, c.tool, c.args)
		msg := text(res)
		if !res.IsError || !strings.Contains(msg, c.names[0]) || !strings.Contains(msg, c.names[1]) {
			t.Errorf("%s %v: %v %s", c.tool, c.args, res.IsError, msg)
		}
	}
	var still fileDetail
	ok(t, call(t, s, "get_file", map[string]any{"file": other.ID}), &still)
	if still.DeletedAt != nil {
		t.Fatal("a conflicting delete_file deleted a file")
	}
	// Half of namespace+name is an error, not a guess.
	for _, args := range []map[string]any{{"namespace": f.Namespace}, {"name": "renamed.txt"}} {
		if res := call(t, s, "get_file", args); !res.IsError || !strings.Contains(text(res), "namespace") {
			t.Errorf("get_file %v: %s", args, text(res))
		}
	}
}

func TestNamespaceWithBareFileName(t *testing.T) {
	s, svc := connectWithService(t)
	var f1, f1Sibling, f2 files.File
	ok(t, call(t, s, "upload_file", map[string]any{"name": "report.md", "content_text": "v1"}), &f1)
	ok(t, call(t, s, "upload_file", map[string]any{"namespace": f1.Namespace, "name": "other.md", "content_text": "sib"}), &f1Sibling)
	ok(t, call(t, s, "upload_file", map[string]any{"name": "elsewhere.md", "content_text": "other ns"}), &f2)

	_ = svc.RecordRequest(t.Context(), files.FileRequest{FileID: f1.ID, Namespace: f1.Namespace, Name: f1.Name, Method: "GET", Status: 200, Size: 2, BytesSent: 2})
	_ = svc.RecordRequest(t.Context(), files.FileRequest{FileID: f1Sibling.ID, Namespace: f1Sibling.Namespace, Name: f1Sibling.Name, Method: "GET", Status: 200, Size: 3, BytesSent: 3})

	// get_file with namespace + bare file name.
	var got fileDetail
	ok(t, call(t, s, "get_file", map[string]any{"namespace": f1.Namespace, "file": "report.md"}), &got)
	if got.ID != f1.ID {
		t.Fatalf("get_file(namespace+bare file) = %s, want %s", got.ID, f1.ID)
	}

	// get_request_log with namespace + bare file name filters to that single file.
	var reqs requestLogOutput
	ok(t, call(t, s, "get_request_log", map[string]any{"namespace": f1.Namespace, "file": "report.md"}), &reqs)
	if len(reqs.Requests) != 1 || reqs.Requests[0].FileID != f1.ID {
		t.Fatalf("get_request_log(namespace+bare file) = %+v, want 1 request for %s", reqs.Requests, f1.ID)
	}

	// replace_file with namespace + bare file name.
	var replaced files.File
	ok(t, call(t, s, "replace_file", map[string]any{"namespace": f1.Namespace, "file": "report.md", "content_text": "v2"}), &replaced)
	if replaced.ID != f1.ID || replaced.Version != 2 {
		t.Fatalf("replace_file(namespace+bare file) = %+v, want v2 of %s", replaced, f1.ID)
	}

	// Conflicting pair (namespace + a different namespace's URL) still errors.
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"get_file", map[string]any{"namespace": f1.Namespace, "file": f2.URL}},
		{"get_request_log", map[string]any{"namespace": f1.Namespace, "file": f2.URL}},
		{"replace_file", map[string]any{"namespace": f1.Namespace, "file": f2.URL, "content_text": "nope"}},
	} {
		if res := call(t, s, tc.tool, tc.args); !res.IsError {
			t.Fatalf("%s with conflicting namespace+file URL should error, got %s", tc.tool, text(res))
		}
	}
}

// namespace+name goes through exactly the lookup file uses: whatever file
// cannot reach (a deleted file by name, a name that does not exist), the
// alias cannot reach either, with the same answer.
func TestNamespaceNameUsesTheFileLookup(t *testing.T) {
	s := connect(t)
	var gone, restricted files.File
	ok(t, call(t, s, "upload_file", map[string]any{"name": "gone.txt", "content_text": "secret"}), &gone)
	ok(t, call(t, s, "upload_file", map[string]any{"name": "locked.txt", "content_text": "locked", "namespace": gone.Namespace, "password": "pw"}), &restricted)
	ok(t, call(t, s, "delete_file", map[string]any{"file": gone.ID}), &gone)

	for _, name := range []string{"gone.txt", "missing.txt", "locked.txt"} {
		for _, tool := range []string{"get_file", "read_file", "create_download_url", "list_versions"} {
			byFile := call(t, s, tool, map[string]any{"file": gone.Namespace + "/" + name})
			byName := call(t, s, tool, map[string]any{"namespace": gone.Namespace, "name": name})
			if byFile.IsError != byName.IsError || byFile.IsError && text(byFile) != text(byName) {
				t.Errorf("%s %s: file gave %v %q, namespace+name gave %v %q", tool, name, byFile.IsError, text(byFile), byName.IsError, text(byName))
			}
			if name != "locked.txt" && !byName.IsError {
				t.Errorf("%s reached %s by namespace+name", tool, name)
			}
			if name == "locked.txt" && tool == "get_file" && !strings.Contains(text(byName), restricted.ID) {
				t.Errorf("namespace+name did not find the same file: %s", text(byName))
			}
		}
	}
}

// The grant tells the agent how to check the uploaded file anonymously with
// curl: Cloudflare answers Python's default User-Agent with 403.
func TestUploadGrantVerify(t *testing.T) {
	s := connect(t)
	var up uploadURLOutput
	ok(t, call(t, s, "create_upload_url", map[string]any{"name": "notes.txt"}), &up)
	if up.Verify.ExpectedStatus != 200 || !strings.HasPrefix(up.Verify.Command, "curl ") ||
		!strings.Contains(up.Verify.Command, "'"+up.URL+"'") || !strings.Contains(up.Verify.Command, "sha256sum") {
		t.Fatalf("public grant verify = %+v", up.Verify)
	}
	for _, args := range []map[string]any{
		{"name": "secret.txt", "password": "pw"},
		{"name": "team.txt", "allowed_emails": []string{"@example.com"}},
	} {
		ok(t, call(t, s, "create_upload_url", args), &up)
		if up.Verify.ExpectedStatus != 401 || !strings.Contains(up.Verify.Command, "'"+up.URL+"'") || strings.Contains(up.Verify.Command, "sha256") {
			t.Fatalf("restricted grant %v verify = %+v", args, up.Verify)
		}
	}
	// A replacement keeps the file's access settings, so it keeps its status.
	var f files.File
	ok(t, call(t, s, "upload_file", map[string]any{"name": "locked.txt", "content_text": "v1", "password": "pw"}), &f)
	ok(t, call(t, s, "create_upload_url", map[string]any{"file": f.ID, "expected_version": 1}), &up)
	if up.Verify.ExpectedStatus != 401 || !strings.Contains(up.Verify.Command, "'"+f.URL+"'") {
		t.Fatalf("restricted replacement verify = %+v (url %s)", up.Verify, f.URL)
	}
}

func TestToolsTellAgentsToFetchWithCurl(t *testing.T) {
	s := connect(t)
	if !strings.Contains(s.InitializeResult().Instructions, "Python-urllib") {
		t.Errorf("instructions do not warn about Python-urllib: %s", s.InitializeResult().Instructions)
	}
	tools, err := s.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		if tool.Name == "create_download_url" && !strings.Contains(tool.Description, "Python-urllib") {
			t.Errorf("create_download_url description: %s", tool.Description)
		}
	}
}
