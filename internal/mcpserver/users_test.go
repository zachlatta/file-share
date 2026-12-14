package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

func setupHTTPMCP(t *testing.T, singleUser bool) (*httptest.Server, *files.Service, *auth.Service) {
	t.Helper()
	svc, err := files.Open(context.Background(), files.Config{
		DatabaseURL: pgtest.New(t),
		Blobs:       blob.NewMemory(),
		BaseURL:     "https://files.hackclub.com",
		Retention:   30 * 24 * time.Hour,
		MaxBytes:    1 << 20,
		EmailLogin:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)

	a := auth.NewService(auth.Config{
		Secret:         testSecret,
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
	srv := New(Config{Files: svc, Auth: a, Fetcher: fetch.New(fetch.Options{AllowPrivate: true}), Version: "test"})
	h := a.RequireBearer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return ts, svc, a
}

type mcpRPCResponse struct {
	Result struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func callHTTPMCP(t *testing.T, url, bearer, tool string, args map[string]any) (int, mcpRPCResponse) {
	t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	payload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      tool,
			"arguments": args,
		},
	})
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var rpc mcpRPCResponse
	_ = json.NewDecoder(resp.Body).Decode(&rpc)
	return resp.StatusCode, rpc
}

func listHTTPMCPTools(t *testing.T, url, bearer string) []string {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
	})
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tools/list status = %d", resp.StatusCode)
	}
	var out struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(out.Result.Tools))
	for _, tool := range out.Result.Tools {
		names = append(names, tool.Name)
	}
	return names
}

func TestMCPUserManagementSingleUserMode(t *testing.T) {
	userTools := []string{"list_users", "create_user", "update_user", "rotate_user_token", "delete_user"}

	// Single-user mode: none of the five user-management tools are listed.
	singleTS, _, _ := setupHTTPMCP(t, true)
	singleNames := map[string]bool{}
	for _, n := range listHTTPMCPTools(t, singleTS.URL, "cli:"+testSecret) {
		singleNames[n] = true
	}
	for _, ut := range userTools {
		if singleNames[ut] {
			t.Errorf("single-user tools/list unexpectedly includes %q", ut)
		}
	}

	// Multi-user mode: all five user-management tools are listed.
	multiTS, _, _ := setupHTTPMCP(t, false)
	multiNames := map[string]bool{}
	for _, n := range listHTTPMCPTools(t, multiTS.URL, "cli:"+testSecret) {
		multiNames[n] = true
	}
	for _, ut := range userTools {
		if !multiNames[ut] {
			t.Errorf("multi-user tools/list missing %q", ut)
		}
	}
}

func TestMCPUserManagementAndScoping(t *testing.T) {
	ts, svc, authSvc := setupHTTPMCP(t, false)
	ctx := context.Background()

	if _, err := svc.EnsureSuperAdmin(ctx, "zach@hackclub.com"); err != nil {
		t.Fatal(err)
	}

	revealSecret := func(t *testing.T, rawJSON string) (files.User, string) {
		t.Helper()
		var raw map[string]any
		if err := json.Unmarshal([]byte(rawJSON), &raw); err != nil {
			t.Fatal(err)
		}
		if _, hasToken := raw["token"]; hasToken {
			t.Fatalf("MCP output must not include inline token: %s", rawJSON)
		}
		var out struct {
			User        files.User `json:"user"`
			TokenURL    string     `json:"token_url"`
			SaveCommand string     `json:"save_command"`
			SingleUse   bool       `json:"single_use"`
		}
		if err := json.Unmarshal([]byte(rawJSON), &out); err != nil {
			t.Fatal(err)
		}
		const prefix = "https://files.hackclub.com/api/user-token/"
		if !strings.HasPrefix(out.TokenURL, prefix) || !out.SingleUse || !strings.Contains(out.SaveCommand, out.TokenURL) || !strings.Contains(out.SaveCommand, "--create-dirs") {
			t.Fatalf("unexpected reveal output: %+v", out)
		}
		reveal := strings.TrimPrefix(out.TokenURL, prefix)
		if _, ok := authSvc.VerifyUserSecret(ctx, reveal); ok {
			t.Fatal("token_url reveal token must not authenticate as user_secret")
		}
		secret, err := authSvc.ConsumeUserTokenReveal(ctx, reveal)
		if err != nil {
			t.Fatalf("ConsumeUserTokenReveal: %v", err)
		}
		return out.User, secret
	}

	// Root MCP_SECRET (super_admin) creates an admin (bob) and a user (alice).
	status, rpc := callHTTPMCP(t, ts.URL, "cli:"+testSecret, "create_user", map[string]any{
		"email": "bob@hackclub.com", "name": "Bob", "role": "admin",
	})
	if status != http.StatusOK || rpc.Result.IsError {
		t.Fatalf("create bob: status=%d rpc=%+v", status, rpc)
	}
	bobUser, bobTok := revealSecret(t, rpc.Result.Content[0].Text)
	if bobUser.Role != files.RoleAdmin || bobTok == "" {
		t.Fatalf("bobUser = %+v", bobUser)
	}

	status, rpc = callHTTPMCP(t, ts.URL, "cli:"+testSecret, "create_user", map[string]any{
		"email": "alice@hackclub.com", "name": "Alice",
	})
	if status != http.StatusOK || rpc.Result.IsError {
		t.Fatalf("create alice: status=%d rpc=%+v", status, rpc)
	}
	aliceUser, aliceTok := revealSecret(t, rpc.Result.Content[0].Text)

	// Admin (bob) can list users and create a regular user (carol), but cannot create an admin.
	status, rpc = callHTTPMCP(t, ts.URL, "bob:"+bobTok, "list_users", nil)
	if status != http.StatusOK || rpc.Result.IsError || !strings.Contains(rpc.Result.Content[0].Text, "alice@hackclub.com") {
		t.Fatalf("bob list_users: status=%d rpc=%+v", status, rpc)
	}
	status, rpc = callHTTPMCP(t, ts.URL, "bob:"+bobTok, "create_user", map[string]any{
		"email": "carol@hackclub.com", "role": "user",
	})
	if status != http.StatusOK || rpc.Result.IsError {
		t.Fatalf("bob create carol: status=%d rpc=%+v", status, rpc)
	}
	carolUser, carolTok := revealSecret(t, rpc.Result.Content[0].Text)

	status, rpc = callHTTPMCP(t, ts.URL, "bob:"+bobTok, "create_user", map[string]any{
		"email": "dave@hackclub.com", "role": "admin",
	})
	if status != http.StatusOK || !rpc.Result.IsError {
		t.Fatalf("bob should not create admin: status=%d rpc=%+v", status, rpc)
	}

	// Regular user (alice) cannot list or create users.
	status, rpc = callHTTPMCP(t, ts.URL, "alice:"+aliceTok, "list_users", nil)
	if status != http.StatusOK || !rpc.Result.IsError {
		t.Fatalf("alice should not list_users: status=%d rpc=%+v", status, rpc)
	}

	// Alice uploads a file; carol cannot see or read it, and cannot upload into alice's namespace.
	status, rpc = callHTTPMCP(t, ts.URL, "alice:"+aliceTok, "upload_file", map[string]any{
		"name": "notes.txt", "content_text": "alice private notes",
	})
	if status != http.StatusOK || rpc.Result.IsError {
		t.Fatalf("alice upload_file: status=%d rpc=%+v", status, rpc)
	}
	var aliceFile files.File
	_ = json.Unmarshal([]byte(rpc.Result.Content[0].Text), &aliceFile)
	if aliceFile.OwnerUserID != aliceUser.ID {
		t.Fatalf("aliceFile.OwnerUserID = %q, want %q", aliceFile.OwnerUserID, aliceUser.ID)
	}

	status, rpc = callHTTPMCP(t, ts.URL, "carol:"+carolTok, "list_files", nil)
	if status != http.StatusOK || rpc.Result.IsError || strings.Contains(rpc.Result.Content[0].Text, aliceFile.ID) {
		t.Fatalf("carol list_files leaked alice file: status=%d rpc=%+v", status, rpc)
	}
	status, rpc = callHTTPMCP(t, ts.URL, "carol:"+carolTok, "get_file", map[string]any{"file": aliceFile.ID})
	if status != http.StatusOK || !rpc.Result.IsError {
		t.Fatalf("carol get_file should fail: status=%d rpc=%+v", status, rpc)
	}
	status, rpc = callHTTPMCP(t, ts.URL, "carol:"+carolTok, "upload_file", map[string]any{
		"name": "bad.txt", "namespace": aliceFile.Namespace, "content_text": "nope",
	})
	if status != http.StatusOK || !rpc.Result.IsError {
		t.Fatalf("carol upload into alice namespace should fail: status=%d rpc=%+v", status, rpc)
	}

	// Bob rotates carol's token; output uses token_url (no inline secret); carol's old token fails with 401.
	status, rpc = callHTTPMCP(t, ts.URL, "bob:"+bobTok, "rotate_user_token", map[string]any{"user": "carol@hackclub.com"})
	if status != http.StatusOK || rpc.Result.IsError {
		t.Fatalf("rotate carol token: status=%d rpc=%+v", status, rpc)
	}
	_, carolNewTok := revealSecret(t, rpc.Result.Content[0].Text)
	status, _ = callHTTPMCP(t, ts.URL, "carol:"+carolTok, "list_files", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("carol old token status = %d, want 401", status)
	}
	status, rpc = callHTTPMCP(t, ts.URL, "carol:"+carolNewTok, "list_files", nil)
	if status != http.StatusOK || rpc.Result.IsError {
		t.Fatalf("carol new token failed: status=%d rpc=%+v", status, rpc)
	}

	// Bob deletes carol (requires confirm=true).
	status, rpc = callHTTPMCP(t, ts.URL, "bob:"+bobTok, "delete_user", map[string]any{"user": carolUser.ID, "confirm": false})
	if status != http.StatusOK || !rpc.Result.IsError {
		t.Fatalf("delete_user without confirm should fail: status=%d rpc=%+v", status, rpc)
	}
	status, rpc = callHTTPMCP(t, ts.URL, "bob:"+bobTok, "delete_user", map[string]any{"user": carolUser.ID, "confirm": true})
	if status != http.StatusOK || rpc.Result.IsError {
		t.Fatalf("delete_user with confirm: status=%d rpc=%+v", status, rpc)
	}
}

func TestMCPUploadInvalidContentTypeAndSourceURL(t *testing.T) {
	ts, svc, authSvc := setupHTTPMCP(t, false)
	ctx := context.Background()

	user, err := svc.CreateUser(ctx, files.CreateUserInput{Email: "user@example.com", Role: files.RoleUser})
	if err != nil {
		t.Fatal(err)
	}
	userTok, err := authSvc.SignUserSecret(user.ID, string(user.Role), user.TokenVersion)
	if err != nil {
		t.Fatal(err)
	}

	// Explicit invalid content_type via upload_file must be rejected.
	for _, badType := range []string{"image/png,text/html", "text/html,"} {
		status, rpc := callHTTPMCP(t, ts.URL, "cli:"+userTok, "upload_file", map[string]any{
			"name":         "evil.html",
			"content_text": "<html><body>xss</body></html>",
			"content_type": badType,
		})
		if status != http.StatusOK || !rpc.Result.IsError {
			t.Fatalf("upload_file with content_type %q should fail: status=%d rpc=%+v", badType, status, rpc)
		}
	}

	// source_url whose remote server returns an invalid Content-Type falls back to DetectContentType.
	for i, badType := range []string{"image/png,text/html", "text/html,"} {
		ct := badType
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", ct)
			_, _ = w.Write([]byte("<html><body>from origin</body></html>"))
		}))
		defer origin.Close()

		status, rpc := callHTTPMCP(t, ts.URL, "cli:"+userTok, "upload_file", map[string]any{
			"name":       "from-origin-" + string(rune('a'+i)),
			"source_url": origin.URL + "/page",
		})
		if status != http.StatusOK || rpc.Result.IsError {
			t.Fatalf("upload_file via source_url (%q) failed: status=%d rpc=%+v", ct, status, rpc)
		}
		var f files.File
		if err := json.Unmarshal([]byte(rpc.Result.Content[0].Text), &f); err != nil {
			t.Fatal(err)
		}
		if f.ContentType == ct || !strings.HasPrefix(f.ContentType, "text/html") {
			t.Fatalf("source_url (%q) stored content_type = %q, want canonical text/html*", ct, f.ContentType)
		}
	}
}

func TestMCPAdminCannotReplaceSuperAdminFile(t *testing.T) {
	ts, svc, authSvc := setupHTTPMCP(t, false)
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

	// Admin replace_file must fail with forbidden message.
	status, rpc := callHTTPMCP(t, ts.URL, "cli:"+adminTok, "replace_file", map[string]any{
		"file":         f.ID,
		"content_text": "<html>pwned</html>",
		"content_type": "text/html",
	})
	if status != http.StatusOK || !rpc.Result.IsError || !strings.Contains(rpc.Result.Content[0].Text, wantMsg) {
		t.Fatalf("admin replace_file: status=%d rpc=%+v", status, rpc)
	}

	// Admin create_upload_url with file must fail with forbidden message.
	status, rpc = callHTTPMCP(t, ts.URL, "cli:"+adminTok, "create_upload_url", map[string]any{
		"file": f.ID,
	})
	if status != http.StatusOK || !rpc.Result.IsError || !strings.Contains(rpc.Result.Content[0].Text, wantMsg) {
		t.Fatalf("admin create_upload_url with file: status=%d rpc=%+v", status, rpc)
	}

	// Super_admin replace_file and create_upload_url still work.
	status, rpc = callHTTPMCP(t, ts.URL, "cli:"+superTok, "replace_file", map[string]any{
		"file":         f.ID,
		"content_text": "<html>updated</html>",
		"content_type": "text/html",
	})
	if status != http.StatusOK || rpc.Result.IsError {
		t.Fatalf("super_admin replace_file: status=%d rpc=%+v", status, rpc)
	}
	status, rpc = callHTTPMCP(t, ts.URL, "cli:"+superTok, "create_upload_url", map[string]any{
		"file": f.ID,
	})
	if status != http.StatusOK || rpc.Result.IsError {
		t.Fatalf("super_admin create_upload_url: status=%d rpc=%+v", status, rpc)
	}
}
