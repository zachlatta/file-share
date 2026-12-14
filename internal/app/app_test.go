package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/zachlatta/file-share/internal/auth"
	"github.com/zachlatta/file-share/internal/blob"
	"github.com/zachlatta/file-share/internal/config"
	"github.com/zachlatta/file-share/internal/files"
	"github.com/zachlatta/file-share/internal/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

const secret = "end-to-end-secret-0123456789abcdef"

func start(t *testing.T) (*httptest.Server, *App) {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	server.Start()
	t.Cleanup(server.Close)
	cfg := config.Config{
		Secret: secret, PublicURL: server.URL, DatabaseURL: pgtest.New(t),
		Retention: 30 * 24 * time.Hour, MaxUploadBytes: 10 << 20, PurgeInterval: time.Hour, Version: "test",
	}
	app, err := New(context.Background(), cfg, Options{Blobs: blob.NewMemory()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	server.Config.Handler = app.Handler()
	return server, app
}

type bearerTransport struct{ token string }

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

// oauth performs dynamic registration, the secret-token authorize step and
// the PKCE code exchange exactly as an MCP client would.
func oauth(t *testing.T, base string) string {
	t.Helper()
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	redirect := "http://127.0.0.1:9999/callback"
	resp, err := http.Post(base+"/oauth/register", "application/json", strings.NewReader(`{"client_name":"e2e","redirect_uris":["`+redirect+`"]}`))
	if err != nil {
		t.Fatal(err)
	}
	var reg struct {
		ClientID string `json:"client_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&reg)
	resp.Body.Close()
	verifier := strings.Repeat("v", 64)
	sum := sha256.Sum256([]byte(verifier))
	resp, err = noRedirect.PostForm(base+"/oauth/authorize", url.Values{
		"client_id": {reg.ClientID}, "redirect_uri": {redirect}, "response_type": {"code"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		"secret_token": {secret}, "client_name": {"e2e-test"},
	})
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize: %v %v", resp.StatusCode, err)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	resp, err = http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "client_id": {reg.ClientID},
		"redirect_uri": {redirect}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tok)
	if tok.AccessToken == "" {
		t.Fatal("no access token")
	}
	return tok.AccessToken
}

func TestEndToEnd(t *testing.T) {
	server, _ := start(t)

	// The MCP endpoint demands OAuth.
	resp, _ := http.Post(server.URL+"/mcp", "application/json", strings.NewReader(`{}`))
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "resource_metadata") {
		t.Fatalf("anonymous mcp: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}

	token := oauth(t, server.URL)
	client := mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "test"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint: server.URL + "/mcp", HTTPClient: &http.Client{Transport: bearerTransport{token}},
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer session.Close()

	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "upload_file", Arguments: map[string]any{"name": "hello.txt", "content_text": "hi from mcp"}})
	if err != nil || res.IsError {
		t.Fatalf("upload_file: %v %+v", err, res)
	}
	data, _ := json.Marshal(res.StructuredContent)
	var file struct{ ID, URL string }
	_ = json.Unmarshal(data, &file)
	if !strings.HasPrefix(file.URL, server.URL+"/") {
		t.Fatalf("url = %q", file.URL)
	}
	resp, err = http.Get(file.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hi from mcp" {
		t.Fatalf("public get: %d %q", resp.StatusCode, body)
	}

	// Large-file path: signed upload URL, then a plain HTTP PUT.
	res, err = session.CallTool(t.Context(), &mcp.CallToolParams{Name: "create_upload_url", Arguments: map[string]any{"name": "big.bin"}})
	if err != nil || res.IsError {
		t.Fatalf("create_upload_url: %v %+v", err, res)
	}
	data, _ = json.Marshal(res.StructuredContent)
	var up struct {
		UploadURL string `json:"upload_url"`
	}
	_ = json.Unmarshal(data, &up)
	req, _ := http.NewRequest(http.MethodPut, up.UploadURL, strings.NewReader(strings.Repeat("z", 3<<20)))
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("signed PUT: %v %v", err, resp.StatusCode)
	}
	var created struct {
		URL  string `json:"url"`
		Size int64  `json:"size"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if created.Size != 3<<20 {
		t.Fatalf("created = %+v", created)
	}

	// Static bearer API.
	req, _ = http.NewRequest(http.MethodGet, server.URL+"/api/files", nil)
	req.Header.Set("Authorization", "Bearer e2e:"+secret)
	resp, _ = http.DefaultClient.Do(req)
	var list struct{ Files []any }
	_ = json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if len(list.Files) != 2 {
		t.Fatalf("api list = %d", len(list.Files))
	}
}

func TestHackClubAuthWiring(t *testing.T) {
	server := httptest.NewServer(nil)
	t.Cleanup(server.Close)
	cfg := config.Config{
		Secret: secret, PublicURL: server.URL, DatabaseURL: pgtest.New(t),
		Retention: 30 * 24 * time.Hour, MaxUploadBytes: 10 << 20, PurgeInterval: time.Hour, Version: "test",
		HCAClientID: "cid", HCAClientSecret: "csecret", HCAURL: "https://auth.hackclub.com",
		AdminToken: "app-admin-token-0123456789abcdef",
	}
	app, err := New(context.Background(), cfg, Options{Blobs: blob.NewMemory()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	next := "/00000000-0000-4000-8000-000000000000/a.txt"
	rec := httptest.NewRecorder()
	app.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth/hackclub?next="+url.QueryEscape(next), nil))
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusFound || loc.Host != "auth.hackclub.com" || loc.Query().Get("client_id") != "cid" ||
		loc.Query().Get("redirect_uri") != server.URL+"/oauth/callback" {
		t.Fatalf("login start: %d %s", rec.Code, loc)
	}
	if strings.Contains(loc.String(), "csecret") {
		t.Fatal("client secret leaked into the authorize URL")
	}
	req := httptest.NewRequest(http.MethodGet, "/api/admin/files", nil)
	req.Header.Set("Authorization", "Bearer app-admin-token-0123456789abcdef")
	rec = httptest.NewRecorder()
	app.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin API: %d %s", rec.Code, rec.Body)
	}
}

// A script can call any MCP tool with one curl: the static bearer and a
// single JSON-RPC tools/call, no OAuth and no initialize handshake.
func TestMCPToolCallWithStaticBearer(t *testing.T) {
	server, _ := start(t)
	call := func(authz, body string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, server.URL+"/mcp", strings.NewReader(body))
		req.Header.Set("Authorization", authz)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(data)
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"upload_file","arguments":{"name":"s.txt","content_text":"scripted"}}}`
	status, out := call("Bearer script:"+secret, body)
	if status != http.StatusOK || !strings.Contains(out, `"structuredContent"`) || !strings.Contains(out, `s.txt`) {
		t.Fatalf("tools/call: %d %s", status, out)
	}
	if status, _ := call("Bearer script:wrong", body); status != http.StatusUnauthorized {
		t.Fatalf("wrong secret: %d", status)
	}
}

func TestChunkedUploadStatus(t *testing.T) {
	srv, a := start(t)
	ctx := context.Background()
	link, err := a.files.CreateUploadLink(ctx, files.UploadLinkInput{Name: "resume.bin", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	authService := auth.NewService(auth.Config{Secret: secret})
	u := srv.URL + "/upload/" + authService.SignUpload(link.ID, time.Hour)
	request := func(method, suffix, body string) []byte {
		t.Helper()
		req, _ := http.NewRequest(method, u+suffix, strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 {
			t.Fatalf("%s: %d %s", suffix, resp.StatusCode, data)
		}
		return data
	}
	request("PUT", "?part=1", "a")
	request("PUT", "?part=3", "ccc")
	var status files.UploadStatus
	json.Unmarshal(request("GET", "?status", ""), &status)
	if status.State != "pending" || len(status.Parts) != 2 || status.Parts[0].N != 1 || status.Parts[1].N != 3 || status.Parts[1].Size != 3 {
		t.Fatalf("status: %+v", status)
	}
	request("PUT", "?part=2", "bb")
	request("POST", "?complete=3", "")
	json.Unmarshal(request("GET", "?status", ""), &status)
	if status.State != "done" || status.File == nil || status.File.Size != 6 {
		t.Fatalf("done: %+v", status)
	}
}

// The app's own pages say no-transform, including the OAuth page that takes
// the secret token, so Cloudflare cannot inject its analytics beacon.
func TestAppPagesSayNoTransform(t *testing.T) {
	server, _ := start(t)
	redirect := "http://127.0.0.1:9999/callback"
	resp, err := http.Post(server.URL+"/oauth/register", "application/json", strings.NewReader(`{"client_name":"e2e","redirect_uris":["`+redirect+`"]}`))
	if err != nil {
		t.Fatal(err)
	}
	var reg struct {
		ClientID string `json:"client_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&reg)
	resp.Body.Close()
	authorize := server.URL + "/oauth/authorize?" + url.Values{"client_id": {reg.ClientID}, "redirect_uri": {redirect}}.Encode()
	for _, target := range []string{authorize, server.URL + "/", server.URL + "/.well-known/oauth-authorization-server"} {
		resp, err := http.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		cc := resp.Header.Get("Cache-Control")
		if resp.StatusCode != http.StatusOK || !strings.Contains(cc, "no-transform") {
			t.Errorf("%s: %d Cache-Control %q", target, resp.StatusCode, cc)
		}
	}
}

func oauthWithSecret(t *testing.T, base, secretVal string) string {
	t.Helper()
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	redirect := "http://127.0.0.1:9999/callback"
	resp, err := http.Post(base+"/oauth/register", "application/json", strings.NewReader(`{"client_name":"e2e","redirect_uris":["`+redirect+`"]}`))
	if err != nil {
		t.Fatal(err)
	}
	var reg struct {
		ClientID string `json:"client_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&reg)
	resp.Body.Close()
	verifier := strings.Repeat("v", 64)
	sum := sha256.Sum256([]byte(verifier))
	resp, err = noRedirect.PostForm(base+"/oauth/authorize", url.Values{
		"client_id": {reg.ClientID}, "redirect_uri": {redirect}, "response_type": {"code"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		"secret_token": {secretVal}, "client_name": {"e2e-user"},
	})
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize: %v %v", resp.StatusCode, err)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	resp, err = http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "client_id": {reg.ClientID},
		"redirect_uri": {redirect}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tok)
	if tok.AccessToken == "" {
		t.Fatal("no access token")
	}
	return tok.AccessToken
}

func TestMultiUserEndToEnd(t *testing.T) {
	server := httptest.NewUnstartedServer(nil)
	server.Start()
	t.Cleanup(server.Close)
	adminToken := "admin-e2e-secret-0123456789abcdef"
	cfg := config.Config{
		Secret: secret, PublicURL: server.URL, DatabaseURL: pgtest.New(t),
		Retention: 30 * 24 * time.Hour, MaxUploadBytes: 10 << 20, PurgeInterval: time.Hour, Version: "test",
		AdminToken: adminToken, SingleUserMode: false, SuperUserEmail: "zach@hackclub.com",
	}
	a, err := New(context.Background(), cfg, Options{Blobs: blob.NewMemory()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	server.Config.Handler = a.Handler()

	// 1. Verify super_admin was bootstrapped and issue their user secret via admin API.
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/api/admin/users", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("list users: %v %v", resp, err)
	}
	var listResp struct {
		Users []files.User `json:"users"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&listResp)
	resp.Body.Close()
	if len(listResp.Users) != 1 || listResp.Users[0].Email != "zach@hackclub.com" || listResp.Users[0].Role != files.RoleSuperAdmin {
		t.Fatalf("bootstrapped users = %+v", listResp.Users)
	}
	superID := listResp.Users[0].ID

	rotReq, _ := http.NewRequest(http.MethodPost, server.URL+"/api/admin/users/"+superID+"/token", nil)
	rotReq.Header.Set("Authorization", "Bearer "+adminToken)
	rotResp, err := http.DefaultClient.Do(rotReq)
	if err != nil || rotResp.StatusCode != http.StatusOK {
		t.Fatalf("rotate super token: %v %v", rotResp, err)
	}
	var superTokResp struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(rotResp.Body).Decode(&superTokResp)
	rotResp.Body.Close()

	// 2. Super admin connects to MCP via OAuth using their user_secret and creates a sub-user.
	superAccess := oauthWithSecret(t, server.URL, superTokResp.Token)
	client := mcp.NewClient(&mcp.Implementation{Name: "super", Version: "test"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint: server.URL + "/mcp", HTTPClient: &http.Client{Transport: bearerTransport{superAccess}},
	}, nil)
	if err != nil {
		t.Fatalf("super connect: %v", err)
	}
	defer session.Close()

	createRes, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "create_user", Arguments: map[string]any{"email": "alice@hackclub.com", "name": "Alice"},
	})
	if err != nil || createRes.IsError {
		t.Fatalf("create_user: %v %+v", err, createRes)
	}
	var aliceCreated struct {
		User        files.User `json:"user"`
		TokenURL    string     `json:"token_url"`
		SaveCommand string     `json:"save_command"`
	}
	_ = json.Unmarshal([]byte(createRes.Content[0].(*mcp.TextContent).Text), &aliceCreated)
	if aliceCreated.TokenURL == "" || aliceCreated.SaveCommand == "" {
		t.Fatalf("create_user missing token_url or save_command: %s", createRes.Content[0].(*mcp.TextContent).Text)
	}
	// Run save_command with a fresh empty HOME so missing parent dirs must be created.
	freshHome := t.TempDir()
	cmd := exec.CommandContext(t.Context(), "sh", "-c", aliceCreated.SaveCommand)
	cmd.Env = append(os.Environ(), "HOME="+freshHome)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("save_command failed on fresh HOME: %v\noutput: %s", err, out)
	}
	tokenDir := filepath.Join(freshHome, ".config", "file-share")
	if info, err := os.Stat(tokenDir); err != nil {
		t.Fatalf("stat %s: %v", tokenDir, err)
	} else if mode := info.Mode().Perm(); mode != 0o700 {
		t.Fatalf("%s mode = %04o, want 0700", tokenDir, mode)
	}
	tokenPath := filepath.Join(tokenDir, "token")
	if info, err := os.Stat(tokenPath); err != nil {
		t.Fatalf("stat %s: %v", tokenPath, err)
	} else if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("%s mode = %04o, want 0600", tokenPath, mode)
	}
	tokBytes, err := os.ReadFile(tokenPath)
	if err != nil {
		t.Fatalf("read %s: %v", tokenPath, err)
	}
	aliceToken := strings.TrimSpace(string(tokBytes))
	// Second GET of single-use reveal URL must return 410 Gone.
	tokResp2, err := http.Get(aliceCreated.TokenURL)
	if err != nil || tokResp2.StatusCode != http.StatusGone {
		t.Fatalf("second GET token_url: %v %v, want 410", tokResp2, err)
	}
	tokResp2.Body.Close()

	// 3. Sub-user connects via OAuth, uploads a file, and is denied list_users.
	aliceAccess := oauthWithSecret(t, server.URL, aliceToken)
	aliceClient := mcp.NewClient(&mcp.Implementation{Name: "alice", Version: "test"}, nil)
	aliceSession, err := aliceClient.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint: server.URL + "/mcp", HTTPClient: &http.Client{Transport: bearerTransport{aliceAccess}},
	}, nil)
	if err != nil {
		t.Fatalf("alice connect: %v", err)
	}
	defer aliceSession.Close()

	upRes, err := aliceSession.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "upload_file", Arguments: map[string]any{"name": "hi.txt", "content_text": "hello from alice"},
	})
	if err != nil || upRes.IsError {
		t.Fatalf("alice upload_file: %v %+v", err, upRes)
	}
	listUsersRes, err := aliceSession.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_users"})
	if err != nil || !listUsersRes.IsError {
		t.Fatalf("alice should not list_users: %v %+v", err, listUsersRes)
	}
}
