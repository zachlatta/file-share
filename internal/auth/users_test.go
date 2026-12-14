package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMultiUserSecretAndOAuthFlow(t *testing.T) {
	var mu sync.Mutex
	users := map[string]UserRecord{
		"user-1": {ID: "user-1", Email: "alice@hackclub.com", Role: "user", TokenVersion: 1, Active: true},
		"admin1": {ID: "admin1", Email: "zach@hackclub.com", Role: "super_admin", TokenVersion: 1, Active: true},
	}
	lookup := func(_ context.Context, id string) (UserRecord, error) {
		mu.Lock()
		defer mu.Unlock()
		u, ok := users[id]
		if !ok {
			return UserRecord{}, errors.New("not found")
		}
		return u, nil
	}

	c := &clock{t: time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)}
	svc := NewService(Config{
		Secret:         secret,
		BaseURL:        "https://files.hackclub.com",
		Now:            c.now,
		SingleUserMode: false,
		LookupUser:     lookup,
	})
	mux := http.NewServeMux()
	svc.RegisterHandlers(mux)
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := PrincipalFromContext(r.Context())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client": ClientName(r.Context()),
			"ok":     ok,
			"user":   p.UserID,
			"email":  p.Email,
			"role":   p.Role,
			"root":   p.IsRoot,
		})
	})
	mux.Handle("/mcp", svc.RequireBearer(echo))
	mux.Handle("GET /api/ping", svc.RequireStaticBearer(echo))

	userToken, err := svc.SignUserSecret("user-1", "alice@hackclub.com", 1)
	if err != nil {
		t.Fatal(err)
	}

	// VerifyUserSecret succeeds in multi-user mode.
	p, ok := svc.VerifyUserSecret(context.Background(), userToken)
	if !ok || p.UserID != "user-1" || p.Email != "alice@hackclub.com" || p.Role != "user" || p.IsRoot {
		t.Fatalf("VerifyUserSecret = %+v, %v", p, ok)
	}

	// User token cannot be used as an upload/download/access token (distinct type).
	if _, err := svc.VerifyUpload(userToken); err == nil {
		t.Fatal("user_secret accepted as upload token")
	}
	if _, err := svc.VerifyDownload(userToken); err == nil {
		t.Fatal("user_secret accepted as download token")
	}

	// Static bearer "<client>:<user_secret>" works on /api/ping and /mcp.
	req := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	req.Header.Set("Authorization", "Bearer cli:"+userToken)
	rec := do(t, mux, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("static bearer status = %d", rec.Code)
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["client"] != "cli" || body["user"] != "user-1" || body["role"] != "user" || body["root"] != false {
		t.Fatalf("static bearer body = %v", body)
	}

	// OAuth authorize with user_secret issues user-scoped tokens.
	redirect := "https://claude.ai/api/mcp/auth_callback"
	clientID := register(t, mux, redirect)
	form := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {redirect},
		"response_type":         {"code"},
		"code_challenge":        {challenge()},
		"code_challenge_method": {"S256"},
		"client_name":           {"alice-claude"},
		"secret_token":          {userToken},
	}
	authReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	authReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	authRec := do(t, mux, authReq)
	if authRec.Code != http.StatusFound {
		t.Fatalf("oauth authorize with user_secret status = %d: %s", authRec.Code, authRec.Body.String())
	}
	loc, _ := url.Parse(authRec.Header().Get("Location"))
	code := loc.Query().Get("code")
	tokRec, tok := exchange(t, mux, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
		"redirect_uri": {redirect}, "code_verifier": {verifier},
	})
	if tokRec.Code != http.StatusOK || tok.AccessToken == "" {
		t.Fatalf("exchange failed: %d", tokRec.Code)
	}

	// Access token works and carries user principal.
	mcpRec := callMCP(t, mux, tok.AccessToken)
	if mcpRec.Code != http.StatusOK {
		t.Fatalf("mcp status = %d", mcpRec.Code)
	}
	body = map[string]any{}
	_ = json.Unmarshal(mcpRec.Body.Bytes(), &body)
	if body["user"] != "user-1" || body["email"] != "alice@hackclub.com" || body["role"] != "user" {
		t.Fatalf("mcp body = %v", body)
	}

	// Rotating TokenVersion immediately revokes user_secret, access_token, and refresh_token.
	mu.Lock()
	u := users["user-1"]
	u.TokenVersion = 2
	users["user-1"] = u
	mu.Unlock()

	if _, ok := svc.VerifyUserSecret(context.Background(), userToken); ok {
		t.Fatal("old user_secret accepted after token_version bump")
	}
	if rec := callMCP(t, mux, tok.AccessToken); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old access token accepted after rotation: %d", rec.Code)
	}
	if rec, _ := exchange(t, mux, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.RefreshToken}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("old refresh token accepted after rotation: %d", rec.Code)
	}

	// Deactivating a user also revokes their new token immediately.
	newToken, err := svc.SignUserSecret("user-1", "alice@hackclub.com", 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := svc.VerifyUserSecret(context.Background(), newToken); !ok {
		t.Fatal("new user_secret rejected")
	}
	mu.Lock()
	u = users["user-1"]
	u.Active = false
	users["user-1"] = u
	mu.Unlock()
	if _, ok := svc.VerifyUserSecret(context.Background(), newToken); ok {
		t.Fatal("inactive user_secret accepted")
	}
}

func TestSingleUserModeRejectsUserSecrets(t *testing.T) {
	lookup := func(_ context.Context, id string) (UserRecord, error) {
		return UserRecord{ID: id, Email: "alice@hackclub.com", Role: "user", TokenVersion: 1, Active: true}, nil
	}
	svc := NewService(Config{
		Secret:         secret,
		BaseURL:        "https://files.zachlatta.com",
		SingleUserMode: true,
		LookupUser:     lookup,
	})
	tok, err := svc.SignUserSecret("user-1", "alice@hackclub.com", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := svc.VerifyUserSecret(context.Background(), tok); ok {
		t.Fatal("single-user mode should reject user_secret")
	}
}

func TestUserTokenReveal(t *testing.T) {
	now := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	u := UserRecord{ID: "user-1", Email: "alice@example.com", Role: "user", TokenVersion: 1, Active: true}
	svc := NewService(Config{
		Secret:         secret,
		BaseURL:        "https://files.example.com",
		SingleUserMode: false,
		Now:            func() time.Time { return now },
		LookupUser: func(_ context.Context, id string) (UserRecord, error) {
			if id == u.ID {
				return u, nil
			}
			return UserRecord{}, errors.New("not found")
		},
	})

	reveal, expiresAt, err := svc.SignUserTokenReveal(u.ID, u.TokenVersion, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Unix(now.Add(10*time.Minute).Unix(), 0).UTC(); !expiresAt.Equal(want) {
		t.Fatalf("expiresAt = %v, want %v (from the service clock)", expiresAt, want)
	}
	// Reveal token must NOT work directly as a user_secret.
	if _, ok := svc.VerifyUserSecret(context.Background(), reveal); ok {
		t.Fatal("user_token_reveal accepted as user_secret")
	}

	// First consume returns a working user_secret.
	userSecret, err := svc.ConsumeUserTokenReveal(context.Background(), reveal)
	if err != nil {
		t.Fatalf("first ConsumeUserTokenReveal: %v", err)
	}
	p, ok := svc.VerifyUserSecret(context.Background(), userSecret)
	if !ok || p.UserID != u.ID {
		t.Fatalf("returned token did not authenticate as %s", u.ID)
	}

	// Second consume returns ErrTokenRevealUsed.
	if _, err := svc.ConsumeUserTokenReveal(context.Background(), reveal); !errors.Is(err, ErrTokenRevealUsed) {
		t.Fatalf("second ConsumeUserTokenReveal err = %v, want ErrTokenRevealUsed", err)
	}

	// Wrong-type tokens are refused.
	for _, wrong := range []string{
		userSecret,
		svc.SignUpload("link-1", time.Hour),
		svc.SignDownload(DownloadGrant{FileID: "file-1"}, time.Hour),
	} {
		if _, err := svc.ConsumeUserTokenReveal(context.Background(), wrong); err == nil {
			t.Fatal("wrong-type token accepted by ConsumeUserTokenReveal")
		}
	}

	// Expired reveal token is refused.
	expReveal, _, err := svc.SignUserTokenReveal(u.ID, u.TokenVersion, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := svc.ConsumeUserTokenReveal(context.Background(), expReveal); err == nil {
		t.Fatal("expired reveal token accepted")
	}

	// Post-rotation reveal token is refused.
	rotReveal, _, err := svc.SignUserTokenReveal(u.ID, u.TokenVersion, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	u.TokenVersion = 2
	if _, err := svc.ConsumeUserTokenReveal(context.Background(), rotReveal); err == nil {
		t.Fatal("post-rotation reveal token accepted")
	}
}
