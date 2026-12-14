// Package mcpserver exposes file sharing as MCP tools.
package mcpserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/url"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/zachlatta/file-share/internal/auth"
	"github.com/zachlatta/file-share/internal/fetch"
	"github.com/zachlatta/file-share/internal/files"
)

const (
	defaultReadBytes    = 5 << 20
	maxReadBytes        = 25 << 20
	maxInlineImage      = 5 << 20
	maxSingleRequestMiB = 20
)

type Config struct {
	Files   *files.Service
	Auth    *auth.Service
	Fetcher *fetch.Fetcher
	Version string
}

type server struct {
	files   *files.Service
	auth    *auth.Service
	fetcher *fetch.Fetcher
}

const fileRef = "The file: its ID, its public URL, or \"namespace/name\". Deleted files can only be referenced by ID."

// FileAliases are the names agents guess for file. They mean the same.
type FileAliases struct {
	ID  string `json:"id,omitempty" jsonschema:"Alias of file."`
	URL string `json:"url,omitempty" jsonschema:"Alias of file."`
}

// NameAlias addresses a file by namespace and name together, the same as
// file "namespace/name".
type NameAlias struct {
	Namespace string `json:"namespace,omitempty" jsonschema:"With name: alias of file, as namespace/name. The namespace UUID or URL."`
	Name      string `json:"name,omitempty" jsonschema:"With namespace: alias of file, as namespace/name."`
}

// namedRef is one way a call names a file, with the argument it came from.
type namedRef struct{ field, value string }

func (a FileAliases) refs(file string) []namedRef {
	return []namedRef{{"file", file}, {"id", a.ID}, {"url", a.URL}}
}

// isBareFileName reports whether value is a file name rather than a file ID
// (UUID), an http(s) URL, or a "<namespace-uuid>/<name>" reference.
func isBareFileName(value string) bool {
	v := strings.TrimSpace(value)
	if v == "" {
		return false
	}
	if _, err := uuid.Parse(v); err == nil {
		return false
	}
	if u, err := url.Parse(v); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		return false
	}
	first, rest, hasSlash := strings.Cut(strings.TrimPrefix(v, "/"), "/")
	if hasSlash && rest != "" {
		if _, err := uuid.Parse(first); err == nil {
			return false
		}
	}
	return true
}

func normalizeNamespace(namespace string) string {
	namespace = strings.TrimSpace(namespace)
	if u, err := url.Parse(namespace); err == nil && u.Scheme != "" && u.Host != "" {
		namespace, _, _ = strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
	}
	return strings.Trim(namespace, "/")
}

// refs adds namespace+name to file's references. When namespace is set and
// file is a bare file name (not a UUID, URL, or namespace/name), it is treated
// as namespace/file. Either half alone is an error rather than a guess.
func (a NameAlias) refs(file string, aliases FileAliases) ([]namedRef, error) {
	namespace, name := strings.TrimSpace(a.Namespace), strings.TrimSpace(a.Name)
	fileTrim := strings.TrimSpace(file)
	if namespace != "" && name == "" && isBareFileName(fileTrim) {
		return append(aliases.refs(""), namedRef{"namespace+file", nameRef(namespace, fileTrim)}), nil
	}
	refs := aliases.refs(file)
	switch {
	case namespace == "" && name == "":
		return refs, nil
	case namespace == "" || name == "":
		return nil, fmt.Errorf("%w: namespace and name address a file together; give both, or use file", files.ErrInvalid)
	}
	return append(refs, namedRef{"namespace+name", nameRef(namespace, a.Name)}), nil
}

// nameRef writes namespace and name as the "namespace/name" reference that
// file takes, so the alias goes through exactly the same lookup.
func nameRef(namespace, name string) string {
	// Resolve unescapes the reference; escape % so the name survives as is.
	return normalizeNamespace(namespace) + "/" + strings.ReplaceAll(name, "%", "%25")
}

// pickRef returns the one file reference among refs ("" if none). Several
// are fine if they name the same file; if they differ, the call is refused.
// Every reference is resolved by files.Resolve, the lookup file always used.
func (s *server) pickRef(ctx context.Context, refs []namedRef) (string, error) {
	var given []namedRef
	for _, r := range refs {
		if v := strings.TrimSpace(r.value); v != "" {
			given = append(given, namedRef{r.field, v})
		}
	}
	if len(given) == 0 {
		return "", nil
	}
	first, firstID := given[0], ""
	for _, r := range given[1:] {
		if r.value == first.value {
			continue
		}
		if firstID == "" {
			f, err := s.files.Resolve(ctx, first.value)
			if err != nil {
				return "", err
			}
			firstID = f.ID
		}
		f, err := s.files.Resolve(ctx, r.value)
		if err != nil {
			return "", err
		}
		if f.ID != firstID {
			return "", fmt.Errorf("%w: %s and %s name different files; give one", files.ErrInvalid, first.field, r.field)
		}
	}
	return first.value, nil
}

// resolve finds the file a call names by file or an alias.
func (s *server) resolve(ctx context.Context, file string, aliases FileAliases, byName NameAlias) (files.File, error) {
	refs, err := byName.refs(file, aliases)
	if err != nil {
		return files.File{}, err
	}
	ref, err := s.pickRef(ctx, refs)
	if err != nil {
		return files.File{}, err
	}
	if ref == "" {
		return files.File{}, fmt.Errorf("%w: file is required (its ID, URL or namespace/name)", files.ErrInvalid)
	}
	f, err := s.files.Resolve(ctx, ref)
	if err != nil {
		return files.File{}, err
	}
	if p := principal(ctx); !p.IsAdmin() && f.OwnerUserID != p.UserID {
		return files.File{}, files.ErrNotFound
	}
	return f, nil
}

// logRef picks the optional file filter of a log tool, where namespace
// alone filters by namespace and with name (or a bare file name) addresses a file.
func (s *server) logRef(ctx context.Context, file string, aliases FileAliases, namespace, name string) (string, error) {
	ns := strings.TrimSpace(namespace)
	fileTrim := strings.TrimSpace(file)
	var refs []namedRef
	if ns != "" && strings.TrimSpace(name) == "" && isBareFileName(fileTrim) {
		refs = append(aliases.refs(""), namedRef{"namespace+file", nameRef(ns, fileTrim)})
	} else {
		refs = aliases.refs(file)
		if strings.TrimSpace(name) != "" {
			byName, err := NameAlias{Namespace: namespace, Name: name}.refs("", FileAliases{})
			if err != nil {
				return "", err
			}
			refs = append(refs, byName...)
		}
	}
	ref, err := s.pickRef(ctx, refs)
	if err != nil || ref == "" {
		return ref, err
	}
	if ns != "" && strings.TrimSpace(name) == "" && !isBareFileName(fileTrim) {
		if f, err := s.files.Resolve(ctx, ref); err == nil && f.Namespace != normalizeNamespace(ns) {
			return "", fmt.Errorf("%w: namespace and file name different files; give one", files.ErrInvalid)
		}
	}
	return ref, nil
}

// logNamespace is a log tool's namespace filter: none when namespace and
// name (or bare file) address one file, which the file filter already covers.
func logNamespace(namespace, name, file string) string {
	if strings.TrimSpace(name) != "" || isBareFileName(file) {
		return ""
	}
	return strings.TrimSpace(namespace)
}

// alias returns value or its alias, refusing two different values.
func alias(canonical, value, aliasName, aliasValue string) (string, error) {
	if value != "" && aliasValue != "" && value != aliasValue {
		return "", fmt.Errorf("%w: %s and %s differ; give one", files.ErrInvalid, canonical, aliasName)
	}
	if value != "" {
		return value, nil
	}
	return aliasValue, nil
}

type ContentInput struct {
	// ContentText and ContentBase64 are pointers so that an explicit empty
	// string (an empty file) is a source, distinct from an omitted field.
	ContentText   *string `json:"content_text,omitempty" jsonschema:"File content as UTF-8 text. Use for text files. An empty string makes an empty file."`
	ContentBase64 *string `json:"content_base64,omitempty" jsonschema:"File content, base64-encoded. Use for binary files that fit in a message; for large files use create_upload_url instead. An empty string makes an empty file."`
	SourceURL     string  `json:"source_url,omitempty" jsonschema:"A public http(s) URL for the server to download the content from."`
	ContentType   string  `json:"content_type,omitempty" jsonschema:"MIME type. Optional: detected from the name and content when omitted."`
}

type ExpiryInput struct {
	ExpiresAt     *string `json:"expires_at,omitempty" jsonschema:"File expiry as RFC 3339; mutually exclusive with expires_in_days. Null clears expiry in set_expiry."`
	ExpiresInDays *int    `json:"expires_in_days,omitempty" jsonschema:"Positive whole days from when settings are accepted; mutually exclusive with expires_at."`
}

type SetExpiryInput struct {
	File string `json:"file,omitempty" jsonschema:"The file: its ID, its public URL, or namespace/name."`
	FileAliases
	NameAlias
	ExpiryInput
	expiryPresent bool
}

func (in *SetExpiryInput) UnmarshalJSON(data []byte) error {
	type plain SetExpiryInput
	var value plain
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	*in = SetExpiryInput(value)
	_, in.expiryPresent = fields["expires_at"]
	return nil
}

// EmailList accepts either a JSON array of email strings or a comma-/space-
// separated string, matching the HTTP API's splitEmails.
type EmailList []string

func (e *EmailList) UnmarshalJSON(data []byte) error {
	if string(bytes.TrimSpace(data)) == "null" {
		*e = nil
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*e = strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	*e = list
	return nil
}

var inputSchemaOptions = &jsonschema.ForOptions{
	TypeSchemas: map[reflect.Type]*jsonschema.Schema{
		reflect.TypeFor[EmailList](): {
			Types: []string{"null", "string", "array"},
			Items: &jsonschema.Schema{Type: "string"},
		},
	},
}

type UploadInput struct {
	ExpiryInput
	Name          string    `json:"name,omitempty" jsonschema:"File name, which becomes the last part of the URL. May contain '/' to make folders. Defaults to the source_url's file name."`
	Filename      string    `json:"filename,omitempty" jsonschema:"Alias of name."`
	Namespace     string    `json:"namespace,omitempty" jsonschema:"Existing namespace to add this file to (to group files, e.g. a small website): the namespace UUID or URL of an earlier upload. Omit to create a new unguessable namespace; you cannot choose a new one."`
	Password      string    `json:"password,omitempty" jsonschema:"Optional password visitors must enter to open the file."`
	AllowedEmails EmailList `json:"allowed_emails,omitempty" jsonschema:"Optional: only these people can open the file, after signing in with Hack Club Auth. Exact addresses, or '@domain.com' for a whole domain. Accepts an array or a comma-/space-separated string. Preferred over a password for sharing with specific people."`
	ContentInput
}

type ReplaceInput struct {
	File string `json:"file,omitempty" jsonschema:"The file: its ID, its public URL, or namespace/name."`
	FileAliases
	NameAlias
	ExpectedVersion int `json:"expected_version,omitempty" jsonschema:"Optional: the version you read before editing (from get_file). The call fails, changing nothing, if the file has moved past it, so concurrent edits are never silently lost; then re-read, merge and retry."`
	ContentInput
}

type FileInput struct {
	File string `json:"file,omitempty" jsonschema:"The file: its ID, its public URL, or namespace/name. Deleted files can only be referenced by ID."`
	FileAliases
	NameAlias
}

type ReadInput struct {
	File string `json:"file,omitempty" jsonschema:"The file: its ID, its public URL, or namespace/name."`
	FileAliases
	NameAlias
	Version  int   `json:"version,omitempty" jsonschema:"Version number to read. Default: current."`
	MaxBytes int64 `json:"max_bytes,omitempty" jsonschema:"Refuse files larger than this (default 5 MiB, max 25 MiB). Use create_download_url for bigger files."`
}

type ListInput struct {
	Namespace string `json:"namespace,omitempty" jsonschema:"Only files in this namespace UUID."`
	Query     string `json:"query,omitempty" jsonschema:"Case-insensitive substring of the file name."`
	Q         string `json:"q,omitempty" jsonschema:"Alias of query."`
	Deleted   bool   `json:"deleted,omitempty" jsonschema:"List deleted (restorable) files instead of live ones."`
	Limit     int    `json:"limit,omitempty" jsonschema:"Max results (default 100, max 1000)."`
	Offset    int    `json:"offset,omitempty"`
}

type RollbackInput struct {
	File string `json:"file,omitempty" jsonschema:"The file: its ID, its public URL, or namespace/name."`
	FileAliases
	NameAlias
	Version int `json:"version" jsonschema:"The version number to make current again (see list_versions)."`
}

type RenameInput struct {
	File string `json:"file,omitempty" jsonschema:"The file: its ID, its public URL, or namespace/name."`
	FileAliases
	NameAlias
	NewName string `json:"new_name" jsonschema:"New file name within the same namespace. Changes the URL."`
}

type PasswordInput struct {
	File string `json:"file,omitempty" jsonschema:"The file: its ID, its public URL, or namespace/name."`
	FileAliases
	NameAlias
	Password string `json:"password" jsonschema:"The new password (max 72 bytes)."`
}

type EmailsInput struct {
	File string `json:"file,omitempty" jsonschema:"The file: its ID, its public URL, or namespace/name."`
	FileAliases
	NameAlias
	Emails EmailList `json:"emails" jsonschema:"The complete new list: email addresses, or '@domain.com' for a whole domain. Accepts an array or a comma-/space-separated string. An empty list removes the email restriction."`
}

type AccessLogInput struct {
	File string `json:"file,omitempty" jsonschema:"Only events for this file: its ID, public URL, or namespace/name. Omit for all files."`
	FileAliases
	NameAlias
	Event  string `json:"event,omitempty" jsonschema:"Only this event: view, denied, wrong_password, unlock, sign_in, sign_in_failed or expired."`
	Search string `json:"search,omitempty" jsonschema:"Case-insensitive substring of the email, IP, user agent or file name."`
	Before int64  `json:"before,omitempty" jsonschema:"Only events with an ID below this, for paging."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Max events (default 200, max 1000)."`
}

type accessLogOutput struct {
	Events []files.AccessEvent `json:"events"`
}

type RequestLogInput struct {
	File string `json:"file,omitempty" jsonschema:"Only requests for this file: its ID, public URL, or namespace/name."`
	FileAliases
	Name      string `json:"name,omitempty" jsonschema:"With namespace: alias of file, as namespace/name. Without name, namespace filters by namespace."`
	Namespace string `json:"namespace,omitempty" jsonschema:"Only requests for files in this namespace (UUID). With name: alias of file, as namespace/name."`
	Search    string `json:"search,omitempty" jsonschema:"Case-insensitive substring of the IP, user agent or file name."`
	Since     string `json:"since,omitempty" jsonschema:"Only requests at or after this RFC 3339 time."`
	Before    int64  `json:"before,omitempty" jsonschema:"Only requests with an ID below this, for paging."`
	Limit     int    `json:"limit,omitempty" jsonschema:"Max requests (default 200, max 1000)."`
}

type requestLogOutput struct {
	Requests []files.FileRequest `json:"requests"`
}

type ListeningInput struct {
	File string `json:"file,omitempty" jsonschema:"Only this file: its ID, public URL, or namespace/name."`
	FileAliases
	Name      string `json:"name,omitempty" jsonschema:"With namespace: alias of file, as namespace/name. Without name, namespace filters by namespace."`
	Namespace string `json:"namespace,omitempty" jsonschema:"Only files in this namespace (UUID), for example a podcast feed's. With name: alias of file, as namespace/name."`
	Since     string `json:"since,omitempty" jsonschema:"Only requests at or after this RFC 3339 time."`
	Buckets   int    `json:"buckets,omitempty" jsonschema:"How many equal slices coverage splits each file into (default 100)."`
}

type listeningOutput struct {
	Files []files.FileListening `json:"files"`
}

type PurgeInput struct {
	File string `json:"file,omitempty" jsonschema:"The file: its ID, its public URL, or namespace/name."`
	FileAliases
	NameAlias
	Confirm bool `json:"confirm" jsonschema:"Must be true. Purging is immediate and irreversible: all versions are destroyed."`
}

type UploadURLInput struct {
	ExpiryInput
	Name          string    `json:"name,omitempty" jsonschema:"Name for the new file. Omit to use the uploaded file's own name."`
	Filename      string    `json:"filename,omitempty" jsonschema:"Alias of name."`
	Namespace     string    `json:"namespace,omitempty" jsonschema:"Existing namespace for the new file: the namespace UUID or URL of an earlier upload. Omit for a new namespace; you cannot choose a new one."`
	Password      string    `json:"password,omitempty" jsonschema:"Optional password visitors must enter to open the new file."`
	AllowedEmails EmailList `json:"allowed_emails,omitempty" jsonschema:"Optional: only these people can open the new file, after signing in with Hack Club Auth. Exact addresses, or '@domain.com' for a whole domain. Accepts an array or a comma-/space-separated string."`
	File          string    `json:"file,omitempty" jsonschema:"To replace an existing file instead: its ID, URL or namespace/name. Its name, password and allowed emails are kept."`
	FileAliases
	ExpectedVersion int    `json:"expected_version,omitempty" jsonschema:"With file: the version you read before editing. The upload is refused if the file has moved past it by then."`
	ExpiresMinutes  int    `json:"expires_minutes,omitempty" jsonschema:"Deadline to start uploading (default 60 minutes, max 1440). Stored parts extend it until 24 hours after the latest part."`
	LocalPath       string `json:"local_path,omitempty" jsonschema:"Path on the machine that will run curl. The service uses it to fill in the returned commands. Omit to get a LOCAL_FILE placeholder."`
	ContentType     string `json:"content_type,omitempty" jsonschema:"MIME type to store the uploaded file with, for a new file or a replacement (e.g. application/geo+json). Overrides the type curl sends. Optional: detected from the name and content when omitted."`
}

type DownloadURLInput struct {
	File string `json:"file,omitempty" jsonschema:"The file: its ID, its public URL, or namespace/name."`
	FileAliases
	NameAlias
	Version        int `json:"version,omitempty" jsonschema:"Version number. Default: current."`
	ExpiresMinutes int `json:"expires_minutes,omitempty" jsonschema:"How long the URL works (default 60, max 10080)."`
}

type Empty struct{}

type readOutput struct {
	File        files.File `json:"file"`
	Version     int        `json:"version"`
	ContentType string     `json:"content_type"`
	Size        int64      `json:"size"`
	Text        string     `json:"text,omitempty"`
	Base64      string     `json:"base64,omitempty"`
}

type fileDetail struct {
	files.File
	Versions []files.Version `json:"versions"`
}

type versionsOutput struct {
	Versions []files.Version `json:"versions"`
}

type listOutput struct {
	Files []files.File `json:"files"`
}

type okOutput struct {
	OK bool `json:"ok"`
}

type uploadURLOutput struct {
	UploadURL string `json:"upload_url"`
	// SingleUse: the URL accepts one file; status remains available after completion.
	SingleUse bool      `json:"single_use"`
	ExpiresAt time.Time `json:"expires_at"`
	// URL is the file's public URL once uploaded, when the name is known.
	URL       string `json:"url,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Curl      string `json:"curl"`
	// MaxSingleRequestMB is kept for clients that use the original field.
	MaxSingleRequestMB    int    `json:"max_single_request_mb"`
	MaxSingleRequestBytes int    `json:"max_single_request_bytes"`
	MaxUploadBytes        int64  `json:"max_upload_bytes"`
	CurlChunked           string `json:"curl_chunked"`
	// Verify checks the file's URL anonymously once uploaded. Its command is
	// empty until the name is known; the upload's response then carries one.
	Verify files.Verify `json:"verify"`
}

type downloadURLOutput struct {
	DownloadURL string    `json:"download_url"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type statsOutput struct {
	files.Stats
	RetentionDays  int    `json:"retention_days"`
	MaxUploadBytes int64  `json:"max_upload_bytes"`
	BaseURL        string `json:"base_url"`
}

func New(cfg Config) *mcp.Server {
	s := &server{files: cfg.Files, auth: cfg.Auth, fetcher: cfg.Fetcher}
	days := int(cfg.Files.Retention().Hours() / 24)
	srv := mcp.NewServer(&mcp.Implementation{Name: "file-share", Title: "file-share", Version: cfg.Version}, &mcp.ServerOptions{
		Instructions: fmt.Sprintf("A personal file host at %s. Every file gets a public URL of the form %s/<namespace-uuid>/<name>; "+
			"namespaces are random UUIDs, so URLs are unguessable but anyone with the link can open the file unless it is restricted. "+
			"To share with specific people, set allowed_emails (or call set_allowed_emails): visitors sign in with Hack Club Auth and only those emails (or '@domain' entries) can open the file. "+
			"A password is the alternative for people without a Hack Club account; if a file has both, either one opens it. "+
			"For local files, start with create_upload_url and pass local_path. Set access on the grant, then run its curl or curl_chunked command without API credentials. Check get_stats.max_upload_bytes before packaging large files. "+
			"Use upload_file for small inline content (content_text or content_base64) or a public source_url. "+
			"After upload, verify the returned sha256 against your local bytes and run the returned verify.command, a curl that checks anonymous GET on the file URL and prints expected_status (200 for public files, 206 for its range GET of a public file over 25 MiB, 401 for restricted files). "+
			"Fetch file and download URLs with curl, or set a User-Agent: Cloudflare answers HTTP 403 to Python's default Python-urllib agent. "+
			"Replacing a file keeps its URL and adds a version; if another agent may also edit it, pass expected_version (the version you read) so a concurrent edit is refused instead of overwritten. Deleted files and replaced versions are kept for %d days, "+
			"during which restore_file and rollback_file can bring them back; after that they are purged. "+
			"Files are referenced by ID, URL, or namespace/name.", cfg.Files.BaseURL(), cfg.Files.BaseURL(), days),
	})
	closed := false
	readOnly := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: &closed}
	additive := &mcp.ToolAnnotations{DestructiveHint: ptr(false), OpenWorldHint: &closed}
	fetching := &mcp.ToolAnnotations{DestructiveHint: ptr(false), OpenWorldHint: ptr(true)}
	updating := &mcp.ToolAnnotations{DestructiveHint: ptr(true), IdempotentHint: true, OpenWorldHint: &closed}
	destructive := &mcp.ToolAnnotations{DestructiveHint: ptr(true), OpenWorldHint: &closed}

	add(srv, "upload_file", "Upload small inline content or fetch a public URL. Give exactly one of content_text, content_base64 or source_url. For files on disk, use create_upload_url. Omit namespace for a fresh unguessable URL; pass an existing namespace to group files. Restrict access with allowed_emails (sign in with Hack Club) or a password.", fetching, s.upload)
	add(srv, "create_upload_url",
		"Start a local upload by passing local_path and choosing access with allowed_emails or password. Omitting both allows anyone with the link to open the file. "+
			"Set name and namespace here for a new file. For a replacement, use file and expected_version from get_file. The replacement keeps the name and access settings. "+
			"Run curl up to max_single_request_bytes, or curl_chunked above that threshold. Both modes are subject to max_upload_bytes (0 means unlimited). "+
			"The grant's url is the planned file URL. Verify delivery with the file metadata returned by the upload: compare its sha256 and run its verify.command, which prints verify.expected_status. Keep upload_url and both commands private. "+
			"After interruption or HTTP 410, GET <upload_url>?status. In state done, compare the returned file's sha256 with your local file. "+
			"Rerun curl_chunked with the same bytes to resume. It skips stored parts of matching size, then polls completion through HTTP 202 to 201 or 200. "+
			"The grant expires when its start deadline passes, or 24 hours after the latest part if that is later. Completed status remains available until cleanup.", additive, s.uploadURL)
	add(srv, "replace_file", "Replace small inline content or fetch a public URL as a new version, keeping the file's URL and access settings. Use create_upload_url with file and expected_version when replacing from disk. Give exactly one of content_text, content_base64 or source_url.", fetching, s.replace)
	mcp.AddTool(srv, &mcp.Tool{Name: "read_file", Description: "Read a file's content (current or an older version). Text comes back as text, other files as base64; images are also returned as images.", Annotations: readOnly}, s.read)
	add(srv, "create_download_url", "Get a short-lived private URL for the exact bytes of a version of a file. It works even for restricted (password or email) or deleted files. "+
		"Fetch it with curl, or set a User-Agent: Cloudflare answers HTTP 403 to Python's default Python-urllib agent.", readOnly, s.downloadURL)
	add(srv, "get_file", "Get a file's details, including its version history.", readOnly, s.get)
	add(srv, "list_files", "List files, most recently changed first. Set deleted=true to list deleted files that can still be restored.", readOnly, s.list)
	add(srv, "list_versions", "List a file's retained versions, newest first, with when each will be purged.", readOnly, s.versions)
	add(srv, "rollback_file", "Make an older version current again. This adds a new version with the old content; nothing is lost.", additive, s.rollback)
	add(srv, "rename_file", "Rename a file within its namespace. This changes its URL.", updating, s.rename)
	add(srv, "delete_file", fmt.Sprintf("Delete a file. Its URL stops working immediately, but it can be restored with restore_file for %d days.", days), destructive, s.delete)
	add(srv, "restore_file", "Restore a deleted file at its original URL.", additive, s.restore)
	add(srv, "purge_file", "Permanently and immediately destroy a file and all its versions (for example something uploaded by mistake). Irreversible; requires confirm=true.", destructive, s.purge)
	add(srv, "set_expiry", "Set recoverable file expiry using expires_at or expires_in_days. Pass expires_at=null to clear it. Restore clears a passed expiry and preserves a future expiry.", updating, s.setExpiry)
	add(srv, "set_password", "Set or change the password visitors must enter to open a file. Old unlock cookies stop working.", updating, s.setPassword)
	add(srv, "remove_password", "Remove a file's password so anyone with the link can open it.", updating, s.removePassword)
	add(srv, "set_allowed_emails", "Set exactly who can open a file: visitors sign in with Hack Club Auth and must use one of these emails (or match an '@domain' entry). Replaces the whole list; an empty list removes the restriction. Takes effect immediately, including for people already signed in.", updating, s.setAllowedEmails)
	add(srv, "get_access_log", "Audit log for password- and email-protected files, newest first: who viewed them (signed-in email, IP, country, user agent, referrer), who was turned away, wrong passwords and Hack Club sign-ins. Every served file, public or not, is in get_request_log.", readOnly, s.accessLog)
	add(srv, "get_request_log", "Log of every file served (public or restricted), newest first: time, method, status, the byte range sent (range_start, bytes_sent, size), IP, country, user agent and referrer. Feed polls and podcast players show up here.", readOnly, s.requestLog)
	add(srv, "get_listening", "Per file, who fetched which parts: requests, listeners (IP plus user agent), full downloads, and coverage, the number of listeners who received each slice of the file. For a constant-bitrate MP3 a slice is the same share of the running time, so this shows which sections of a podcast episode were streamed. A player that downloads the whole episode shows full coverage whether or not it was played.", readOnly, s.listening)
	add(srv, "get_stats", "Totals (files, bytes, deleted files, namespaces), the retention window, and the upload size limit.", readOnly, s.stats)
	if s.auth != nil && !s.auth.SingleUserMode() {
		s.registerUserTools(srv, readOnly, additive, updating, destructive)
	}
	return srv
}

func add[In, Out any](srv *mcp.Server, name, description string, annotations *mcp.ToolAnnotations, handler func(context.Context, In) (Out, error)) {
	schema, err := jsonschema.For[In](inputSchemaOptions)
	if err != nil {
		panic(fmt.Sprintf("mcpserver: schema for %s: %v", name, err))
	}
	mcp.AddTool(srv, &mcp.Tool{Name: name, Description: description, Annotations: annotations, InputSchema: schema},
		func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
			out, err := handler(ctx, in)
			return nil, out, err
		})
}

func ptr[T any](v T) *T { return &v }

func client(ctx context.Context) string {
	if name := auth.ClientName(ctx); name != "" {
		return name
	}
	return "mcp"
}

// content opens the single content source in in.
func (s *server) content(ctx context.Context, in ContentInput) (body io.Reader, size int64, contentType, suggestedName string, closer func(), err error) {
	sources := 0
	for _, set := range []bool{in.ContentText != nil, in.ContentBase64 != nil, in.SourceURL != ""} {
		if set {
			sources++
		}
	}
	if sources != 1 {
		return nil, 0, "", "", nil, fmt.Errorf("%w: give exactly one of content_text, content_base64 or source_url", files.ErrInvalid)
	}
	closer = func() {}
	switch {
	case in.ContentText != nil:
		return strings.NewReader(*in.ContentText), int64(len(*in.ContentText)), in.ContentType, "", closer, nil
	case in.ContentBase64 != nil:
		data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(*in.ContentBase64))
		if err != nil {
			return nil, 0, "", "", nil, fmt.Errorf("%w: content_base64 is not valid base64: %v", files.ErrInvalid, err)
		}
		return bytes.NewReader(data), int64(len(data)), in.ContentType, "", closer, nil
	default:
		res, err := s.fetcher.Get(ctx, in.SourceURL)
		if err != nil {
			return nil, 0, "", "", nil, err
		}
		contentType = in.ContentType
		if contentType == "" {
			if cleaned, err := files.CleanContentType(res.ContentType); err == nil {
				contentType = cleaned
			}
		}
		return res.Body, res.ContentLength, contentType, res.Filename, func() { _ = res.Body.Close() }, nil
	}
}

func (s *server) upload(ctx context.Context, in UploadInput) (files.File, error) {
	var err error
	if in.Name, err = alias("name", in.Name, "filename", in.Filename); err != nil {
		return files.File{}, err
	}
	expiry, err := s.files.ResolveExpiry(in.ExpiresAt, in.ExpiresInDays)
	if err != nil {
		return files.File{}, err
	}
	body, size, contentType, suggested, closer, err := s.content(ctx, in.ContentInput)
	if err != nil {
		return files.File{}, err
	}
	defer closer()
	name := in.Name
	if name == "" {
		name = suggested
	}
	p := principal(ctx)
	if !p.IsAdmin() && in.Namespace != "" {
		ok, err := s.files.NamespaceAccessibleBy(ctx, in.Namespace, p.UserID)
		if err != nil {
			return files.File{}, err
		}
		if !ok {
			return files.File{}, fmt.Errorf("%w: namespace belongs to another user", files.ErrForbidden)
		}
	}
	f, err := s.files.Upload(ctx, files.UploadInput{
		Namespace: in.Namespace, Name: name, ContentType: contentType, Body: body, Size: size,
		Password: in.Password, AllowedEmails: in.AllowedEmails, Client: client(ctx), ExpiresAt: expiry,
		OwnerUserID: p.UserID,
	})
	if errors.Is(err, files.ErrExists) {
		return files.File{}, fmt.Errorf("%w. Choose a new name, or call get_file and replace_file with file and expected_version to replace it", err)
	}
	return f, err
}

func (s *server) replace(ctx context.Context, in ReplaceInput) (files.File, error) {
	f, err := s.resolve(ctx, in.File, in.FileAliases, in.NameAlias)
	if err != nil {
		return files.File{}, err
	}
	if err := s.files.CheckContentWrite(ctx, f, principal(ctx).IsSuperAdmin()); err != nil {
		return files.File{}, err
	}
	body, size, contentType, _, closer, err := s.content(ctx, in.ContentInput)
	if err != nil {
		return files.File{}, err
	}
	defer closer()
	return s.files.Replace(ctx, f.ID, files.ReplaceInput{ContentType: contentType, Body: body, Size: size, Client: client(ctx), ExpectedVersion: in.ExpectedVersion})
}

func (s *server) read(ctx context.Context, _ *mcp.CallToolRequest, in ReadInput) (*mcp.CallToolResult, readOutput, error) {
	f, err := s.resolve(ctx, in.File, in.FileAliases, in.NameAlias)
	if err != nil {
		return nil, readOutput{}, err
	}
	limit := in.MaxBytes
	if limit <= 0 {
		limit = defaultReadBytes
	}
	limit = min(limit, maxReadBytes)
	obj, v, err := s.files.Open(ctx, f.ID, in.Version)
	if err != nil {
		return nil, readOutput{}, err
	}
	defer obj.Close()
	if v.Size > limit {
		return nil, readOutput{}, fmt.Errorf("version %d is %d bytes, over the %d byte read limit; raise max_bytes or use create_download_url", v.Number, v.Size, limit)
	}
	data, err := io.ReadAll(io.LimitReader(obj, limit+1))
	if err != nil {
		return nil, readOutput{}, err
	}
	out := readOutput{File: f, Version: v.Number, ContentType: v.ContentType, Size: v.Size}
	mediaType, _, _ := mime.ParseMediaType(v.ContentType)
	if isText(mediaType) && utf8.Valid(data) {
		out.Text = string(data)
		return nil, out, nil
	}
	out.Base64 = base64.StdEncoding.EncodeToString(data)
	if strings.HasPrefix(mediaType, "image/") && mediaType != "image/svg+xml" && len(data) <= maxInlineImage {
		summary, _ := json.Marshal(map[string]any{"file": f, "version": v.Number, "content_type": v.ContentType, "size": v.Size})
		return &mcp.CallToolResult{Content: []mcp.Content{
			&mcp.TextContent{Text: string(summary)},
			&mcp.ImageContent{Data: data, MIMEType: mediaType},
		}}, out, nil
	}
	return nil, out, nil
}

func isText(mediaType string) bool {
	if strings.HasPrefix(mediaType, "text/") {
		return true
	}
	switch mediaType {
	case "application/json", "application/xml", "application/javascript", "image/svg+xml", "application/x-yaml", "application/toml":
		return true
	}
	return strings.HasSuffix(mediaType, "+json") || strings.HasSuffix(mediaType, "+xml")
}

func (s *server) uploadURL(ctx context.Context, in UploadURLInput) (uploadURLOutput, error) {
	var err error
	if in.Name, err = alias("name", in.Name, "filename", in.Filename); err != nil {
		return uploadURLOutput{}, err
	}
	expiry, err := s.files.ResolveExpiry(in.ExpiresAt, in.ExpiresInDays)
	if err != nil {
		return uploadURLOutput{}, err
	}
	p := principal(ctx)
	if !p.IsAdmin() && in.Namespace != "" {
		ok, err := s.files.NamespaceAccessibleBy(ctx, in.Namespace, p.UserID)
		if err != nil {
			return uploadURLOutput{}, err
		}
		if !ok {
			return uploadURLOutput{}, fmt.Errorf("%w: namespace belongs to another user", files.ErrForbidden)
		}
	}
	ttl := time.Duration(clamp(in.ExpiresMinutes, 60, 1440)) * time.Minute
	link := files.UploadLinkInput{
		Namespace: in.Namespace, Name: in.Name, Password: in.Password, AllowedEmails: in.AllowedEmails,
		Client: client(ctx), OwnerUserID: p.UserID, ExpiresAt: time.Now().Add(ttl), ExpectedVersion: in.ExpectedVersion, FileExpiresAt: expiry,
		ContentType: in.ContentType,
	}
	restricted := in.Password != "" || len(in.AllowedEmails) > 0
	ref, err := s.pickRef(ctx, in.FileAliases.refs(in.File))
	if err != nil {
		return uploadURLOutput{}, err
	}
	if ref != "" {
		f, err := s.files.Resolve(ctx, ref)
		if err != nil {
			return uploadURLOutput{}, err
		}
		if !p.IsAdmin() && f.OwnerUserID != p.UserID {
			return uploadURLOutput{}, files.ErrNotFound
		}
		if err := s.files.CheckContentWrite(ctx, f, p.IsSuperAdmin()); err != nil {
			return uploadURLOutput{}, err
		}
		link.FileID = f.ID
		restricted = f.Restricted()
	}
	created, err := s.files.CreateUploadLink(ctx, link)
	if errors.Is(err, files.ErrExists) {
		return uploadURLOutput{}, fmt.Errorf("%w. Choose a new name, or call get_file and create_upload_url with file and expected_version to replace it", err)
	}
	if err != nil {
		return uploadURLOutput{}, err
	}
	u := s.files.BaseURL() + "/upload/" + s.auth.SignUpload(created.ID, ttl)
	// The placeholder stays unquoted so existing scripts that substitute it keep working.
	field := "'file=@./LOCAL_FILE'"
	if in.LocalPath != "" {
		field = shellQuote("file=@" + in.LocalPath)
	}
	return uploadURLOutput{
		UploadURL: u, SingleUse: true, ExpiresAt: created.ExpiresAt.Truncate(time.Second),
		URL: created.URL, Namespace: created.Namespace,
		Curl:                  fmt.Sprintf("curl -sS --fail-with-body -F %s '%s'", field, u),
		MaxSingleRequestMB:    maxSingleRequestMiB,
		MaxSingleRequestBytes: maxSingleRequestMiB << 20,
		MaxUploadBytes:        s.files.MaxBytes(),
		CurlChunked:           CurlChunked(u, in.LocalPath),
		Verify:                files.VerifyFor(created.URL, restricted, -1),
	}, nil
}

// CurlChunked returns the POSIX shell command that splits localPath (or
// ./LOCAL_FILE when empty) into 20 MiB parts, uploads them to uploadURL, and
// polls ?complete=N across 202 responses until assembly finishes.
func CurlChunked(uploadURL, localPath string) string {
	local := "./LOCAL_FILE"
	if localPath != "" {
		local = shellQuote(localPath)
	}
	return fmt.Sprintf(`f=%s; u='%s'; command -v jq >/dev/null || { echo 'jq is required' >&2; exit 1; }; d=$(mktemp -d) || exit 1; curl -sS --retry 5 --retry-all-errors --fail-with-body "$u?status" >"$d/status" || { rm -rf "$d"; exit 1; }; if [ "$(jq -r .state "$d/status")" = done ]; then jq '.file + {verify}' "$d/status"; rm -rf "$d"; exit 0; fi; split -b %dm "$f" "$d/p." && n=0 && `+
		`for p in "$d"/p.*; do n=$((n+1)); size=$(wc -c <"$p"); if jq -e --argjson n "$n" --argjson size "$size" '.parts[] | select(.n == $n and .size == $size)' "$d/status" >/dev/null; then continue; fi; [ "$(jq -r .state "$d/status")" = assembling ] && continue; curl -sS --retry 5 --retry-all-errors --retry-delay 2 --fail-with-body -X PUT --upload-file "$p" "$u?part=$n" >/dev/null || { rm -rf "$d"; exit 1; }; done && `+
		`while :; do c=$(curl -sS --retry 5 --retry-all-errors --retry-delay 2 -o "$d/out" -w '%%{http_code}' -X POST -G --data-urlencode "complete=$n" --data-urlencode "name=${f##*/}" "$u") || { rm -rf "$d"; exit 1; }; [ "$c" = 202 ] || break; sleep 2; done; `+
		`cat "$d/out"; rm -rf "$d"; case "$c" in 200|201) ;; *) exit 1;; esac`, local, uploadURL, maxSingleRequestMiB)
}

// shellQuote quotes s as one single-quoted POSIX shell word.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (s *server) downloadURL(ctx context.Context, in DownloadURLInput) (downloadURLOutput, error) {
	f, err := s.resolve(ctx, in.File, in.FileAliases, in.NameAlias)
	if err != nil {
		return downloadURLOutput{}, err
	}
	ttl := time.Duration(clamp(in.ExpiresMinutes, 60, 7*1440)) * time.Minute
	return downloadURLOutput{
		DownloadURL: s.files.BaseURL() + "/download/" + s.auth.SignDownload(auth.DownloadGrant{FileID: f.ID, Version: in.Version}, ttl),
		ExpiresAt:   time.Now().Add(ttl).UTC().Truncate(time.Second),
	}, nil
}

func clamp(v, def, max int) int {
	if v <= 0 {
		return def
	}
	return min(v, max)
}

func (s *server) get(ctx context.Context, in FileInput) (fileDetail, error) {
	f, err := s.resolve(ctx, in.File, in.FileAliases, in.NameAlias)
	if err != nil {
		return fileDetail{}, err
	}
	versions, err := s.files.Versions(ctx, f.ID)
	return fileDetail{File: f, Versions: versions}, err
}

func (s *server) list(ctx context.Context, in ListInput) (listOutput, error) {
	query, err := alias("query", in.Query, "q", in.Q)
	if err != nil {
		return listOutput{}, err
	}
	opts := files.ListOptions{Namespace: in.Namespace, Query: query, Deleted: in.Deleted, Limit: in.Limit, Offset: in.Offset}
	if p := principal(ctx); !p.IsAdmin() {
		opts.OwnerUserID = p.UserID
	}
	list, err := s.files.List(ctx, opts)
	if list == nil {
		list = []files.File{}
	}
	return listOutput{Files: list}, err
}

func (s *server) versions(ctx context.Context, in FileInput) (versionsOutput, error) {
	f, err := s.resolve(ctx, in.File, in.FileAliases, in.NameAlias)
	if err != nil {
		return versionsOutput{}, err
	}
	v, err := s.files.Versions(ctx, f.ID)
	return versionsOutput{Versions: v}, err
}

func (s *server) withFile(ctx context.Context, file string, aliases FileAliases, byName NameAlias, fn func(files.File) (files.File, error)) (files.File, error) {
	f, err := s.resolve(ctx, file, aliases, byName)
	if err != nil {
		return files.File{}, err
	}
	return fn(f)
}

func (s *server) rollback(ctx context.Context, in RollbackInput) (files.File, error) {
	return s.withFile(ctx, in.File, in.FileAliases, in.NameAlias, func(f files.File) (files.File, error) {
		if err := s.files.CheckContentWrite(ctx, f, principal(ctx).IsSuperAdmin()); err != nil {
			return files.File{}, err
		}
		return s.files.Rollback(ctx, f.ID, in.Version, client(ctx))
	})
}

func (s *server) rename(ctx context.Context, in RenameInput) (files.File, error) {
	return s.withFile(ctx, in.File, in.FileAliases, in.NameAlias, func(f files.File) (files.File, error) { return s.files.Rename(ctx, f.ID, in.NewName) })
}

func (s *server) delete(ctx context.Context, in FileInput) (files.File, error) {
	return s.withFile(ctx, in.File, in.FileAliases, in.NameAlias, func(f files.File) (files.File, error) { return s.files.Delete(ctx, f.ID) })
}

func (s *server) restore(ctx context.Context, in FileInput) (files.File, error) {
	return s.withFile(ctx, in.File, in.FileAliases, in.NameAlias, func(f files.File) (files.File, error) { return s.files.Restore(ctx, f.ID) })
}

func (s *server) setPassword(ctx context.Context, in PasswordInput) (files.File, error) {
	if in.Password == "" {
		return files.File{}, errors.New("password is required; use remove_password to clear it")
	}
	return s.withFile(ctx, in.File, in.FileAliases, in.NameAlias, func(f files.File) (files.File, error) { return s.files.SetPassword(ctx, f.ID, in.Password) })
}

func (s *server) removePassword(ctx context.Context, in FileInput) (files.File, error) {
	return s.withFile(ctx, in.File, in.FileAliases, in.NameAlias, func(f files.File) (files.File, error) { return s.files.SetPassword(ctx, f.ID, "") })
}

func (s *server) setAllowedEmails(ctx context.Context, in EmailsInput) (files.File, error) {
	return s.withFile(ctx, in.File, in.FileAliases, in.NameAlias, func(f files.File) (files.File, error) { return s.files.SetAllowedEmails(ctx, f.ID, in.Emails) })
}

func (s *server) accessLog(ctx context.Context, in AccessLogInput) (accessLogOutput, error) {
	q := files.AccessQuery{Event: in.Event, Search: in.Search, Before: in.Before, Limit: in.Limit}
	if p := principal(ctx); !p.IsAdmin() {
		q.OwnerUserID = p.UserID
	}
	refs, err := in.NameAlias.refs(in.File, in.FileAliases)
	if err != nil {
		return accessLogOutput{}, err
	}
	ref, err := s.pickRef(ctx, refs)
	if err != nil {
		return accessLogOutput{}, err
	}
	if q.FileID, err = s.fileID(ctx, ref); err != nil {
		return accessLogOutput{}, err
	}
	events, err := s.files.ListAccess(ctx, q)
	if events == nil {
		events = []files.AccessEvent{}
	}
	return accessLogOutput{Events: events}, err
}

func (s *server) fileID(ctx context.Context, ref string) (string, error) {
	if id, err := uuid.Parse(strings.TrimSpace(ref)); err == nil {
		return id.String(), nil // works for purged files too
	} else if ref == "" {
		return "", nil
	}
	f, err := s.files.Resolve(ctx, ref)
	return f.ID, err
}

func parseSince(v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, errors.New("since must be an RFC 3339 time, like 2026-10-19T00:00:00Z")
	}
	return t, nil
}

func (s *server) requestLog(ctx context.Context, in RequestLogInput) (requestLogOutput, error) {
	ref, err := s.logRef(ctx, in.File, in.FileAliases, in.Namespace, in.Name)
	if err != nil {
		return requestLogOutput{}, err
	}
	id, err := s.fileID(ctx, ref)
	if err != nil {
		return requestLogOutput{}, err
	}
	since, err := parseSince(in.Since)
	if err != nil {
		return requestLogOutput{}, err
	}
	rq := files.RequestQuery{FileID: id, Namespace: logNamespace(in.Namespace, in.Name, in.File),
		Search: in.Search, Since: since, Before: in.Before, Limit: in.Limit}
	if p := principal(ctx); !p.IsAdmin() {
		rq.OwnerUserID = p.UserID
	}
	reqs, err := s.files.ListRequests(ctx, rq)
	if reqs == nil {
		reqs = []files.FileRequest{}
	}
	return requestLogOutput{Requests: reqs}, err
}

func (s *server) listening(ctx context.Context, in ListeningInput) (listeningOutput, error) {
	ref, err := s.logRef(ctx, in.File, in.FileAliases, in.Namespace, in.Name)
	if err != nil {
		return listeningOutput{}, err
	}
	id, err := s.fileID(ctx, ref)
	if err != nil {
		return listeningOutput{}, err
	}
	since, err := parseSince(in.Since)
	if err != nil {
		return listeningOutput{}, err
	}
	lq := files.ListeningQuery{FileID: id, Namespace: logNamespace(in.Namespace, in.Name, in.File),
		Since: since, Buckets: in.Buckets}
	if p := principal(ctx); !p.IsAdmin() {
		lq.OwnerUserID = p.UserID
	}
	list, err := s.files.Listening(ctx, lq)
	if list == nil {
		list = []files.FileListening{}
	}
	return listeningOutput{Files: list}, err
}

func (s *server) purge(ctx context.Context, in PurgeInput) (okOutput, error) {
	if !in.Confirm {
		return okOutput{}, errors.New("purge_file is irreversible; call again with confirm=true (or use delete_file, which can be undone)")
	}
	f, err := s.resolve(ctx, in.File, in.FileAliases, in.NameAlias)
	if err != nil {
		return okOutput{}, err
	}
	if err := s.files.PurgeFile(ctx, f.ID); err != nil {
		return okOutput{}, err
	}
	return okOutput{OK: true}, nil
}

func (s *server) stats(ctx context.Context, _ Empty) (statsOutput, error) {
	var ownerID string
	if p := principal(ctx); !p.IsAdmin() {
		ownerID = p.UserID
	}
	st, err := s.files.StatsForOwner(ctx, ownerID)
	return statsOutput{Stats: st, RetentionDays: int(s.files.Retention().Hours() / 24), MaxUploadBytes: s.files.MaxBytes(), BaseURL: s.files.BaseURL()}, err
}

func (s *server) setExpiry(ctx context.Context, in SetExpiryInput) (files.File, error) {
	if in.expiryPresent && in.ExpiresInDays != nil {
		return files.File{}, fmt.Errorf("%w: expires_at and expires_in_days are mutually exclusive", files.ErrInvalid)
	}
	if !in.expiryPresent && in.ExpiresInDays == nil {
		return files.File{}, fmt.Errorf("%w: supply expires_at or expires_in_days", files.ErrInvalid)
	}
	expiry, err := s.files.ResolveExpiry(in.ExpiresAt, in.ExpiresInDays)
	if err != nil {
		return files.File{}, err
	}
	f, err := s.resolve(ctx, in.File, in.FileAliases, in.NameAlias)
	if err != nil {
		return files.File{}, err
	}
	return s.files.SetExpiry(ctx, f.ID, expiry)
}
