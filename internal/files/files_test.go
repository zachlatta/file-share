package files

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/zachlatta/file-share/internal/blob"
	"github.com/zachlatta/file-share/internal/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

type harness struct {
	dbURL string
	svc   *Service
	blobs *blob.Memory
	flaky *flakyBlobs
	clock *clock
}

// flakyBlobs fails every Delete while failDeletes is set, as when the object
// store is down. It also counts writes to blobs/ keys that already exist
// (file bytes are immutable; chunked-upload parts may be re-sent) and runs
// optional hooks before Stat, Copy and Delete.
type flakyBlobs struct {
	*blob.Memory
	failDeletes atomic.Bool
	overwrites  atomic.Int32
	copies      atomic.Int32

	hookMu       sync.Mutex
	beforeStat   func(key string)
	beforeCopy   func(src, dst string) error
	beforeDelete func(key string)
}

func (f *flakyBlobs) hooks() (func(string), func(string, string) error, func(string)) {
	f.hookMu.Lock()
	defer f.hookMu.Unlock()
	return f.beforeStat, f.beforeCopy, f.beforeDelete
}

func (f *flakyBlobs) setHooks(stat func(string), cp func(string, string) error, del func(string)) {
	f.hookMu.Lock()
	defer f.hookMu.Unlock()
	f.beforeStat, f.beforeCopy, f.beforeDelete = stat, cp, del
}

func (f *flakyBlobs) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) error {
	if _, err := f.Memory.Stat(ctx, key); err == nil && strings.HasPrefix(key, "blobs/") {
		f.overwrites.Add(1)
	}
	return f.Memory.Put(ctx, key, r, size, contentType)
}

func (f *flakyBlobs) Stat(ctx context.Context, key string) (blob.ObjectInfo, error) {
	if hook, _, _ := f.hooks(); hook != nil {
		hook(key)
	}
	return f.Memory.Stat(ctx, key)
}

func (f *flakyBlobs) Copy(ctx context.Context, src, dst string) error {
	if _, hook, _ := f.hooks(); hook != nil {
		if err := hook(src, dst); err != nil {
			return err
		}
	}
	if _, err := f.Memory.Stat(ctx, dst); err == nil && strings.HasPrefix(dst, "blobs/") {
		f.overwrites.Add(1)
	}
	f.copies.Add(1)
	return f.Memory.Copy(ctx, src, dst)
}

func (f *flakyBlobs) Delete(ctx context.Context, key string) error {
	if _, _, hook := f.hooks(); hook != nil {
		hook(key)
	}
	if f.failDeletes.Load() {
		return errors.New("object store unavailable")
	}
	return f.Memory.Delete(ctx, key)
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx := context.Background()
	c := &clock{t: time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)}
	blobs := blob.NewMemory()
	blobs.Now = c.now
	flaky := &flakyBlobs{Memory: blobs}
	dbURL := pgtest.New(t)
	svc, err := Open(ctx, Config{
		DatabaseURL: dbURL,
		Blobs:       flaky,
		BaseURL:     "https://files.example.com",
		Retention:   30 * 24 * time.Hour,
		MaxBytes:    1 << 20,
		EmailLogin:  true,
		Now:         c.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	t.Cleanup(func() {
		if n := flaky.overwrites.Load(); n != 0 {
			t.Errorf("%d writes overwrote an existing object", n)
		}
	})
	return &harness{dbURL: dbURL, svc: svc, blobs: blobs, flaky: flaky, clock: c}
}

func (h *harness) upload(t *testing.T, ns, name, body string) File {
	t.Helper()
	f, err := h.svc.Upload(context.Background(), UploadInput{Namespace: ns, Name: name, Body: strings.NewReader(body), Size: -1, Client: "test"})
	if err != nil {
		t.Fatalf("upload %s: %v", name, err)
	}
	return f
}

func (h *harness) read(t *testing.T, f File, version int) string {
	t.Helper()
	obj, _, err := h.svc.Open(context.Background(), f.ID, version)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer obj.Close()
	data, _ := io.ReadAll(obj)
	return string(data)
}

func TestUploadCreatesUnguessableNamespace(t *testing.T) {
	h := newHarness(t)
	f := h.upload(t, "", "hello.txt", "hello world")
	ns, err := uuid.Parse(f.Namespace)
	if err != nil || ns.Version() != 4 {
		t.Fatalf("namespace %q is not a random UUID", f.Namespace)
	}
	if f.URL != "https://files.example.com/"+f.Namespace+"/hello.txt" {
		t.Fatalf("url = %q", f.URL)
	}
	if f.Size != 11 || f.Version != 1 || f.ContentType != "text/plain; charset=utf-8" || f.SHA256 != "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9" {
		t.Fatalf("file = %+v", f)
	}
	if got := h.read(t, f, 0); got != "hello world" {
		t.Fatalf("content = %q", got)
	}
	g := h.upload(t, "", "hello.txt", "other")
	if g.Namespace == f.Namespace {
		t.Fatal("two uploads without a namespace share one")
	}
	// Lookup by public path.
	got, err := h.svc.Lookup(context.Background(), f.Namespace, "hello.txt")
	if err != nil || got.ID != f.ID {
		t.Fatalf("lookup: %+v %v", got, err)
	}
}

func TestUploadIntoExistingNamespace(t *testing.T) {
	h := newHarness(t)
	a := h.upload(t, "", "index.html", "<h1>hi</h1>")
	b := h.upload(t, a.Namespace, "assets/style.css", "body{}")
	if b.Namespace != a.Namespace || b.ContentType != "text/css; charset=utf-8" {
		t.Fatalf("b = %+v", b)
	}
	if a.ContentType != "text/html; charset=utf-8" {
		t.Fatalf("html content type = %q", a.ContentType)
	}
	_, err := h.svc.Upload(context.Background(), UploadInput{Namespace: a.Namespace, Name: "index.html", Body: strings.NewReader("dup"), Size: -1})
	if !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate name: %v", err)
	}
	if _, err := h.svc.Upload(context.Background(), UploadInput{Namespace: "not-a-uuid", Name: "x", Body: strings.NewReader("x"), Size: -1}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad namespace: %v", err)
	}
	list, err := h.svc.List(context.Background(), ListOptions{Namespace: a.Namespace})
	if err != nil || len(list) != 2 {
		t.Fatalf("list namespace: %d %v", len(list), err)
	}
}

// A caller cannot pick a namespace of its own, because a chosen UUID (all
// zeros, or a non-random version) could be guessed. Only namespaces the
// server generated, which hold a file, live or deleted, are accepted.
func TestUploadNamespaceMustExist(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	for _, ns := range []string{uuid.NewString(), "00000000-0000-0000-0000-000000000000"} {
		_, err := h.svc.Upload(ctx, UploadInput{Namespace: ns, Name: "x.txt", Body: strings.NewReader("x"), Size: -1})
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "omit namespace") {
			t.Fatalf("unknown namespace %s: %v", ns, err)
		}
	}
	_, err := h.svc.Upload(ctx, UploadInput{Namespace: "my-review-shots", Name: "x.txt", Body: strings.NewReader("x"), Size: -1})
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "omit namespace") {
		t.Fatalf("non-UUID namespace: %v", err)
	}
	if _, err := h.svc.CreateUploadLink(ctx, UploadLinkInput{Namespace: uuid.NewString(), ExpiresAt: h.clock.t.Add(time.Hour)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("upload link to unknown namespace: %v", err)
	}

	// The namespace's URL, or any file URL in it, names it too.
	a := h.upload(t, "", "index.html", "<h1>hi</h1>")
	for i, ns := range []string{a.URL, "https://files.example.com/" + a.Namespace + "/", strings.ToUpper(a.Namespace), a.Namespace + "/"} {
		f := h.upload(t, ns, fmt.Sprintf("by-url-%d.txt", i), "x")
		if f.Namespace != a.Namespace {
			t.Fatalf("%q: namespace %s, want %s", ns, f.Namespace, a.Namespace)
		}
	}
	if _, err := h.svc.Upload(ctx, UploadInput{Namespace: "https://elsewhere.example/" + a.Namespace + "/", Name: "y.txt", Body: strings.NewReader("y"), Size: -1}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("another host's URL: %v", err)
	}

	// A namespace whose only file is soft-deleted still exists.
	b := h.upload(t, "", "only.txt", "x")
	if _, err := h.svc.Delete(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	if f := h.upload(t, b.Namespace, "again.txt", "x"); f.Namespace != b.Namespace {
		t.Fatalf("namespace of a deleted file: %+v", f)
	}

	// A namespace created by CreateUploadLink is accepted before the first
	// link completes, so multi-file sets can create links in one namespace.
	link, err := h.svc.CreateUploadLink(ctx, UploadLinkInput{Name: "part-01.zip", ExpiresAt: h.clock.t.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	link2, err := h.svc.CreateUploadLink(ctx, UploadLinkInput{Namespace: link.Namespace, Name: "part-02.zip", ExpiresAt: h.clock.t.Add(time.Hour)})
	if err != nil || link2.Namespace != link.Namespace {
		t.Fatalf("second upload link in pending namespace: %+v %v", link2, err)
	}
	if f := h.upload(t, link.URL, "manifest.json", "{}"); f.Namespace != link.Namespace {
		t.Fatalf("upload into pending link namespace by URL: %+v", f)
	}
}

func TestNameValidation(t *testing.T) {
	h := newHarness(t)
	for _, bad := range []string{"", "/abs", "a/../b", "a//b", "./x", "trailing/", "back\\slash", "nul\x00", strings.Repeat("a", 256), ".", ".."} {
		_, err := h.svc.Upload(context.Background(), UploadInput{Name: bad, Body: strings.NewReader("x"), Size: -1})
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("name %q accepted: %v", bad, err)
		}
	}
	h.upload(t, "", "dir/sub/photo of me.jpg", "x")
	h.upload(t, "", "ünïcødé.txt", "x")
}

func TestMaxBytes(t *testing.T) {
	h := newHarness(t)
	_, err := h.svc.Upload(context.Background(), UploadInput{Name: "big.bin", Body: strings.NewReader(strings.Repeat("x", 1<<20+1)), Size: -1})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize upload: %v", err)
	}
	if keys := h.blobs.Keys(); len(keys) != 0 {
		t.Fatalf("oversize upload left blobs %v", keys)
	}
}

func TestReplaceKeepsVersionHistory(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	f := h.upload(t, "", "notes.md", "v1")
	h.clock.t = h.clock.t.Add(time.Hour)
	f2, err := h.svc.Replace(ctx, f.ID, ReplaceInput{Body: strings.NewReader("version two"), Size: -1, Client: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if f2.ID != f.ID || f2.URL != f.URL || f2.Version != 2 || f2.Size != 11 {
		t.Fatalf("replaced = %+v", f2)
	}
	if h.read(t, f2, 0) != "version two" || h.read(t, f2, 1) != "v1" {
		t.Fatal("version contents wrong")
	}
	versions, err := h.svc.Versions(ctx, f.ID)
	if err != nil || len(versions) != 2 {
		t.Fatalf("versions: %+v %v", versions, err)
	}
	if !versions[0].Current || versions[0].Number != 2 || versions[1].Current || versions[1].PurgeAt == nil {
		t.Fatalf("versions = %+v", versions)
	}
	if want := h.clock.t.Add(30 * 24 * time.Hour); !versions[1].PurgeAt.Equal(want) {
		t.Fatalf("purge at %v, want %v", versions[1].PurgeAt, want)
	}

	// Roll back to v1: becomes v3 with v1's bytes; history is preserved.
	f3, err := h.svc.Rollback(ctx, f.ID, 1, "test")
	if err != nil {
		t.Fatal(err)
	}
	if f3.Version != 3 || h.read(t, f3, 0) != "v1" {
		t.Fatalf("rollback = %+v", f3)
	}
	versions, _ = h.svc.Versions(ctx, f.ID)
	if len(versions) != 3 || !strings.Contains(versions[0].Note, "v1") {
		t.Fatalf("versions after rollback = %+v", versions)
	}
	if _, err := h.svc.Rollback(ctx, f.ID, 9, "test"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rollback to missing version: %v", err)
	}
}

func TestDeleteAndRestore(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	f := h.upload(t, "", "report.pdf", "%PDF-1.4 fake")
	deleted, err := h.svc.Delete(ctx, f.ID)
	if err != nil || deleted.DeletedAt == nil || deleted.PurgeAt == nil {
		t.Fatalf("delete: %+v %v", deleted, err)
	}
	if _, err := h.svc.Lookup(ctx, f.Namespace, "report.pdf"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted file still served: %v", err)
	}
	live, _ := h.svc.List(ctx, ListOptions{})
	trash, _ := h.svc.List(ctx, ListOptions{Deleted: true})
	if len(live) != 0 || len(trash) != 1 {
		t.Fatalf("live=%d trash=%d", len(live), len(trash))
	}
	if _, err := h.svc.Delete(ctx, f.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double delete: %v", err)
	}
	if _, err := h.svc.Replace(ctx, f.ID, ReplaceInput{Body: strings.NewReader("x"), Size: -1}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replace deleted: %v", err)
	}

	restored, err := h.svc.Restore(ctx, f.ID)
	if err != nil || restored.DeletedAt != nil {
		t.Fatalf("restore: %+v %v", restored, err)
	}
	if got, err := h.svc.Lookup(ctx, f.Namespace, "report.pdf"); err != nil || got.ID != f.ID {
		t.Fatalf("restored lookup: %v", err)
	}

	// Restoring onto a name now used by another file conflicts.
	_, _ = h.svc.Delete(ctx, f.ID)
	h.upload(t, f.Namespace, "report.pdf", "new one")
	if _, err := h.svc.Restore(ctx, f.ID); !errors.Is(err, ErrExists) {
		t.Fatalf("restore over live name: %v", err)
	}
}

func TestPurgeEnforcesRetention(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	kept := h.upload(t, "", "kept.txt", "a1")
	_, _ = h.svc.Replace(ctx, kept.ID, ReplaceInput{Body: strings.NewReader("a2"), Size: -1})
	gone := h.upload(t, "", "gone.txt", "b1")
	_, _ = h.svc.Delete(ctx, gone.ID)
	rolled := h.upload(t, "", "rolled.txt", "c1")
	_, _ = h.svc.Replace(ctx, rolled.ID, ReplaceInput{Body: strings.NewReader("c2"), Size: -1})
	_, _ = h.svc.Rollback(ctx, rolled.ID, 1, "") // v3 shares v1's blob

	// Rollback reuses v1's blob, so there are 5 distinct blobs: a1 a2 b1 c1 c2.
	if n := len(h.blobs.Keys()); n != 5 {
		t.Fatalf("blobs before purge = %d", n)
	}

	// Nothing is purged inside the window.
	h.clock.t = h.clock.t.Add(29 * 24 * time.Hour)
	res, err := h.svc.Purge(ctx)
	if err != nil || res.Files != 0 || res.Versions != 0 {
		t.Fatalf("early purge: %+v %v", res, err)
	}

	h.clock.t = h.clock.t.Add(2 * 24 * time.Hour)
	res, err = h.svc.Purge(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// gone.txt (1 file, 1 version), kept v1, rolled v2 and v1 (v1's blob is still used by v3).
	if res.Files != 1 || res.Versions != 4 {
		t.Fatalf("purge result = %+v", res)
	}
	if _, err := h.svc.Get(ctx, gone.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("purged file still exists: %v", err)
	}
	if h.read(t, kept, 0) != "a2" || h.read(t, rolled, 0) != "c1" {
		t.Fatal("current versions damaged by purge")
	}
	if n := len(h.blobs.Keys()); n != 2 {
		t.Fatalf("blobs after purge = %d, want 2 (a2, c1)", n)
	}
	vs, _ := h.svc.Versions(ctx, rolled.ID)
	if len(vs) != 1 || vs[0].Number != 3 {
		t.Fatalf("rolled versions = %+v", vs)
	}
}

func TestPermanentDelete(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	f := h.upload(t, "", "secret.txt", "oops")
	_, _ = h.svc.Replace(ctx, f.ID, ReplaceInput{Body: strings.NewReader("oops2"), Size: -1})
	if err := h.svc.PurgeFile(ctx, f.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Get(ctx, f.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get after purge: %v", err)
	}
	if n := len(h.blobs.Keys()); n != 0 {
		t.Fatalf("blobs left: %d", n)
	}
}

func TestPasswords(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	f, err := h.svc.Upload(ctx, UploadInput{Name: "private.txt", Body: strings.NewReader("shh"), Size: -1, Password: "hunter22"})
	if err != nil || !f.HasPassword {
		t.Fatalf("upload with password: %+v %v", f, err)
	}
	if !h.svc.CheckPassword(f, "hunter22") || h.svc.CheckPassword(f, "wrong") || h.svc.CheckPassword(f, "") {
		t.Fatal("password check wrong")
	}
	f, err = h.svc.SetPassword(ctx, f.ID, "")
	if err != nil || f.HasPassword || !h.svc.CheckPassword(f, "") {
		t.Fatalf("clear password: %+v %v", f, err)
	}
	f, err = h.svc.SetPassword(ctx, f.ID, "new-pass")
	if err != nil || !f.HasPassword || !h.svc.CheckPassword(f, "new-pass") {
		t.Fatalf("set password: %+v %v", f, err)
	}
	if f.PasswordStamp == "" {
		t.Fatal("password stamp missing")
	}
	// Passwords survive replace.
	f, _ = h.svc.Replace(ctx, f.ID, ReplaceInput{Body: strings.NewReader("v2"), Size: -1})
	if !f.HasPassword {
		t.Fatal("replace dropped password")
	}
}

func TestAllowedEmails(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	f, err := h.svc.Upload(ctx, UploadInput{Name: "plan.pdf", Body: strings.NewReader("x"), Size: -1,
		AllowedEmails: []string{" Zach@HackClub.com", "@Example.org", "zach@hackclub.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.AllowedEmails, []string{"@example.org", "zach@hackclub.com"}) || !f.Restricted() {
		t.Fatalf("allowed emails = %q", f.AllowedEmails)
	}
	for email, want := range map[string]bool{
		"zach@hackclub.com": true, "ZACH@hackclub.com": true, "anyone@example.org": true,
		"other@hackclub.com": false, "x@sub.example.org": false, "x@notexample.org": false, "": false,
	} {
		if got := f.AllowsEmail(email); got != want {
			t.Errorf("AllowsEmail(%q) = %v, want %v", email, got, want)
		}
	}
	// Restrictions survive replace and are visible on reload.
	f, _ = h.svc.Replace(ctx, f.ID, ReplaceInput{Body: strings.NewReader("v2"), Size: -1})
	if len(f.AllowedEmails) != 2 {
		t.Fatalf("replace dropped emails: %q", f.AllowedEmails)
	}
	f, err = h.svc.SetAllowedEmails(ctx, f.ID, []string{"friend@gmail.com"})
	if err != nil || !slices.Equal(f.AllowedEmails, []string{"friend@gmail.com"}) || f.AllowsEmail("zach@hackclub.com") {
		t.Fatalf("set emails: %q %v", f.AllowedEmails, err)
	}
	f, err = h.svc.SetAllowedEmails(ctx, f.ID, nil)
	if err != nil || len(f.AllowedEmails) != 0 || f.Restricted() || f.AllowsEmail("friend@gmail.com") {
		t.Fatalf("clear emails: %q %v", f.AllowedEmails, err)
	}
	for _, bad := range []string{"not-an-email", "a@b", "two@@x.com", "sp ace@x.com", "@", "a@.com", "<a@b.com>"} {
		if _, err := h.svc.SetAllowedEmails(ctx, f.ID, []string{bad}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
}

func TestAllowedEmailsNeedEmailLogin(t *testing.T) {
	svc, err := Open(context.Background(), Config{DatabaseURL: pgtest.New(t), Blobs: blob.NewMemory(), BaseURL: "https://files.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	_, err = svc.Upload(context.Background(), UploadInput{Name: "a.txt", Body: strings.NewReader("x"), Size: -1, AllowedEmails: []string{"zach@hackclub.com"}})
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "HCA_CLIENT_ID") {
		t.Fatalf("upload without email login: %v", err)
	}
}

func TestRename(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	f := h.upload(t, "", "draft.txt", "x")
	h.upload(t, f.Namespace, "taken.txt", "y")
	if _, err := h.svc.Rename(ctx, f.ID, "taken.txt"); !errors.Is(err, ErrExists) {
		t.Fatalf("rename onto existing: %v", err)
	}
	r, err := h.svc.Rename(ctx, f.ID, "final.txt")
	if err != nil || r.Name != "final.txt" || !strings.HasSuffix(r.URL, "/final.txt") {
		t.Fatalf("rename: %+v %v", r, err)
	}
}

func TestResolve(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	f := h.upload(t, "", "a b.txt", "x")
	for _, ref := range []string{f.ID, f.URL, "https://files.example.com/" + f.Namespace + "/a%20b.txt", f.Namespace + "/a b.txt"} {
		got, err := h.svc.Resolve(ctx, ref)
		if err != nil || got.ID != f.ID {
			t.Errorf("resolve %q: %v", ref, err)
		}
	}
	if _, err := h.svc.Resolve(ctx, uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resolve missing: %v", err)
	}
	// Deleted files resolve by ID (to restore them).
	_, _ = h.svc.Delete(ctx, f.ID)
	if got, err := h.svc.Resolve(ctx, f.ID); err != nil || got.DeletedAt == nil {
		t.Fatalf("resolve deleted by id: %v", err)
	}
}

func TestListSearchAndStats(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.upload(t, "", "cat.png", "meow")
	h.clock.t = h.clock.t.Add(time.Minute)
	h.upload(t, "", "dog.png", "woof!")
	list, _ := h.svc.List(ctx, ListOptions{Query: "dog"})
	if len(list) != 1 || list[0].Name != "dog.png" {
		t.Fatalf("search = %+v", list)
	}
	all, _ := h.svc.List(ctx, ListOptions{})
	if len(all) != 2 || all[0].Name != "dog.png" {
		t.Fatalf("list should be newest first: %+v", all)
	}
	stats, err := h.svc.Stats(ctx)
	if err != nil || stats.Files != 2 || stats.Bytes != 9 {
		t.Fatalf("stats = %+v %v", stats, err)
	}
	names := []string{}
	for _, f := range all {
		names = append(names, f.Name)
	}
	if !slices.Contains(names, "cat.png") {
		t.Fatal("cat missing")
	}
}

func TestChunkedUploads(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	const key = "0123456789abcdef0123456789abcdef"
	for i, chunk := range []string{"alpha-", "beta-", "gamma"} {
		if _, err := h.svc.PutPart(ctx, key, i+1, strings.NewReader(chunk), -1); err != nil {
			t.Fatalf("part %d: %v", i+1, err)
		}
	}
	if _, err := h.svc.PutPart(ctx, key, 0, strings.NewReader("x"), -1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("part 0: %v", err)
	}
	if _, err := h.svc.PutPart(ctx, "../evil", 1, strings.NewReader("x"), -1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad key: %v", err)
	}
	// Completing with a missing part fails and keeps the parts.
	_, err := h.svc.CompleteParts(ctx, key, 4, func(context.Context, io.Reader) (File, error) {
		t.Fatal("assembled with a missing part")
		return File{}, nil
	})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing part: %v", err)
	}
	f, err := h.svc.CompleteParts(ctx, key, 3, func(ctx context.Context, r io.Reader) (File, error) {
		return h.svc.Upload(ctx, UploadInput{Name: "joined.txt", Body: r, Size: -1})
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := h.read(t, f, 0); got != "alpha-beta-gamma" || f.Size != 16 {
		t.Fatalf("assembled = %q (%d bytes)", got, f.Size)
	}
	if n := len(h.blobs.Keys()); n != 1 {
		t.Fatalf("parts not cleaned up: %v", h.blobs.Keys())
	}
}

func TestPurgeRemovesAbandonedParts(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if _, err := h.svc.PutPart(ctx, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 1, strings.NewReader("orphan"), -1); err != nil {
		t.Fatal(err)
	}
	h.clock.t = h.clock.t.Add(23 * time.Hour)
	if res, _ := h.svc.Purge(ctx); res.Parts != 0 {
		t.Fatalf("fresh part purged: %+v", res)
	}
	h.clock.t = h.clock.t.Add(2 * time.Hour)
	res, err := h.svc.Purge(ctx)
	if err != nil || res.Parts != 1 || len(h.blobs.Keys()) != 0 {
		t.Fatalf("stale part not purged: %+v %v %v", res, err, h.blobs.Keys())
	}
}

// A purge_file whose blob deletes fail (storage down) has already removed the
// versions rows, so nothing references the bytes any more. The hourly purge
// finds them by listing the store and removes them once the grace period has
// passed.
func TestPurgeSweepsBlobsLeftByFailedPurgeFile(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	f := h.upload(t, "", "leak.txt", "secret v1")
	if _, err := h.svc.Replace(ctx, f.ID, ReplaceInput{Body: strings.NewReader("secret v2"), Size: -1}); err != nil {
		t.Fatal(err)
	}
	h.flaky.failDeletes.Store(true)
	if err := h.svc.PurgeFile(ctx, f.ID); err == nil {
		t.Fatal("purge with storage down reported success")
	}
	if n := len(h.blobs.Keys()); n != 2 {
		t.Fatalf("blobs after failed delete = %d, want 2", n)
	}
	if err := h.svc.PurgeFile(ctx, f.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second purge_file: %v", err)
	}
	h.flaky.failDeletes.Store(false)

	res, err := h.svc.Purge(ctx)
	if err != nil || res.Orphans != 0 || len(h.blobs.Keys()) != 2 {
		t.Fatalf("orphans swept inside the grace period: %+v %v %v", res, err, h.blobs.Keys())
	}
	h.clock.t = h.clock.t.Add(25 * time.Hour)
	res, err = h.svc.Purge(ctx)
	if err != nil || res.Orphans != 2 || len(h.blobs.Keys()) != 0 {
		t.Fatalf("orphans not swept: %+v %v %v", res, err, h.blobs.Keys())
	}
}

// An upload has run Put but not yet inserted its versions row: its blob is
// unreferenced but must survive until the grace period passes. Keys outside
// blobs/ are never touched by the sweep.
func TestPurgeKeepsFreshOrphans(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	stray := "blobs/" + uuid.NewString()
	for _, key := range []string{stray, "other/keep"} {
		if err := h.blobs.Put(ctx, key, strings.NewReader("x"), 1, "text/plain"); err != nil {
			t.Fatal(err)
		}
	}
	h.clock.t = h.clock.t.Add(23 * time.Hour)
	res, err := h.svc.Purge(ctx)
	if err != nil || res.Orphans != 0 || len(h.blobs.Keys()) != 2 {
		t.Fatalf("fresh orphan swept: %+v %v %v", res, err, h.blobs.Keys())
	}
	h.clock.t = h.clock.t.Add(2 * time.Hour)
	res, err = h.svc.Purge(ctx)
	if err != nil || res.Orphans != 1 || !slices.Equal(h.blobs.Keys(), []string{"other/keep"}) {
		t.Fatalf("stale orphan not swept: %+v %v %v", res, err, h.blobs.Keys())
	}
}

// Blobs referenced by a live version, a replaced version still inside
// retention, or a rollback that shares an older version's blob are kept.
func TestPurgeKeepsReferencedBlobs(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	live := h.upload(t, "", "live.txt", "a1")
	replaced := h.upload(t, "", "replaced.txt", "b1")
	if _, err := h.svc.Replace(ctx, replaced.ID, ReplaceInput{Body: strings.NewReader("b2"), Size: -1}); err != nil {
		t.Fatal(err)
	}
	rolled := h.upload(t, "", "rolled.txt", "c1")
	if _, err := h.svc.Replace(ctx, rolled.ID, ReplaceInput{Body: strings.NewReader("c2"), Size: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Rollback(ctx, rolled.ID, 1, ""); err != nil {
		t.Fatal(err)
	}
	before := len(h.blobs.Keys())
	h.clock.t = h.clock.t.Add(25 * time.Hour)
	res, err := h.svc.Purge(ctx)
	if err != nil || res.Orphans != 0 || len(h.blobs.Keys()) != before {
		t.Fatalf("referenced blobs swept: %+v %v %d -> %d", res, err, before, len(h.blobs.Keys()))
	}
	if h.read(t, live, 0) != "a1" || h.read(t, replaced, 1) != "b1" || h.read(t, rolled, 0) != "c1" {
		t.Fatal("referenced content damaged by the sweep")
	}

	// After retention, the rollback's shared blob is still referenced by v3.
	h.clock.t = h.clock.t.Add(31 * 24 * time.Hour)
	if res, err = h.svc.Purge(ctx); err != nil || res.Orphans != 0 || h.read(t, rolled, 0) != "c1" {
		t.Fatalf("purge after retention: %+v %v", res, err)
	}
}

// Two agents editing the same file: the later replace names the version it
// started from and is refused once the file has moved on, instead of
// silently dropping the other agent's work.
func TestReplaceWithExpectedVersion(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	f := h.upload(t, "", "db.duckdb", "v1")
	f, err := h.svc.Replace(ctx, f.ID, ReplaceInput{Body: strings.NewReader("v2 from agent A"), Size: -1, ExpectedVersion: 1})
	if err != nil || f.Version != 2 {
		t.Fatalf("replace at the expected version: %+v %v", f, err)
	}
	blobsBefore := len(h.blobs.Keys())
	_, err = h.svc.Replace(ctx, f.ID, ReplaceInput{Body: strings.NewReader("v2 from agent B"), Size: -1, ExpectedVersion: 1})
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "version 2") {
		t.Fatalf("stale replace: %v", err)
	}
	if got := h.read(t, f, 0); got != "v2 from agent A" {
		t.Fatalf("current content = %q", got)
	}
	if len(h.blobs.Keys()) != blobsBefore {
		t.Fatal("the refused upload left its blob behind")
	}
	// Zero means "don't check".
	if f, err = h.svc.Replace(ctx, f.ID, ReplaceInput{Body: strings.NewReader("v3"), Size: -1}); err != nil || f.Version != 3 {
		t.Fatalf("unchecked replace: %+v %v", f, err)
	}
}

func TestExpiryPurgeAndRestore(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	due := h.clock.t.Add(time.Minute)
	future := due.Add(time.Hour)
	expired, err := h.svc.Upload(ctx, UploadInput{Name: "expired.txt", Body: strings.NewReader("data"), Size: -1, ExpiresAt: &due})
	if err != nil {
		t.Fatal(err)
	}
	live := h.upload(t, "", "live.txt", "live")
	if _, err := h.svc.SetExpiry(ctx, live.ID, &future); err != nil {
		t.Fatal(err)
	}
	h.clock.t = due
	for range 2 {
		if _, err := h.svc.Purge(ctx); err != nil {
			t.Fatal(err)
		}
	}
	expired, err = h.svc.Get(ctx, expired.ID)
	if err != nil || expired.DeletedAt == nil || !expired.DeletedAt.Equal(due) {
		t.Fatalf("expired: %+v %v", expired, err)
	}
	events, err := h.svc.ListAccess(ctx, AccessQuery{FileID: expired.ID, Event: "expired"})
	if err != nil || len(events) != 1 {
		t.Fatalf("events: %+v %v", events, err)
	}
	live, err = h.svc.Get(ctx, live.ID)
	if err != nil || live.DeletedAt != nil {
		t.Fatalf("live: %+v %v", live, err)
	}
	expired, err = h.svc.Restore(ctx, expired.ID)
	if err != nil || expired.ExpiresAt != nil || expired.DeletedAt != nil {
		t.Fatalf("restore: %+v %v", expired, err)
	}
	if _, err := h.svc.Delete(ctx, live.ID); err != nil {
		t.Fatal(err)
	}
	live, err = h.svc.Restore(ctx, live.ID)
	if err != nil || live.ExpiresAt == nil || !live.ExpiresAt.Equal(future) {
		t.Fatalf("future restore: %+v %v", live, err)
	}
}

func TestExpiryOptions(t *testing.T) {
	h := newHarness(t)
	good := "2027-01-02T03:04:05-05:00"
	bad := "tomorrow"
	one, zero, negative, huge := 1, 0, -1, int(^uint(0)>>1)
	for _, tt := range []struct {
		at    *string
		days  *int
		valid bool
	}{
		{nil, nil, true}, {&good, nil, true}, {nil, &one, true}, {&bad, nil, false}, {&good, &one, false}, {nil, &zero, false}, {nil, &negative, false}, {nil, &huge, false},
	} {
		got, err := h.svc.ResolveExpiry(tt.at, tt.days)
		if (err == nil) != tt.valid {
			t.Fatalf("options %+v: %v", tt, err)
		}
		if tt.days == &one && tt.at == nil && (got == nil || !got.Equal(h.clock.t.Add(24*time.Hour))) {
			t.Fatalf("relative expiry: %v", got)
		}
	}
	ctx := context.Background()
	f := h.upload(t, "", "cleared.txt", "data")
	due := h.clock.t.Add(time.Minute)
	if _, err := h.svc.SetExpiry(ctx, f.ID, &due); err != nil {
		t.Fatal(err)
	}
	if f, err := h.svc.SetExpiry(ctx, f.ID, nil); err != nil || f.ExpiresAt != nil {
		t.Fatalf("clear: %+v %v", f, err)
	}
}

func TestExpiryStartsRetentionAtPurge(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	due := h.clock.t.Add(time.Minute)
	f, err := h.svc.Upload(ctx, UploadInput{Name: "retained.txt", Body: strings.NewReader("data"), Size: -1, ExpiresAt: &due})
	if err != nil {
		t.Fatal(err)
	}
	// A delayed purge must not consume the recovery window.
	h.clock.t = due.Add(60 * 24 * time.Hour)
	if _, err := h.svc.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	f, err = h.svc.Get(ctx, f.ID)
	if err != nil || f.DeletedAt == nil || !f.DeletedAt.Equal(h.clock.t) || h.read(t, f, 0) != "data" {
		t.Fatalf("retained: %+v %v", f, err)
	}
	h.clock.t = h.clock.t.Add(30 * 24 * time.Hour)
	if _, err := h.svc.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Get(ctx, f.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("purge after retention: %v", err)
	}
}

// One grant must not store more than the per-file cap in parts: the parts'
// running total is checked as each part arrives, not only at completion.
func TestChunkedUploadTotalIsCapped(t *testing.T) {
	h := newHarness(t) // MaxBytes 1 MiB
	ctx := context.Background()
	const key = "fedcba9876543210fedcba9876543210"
	stored := func() map[string]bool {
		have := map[string]bool{}
		for _, k := range h.blobs.Keys() {
			have[k] = true
		}
		return have
	}
	put := func(n, size int, known bool) (int64, error) {
		declared := int64(-1)
		if known {
			declared = int64(size)
		}
		return h.svc.PutPart(ctx, key, n, strings.NewReader(strings.Repeat("x", size)), declared)
	}
	if _, err := put(1, 600<<10, false); err != nil {
		t.Fatal(err)
	}
	for _, known := range []bool{false, true} {
		_, err := put(2, 500<<10, known)
		if !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), "1 MiB") {
			t.Fatalf("over the cap (size known %v): %v", known, err)
		}
		if stored()[partKey(key, 2)] {
			t.Fatalf("refused part was stored (size known %v)", known)
		}
	}
	// Re-sending a part counts only its new size.
	if _, err := put(1, 100<<10, false); err != nil {
		t.Fatalf("smaller re-send: %v", err)
	}
	if _, err := put(2, 500<<10, false); err != nil {
		t.Fatalf("under the cap after re-send: %v", err)
	}
	if _, err := put(2, 924<<10, true); err != nil {
		t.Fatalf("exactly the cap: %v", err)
	}
	if _, err := put(3, 1, false); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("one byte over: %v", err)
	}
	f, err := h.svc.CompleteParts(ctx, key, 2, func(ctx context.Context, r io.Reader) (File, error) {
		return h.svc.Upload(ctx, UploadInput{Name: "joined.bin", Body: r, Size: -1})
	})
	if err != nil || f.Size != 1<<20 {
		t.Fatalf("complete at the cap: %+v %v", f, err)
	}
}

// Parts sent in parallel cannot together slip past the cap.
func TestChunkedUploadCapHoldsForParallelParts(t *testing.T) {
	h := newHarness(t) // MaxBytes 1 MiB
	ctx := context.Background()
	const key = "00112233445566778899aabbccddeeff"
	var wg sync.WaitGroup
	for n := 1; n <= 4; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = h.svc.PutPart(ctx, key, n, strings.NewReader(strings.Repeat("x", 400<<10)), -1)
		}()
	}
	wg.Wait()
	objects, err := h.blobs.List(ctx, "uploads/"+key+"/")
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, obj := range objects {
		total += obj.Size
	}
	if total > 1<<20 {
		t.Fatalf("parallel parts stored %d bytes, over the 1 MiB cap", total)
	}
}
