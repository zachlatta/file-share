package files

import (
	"net/http"
	"strings"
)

// VerifyHashMaxBytes is the largest file whose verify command downloads the
// whole body to hash it. Above it, the command fetches the first KiB.
const VerifyHashMaxBytes = 25 << 20

// Verify is a ready anonymous check of a file's public URL, for agents. They
// otherwise hand-roll one, and Cloudflare answers Python's default
// Python-urllib User-Agent with 403 before the request reaches the service.
type Verify struct {
	// ExpectedStatus is the status Command prints when all is well: 200 for
	// a public file (206 for the range GET of a large one), 401 for a file
	// with a password or allowed emails.
	ExpectedStatus int `json:"expected_status"`
	// Command is a one-line curl that prints the status and content type
	// and, for a public file up to VerifyHashMaxBytes (or of unknown size),
	// the SHA-256 of the body. Empty until the file's URL is known.
	Command string `json:"command,omitempty"`
}

// VerifyFor builds the check for a file at url. size is -1 when not yet
// known, as for an upload grant.
func VerifyFor(url string, restricted bool, size int64) Verify {
	const status = `-w '%{http_code} %{content_type}\n'`
	var v Verify
	switch {
	case restricted:
		v.ExpectedStatus = http.StatusUnauthorized
		v.Command = "curl -sS -o /dev/null " + status + " " + shellQuote(url)
	case size > VerifyHashMaxBytes:
		v.ExpectedStatus = http.StatusPartialContent
		v.Command = "curl -sS -o /dev/null -r 0-1023 " + status + " " + shellQuote(url)
	default:
		// The status goes to stderr so only the body reaches the hash.
		v.ExpectedStatus = http.StatusOK
		v.Command = `curl -sS -w '%{stderr}%{http_code} %{content_type}\n' ` + shellQuote(url) +
			` | { sha256sum 2>/dev/null || shasum -a 256; }`
	}
	if url == "" {
		v.Command = ""
	}
	return v
}

// VerifyFile is VerifyFor an uploaded file.
func VerifyFile(f File) Verify { return VerifyFor(f.URL, f.Restricted(), f.Size) }

// shellQuote quotes s as one single-quoted POSIX shell word.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
