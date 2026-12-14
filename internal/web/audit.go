package web

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/zachlatta/file-share/internal/files"
)

// audit records an access to a restricted file. Failures are logged and
// never block serving. Query strings are never recorded: they can carry
// passwords and tokens.
func (h *Handler) audit(r *http.Request, f files.File, event, via, email string, status, version int) {
	e := files.AccessEvent{
		FileID: f.ID, Namespace: f.Namespace, Name: f.Name, Version: version,
		Event: event, Via: via, Email: email, Status: status,
		IP: clientIP(r, h.ipHeader), UserAgent: r.UserAgent(), Referer: stripQuery(r.Referer()),
		RemoteAddr: socketIP(r), ForwardedFor: r.Header.Get("X-Forwarded-For"),
	}
	if h.ipHeader != "" {
		e.Country = r.Header.Get("CF-IPCountry") // set by Cloudflare alongside CF-Connecting-IP
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if err := h.files.RecordAccess(ctx, e); err != nil {
		h.logger.Warn("audit log write failed", "event", event, "error", err)
	}
}

// clientIP is the visitor's IP: from header when the deployment names a
// trusted proxy header and it holds a valid IP, else the socket address.
func clientIP(r *http.Request, header string) string {
	if header != "" {
		value, _, _ := strings.Cut(r.Header.Get(header), ",")
		if ip := net.ParseIP(strings.TrimSpace(value)); ip != nil {
			return ip.String()
		}
	}
	return socketIP(r)
}

func socketIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// stripQuery is how a referrer is logged: without its query string,
// fragment, user info, or the token of an /upload/ or /download/ link.
func stripQuery(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || raw == "" {
		return ""
	}
	u.RawQuery, u.Fragment, u.User = "", "", nil
	if u.Opaque != "" {
		opaque, err := url.PathUnescape(u.Opaque)
		if err != nil {
			return u.Scheme + ":"
		}
		if redacted, ok := redactLinkToken(opaque); ok {
			u.Opaque = redacted
		}
	}
	if redacted, ok := redactLinkToken(u.Path); ok {
		u.Path, u.RawPath = redacted, ""
	}
	return u.String()
}

// redactLinkToken cuts a decoded path that, once cleaned, is an upload,
// download, or user-token reveal link (any case) down to its prefix without
// the trailing bearer token segment.
func redactLinkToken(p string) (string, bool) {
	clean := path.Clean("/" + p)
	parts := strings.Split(clean[1:], "/")
	var prefix string
	switch {
	case len(parts) >= 2 && (strings.EqualFold(parts[0], "upload") || strings.EqualFold(parts[0], "download")):
		prefix = parts[0] + "/"
	case len(parts) >= 3 && strings.EqualFold(parts[0], "api") && strings.EqualFold(parts[1], "user-token"):
		prefix = parts[0] + "/" + parts[1] + "/"
	default:
		return p, false
	}
	if strings.HasPrefix(p, "/") {
		return "/" + prefix, true
	}
	return prefix, true
}

// countsAsView skips HEAD requests and the follow-up chunks of a range
// request (video seeking), so one viewing is one entry.
func countsAsView(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	rng := r.Header.Get("Range")
	return rng == "" || strings.HasPrefix(strings.ReplaceAll(rng, " ", ""), "bytes=0-")
}
