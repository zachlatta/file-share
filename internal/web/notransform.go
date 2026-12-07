package web

import (
	"net/http"
	"strings"
)

// NoTransform adds no-transform to the Cache-Control of every response,
// keeping the directives a handler set. Proxies may then not rewrite the
// body: served files must match their stored SHA-256, and Cloudflare Web
// Analytics would otherwise inject a third-party script into the pages that
// take passwords, sign-ins, the admin token and the OAuth secret. Wrapping
// the whole mux means a new handler cannot miss it.
func NoTransform(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(&noTransformWriter{ResponseWriter: w}, r)
	})
}

type noTransformWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *noTransformWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		addNoTransform(w.Header())
		// 1xx responses come before the final header, which still needs it.
		w.wroteHeader = code >= 200
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *noTransformWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *noTransformWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *noTransformWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func addNoTransform(h http.Header) {
	switch cc := h.Get("Cache-Control"); {
	case cc == "":
		h.Set("Cache-Control", "no-transform")
	case !hasDirective(cc, "no-transform"):
		h.Set("Cache-Control", cc+", no-transform")
	}
}

func hasDirective(cacheControl, directive string) bool {
	for _, part := range strings.Split(cacheControl, ",") {
		if strings.EqualFold(strings.TrimSpace(part), directive) {
			return true
		}
	}
	return false
}
