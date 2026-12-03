// Package httpsec protects AirScap's HTTP server: authentication for the web
// UI, a Host header check against DNS rebinding, and a same-origin check for
// requests that change something.
package httpsec

import (
	"crypto/sha256"
	"crypto/subtle"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Auth checks HTTP Basic credentials or a bearer token. The zero value with
// Disabled false and no credentials rejects every request (fail closed).
type Auth struct {
	Disabled bool   // explicitly turned off (AIRSCAP_UI_AUTH=none)
	User     string // Basic user name
	Password string // Basic password; empty: Basic not accepted
	Token    string // bearer token; empty: bearer not accepted
}

// Configured reports whether any way to log in is set up.
func (a Auth) Configured() bool { return a.Disabled || a.Password != "" || a.Token != "" }

func equal(a, b string) bool {
	ha, hb := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// Allowed reports whether the request carries valid credentials.
func (a Auth) Allowed(r *http.Request) bool {
	if a.Disabled {
		return true
	}
	h := r.Header.Get("Authorization")
	if a.Token != "" && len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return equal(strings.TrimSpace(h[7:]), a.Token)
	}
	if a.Password != "" {
		if u, p, ok := r.BasicAuth(); ok {
			// Evaluate both, so the time taken does not tell which was wrong.
			uok, pok := equal(u, a.User), equal(p, a.Password)
			return uok && pok
		}
	}
	return false
}

// Middleware lets through only authenticated requests.
func (a Auth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.Configured() {
			http.Error(w, "web UI login is not set up: set AIRSCAP_UI_PASSWORD (or AIRSCAP_UI_PASSWORD_FILE) and AIRSCAP_DATA_DIR", http.StatusServiceUnavailable)
			return
		}
		if !a.Allowed(r) {
			w.Header().Set("WWW-Authenticate", `Basic realm="AirScap", charset="UTF-8"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// HostAllowed reports whether a Host header may be served. IP addresses,
// "localhost" and mDNS names (*.local) are always fine: a DNS rebinding
// attack needs a public DNS name that the attacker controls. Other names
// must be listed in extra (AIRSCAP_ALLOWED_HOSTS), for example the name of
// a reverse proxy.
func HostAllowed(host string, extra []string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil || host == "localhost" || strings.HasSuffix(host, ".local") {
		return true
	}
	for _, e := range extra {
		if strings.EqualFold(strings.TrimSpace(e), host) {
			return true
		}
	}
	return false
}

// HostCheck rejects requests whose Host header is not allowed.
func HostCheck(extra []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !HostAllowed(r.Host, extra) {
			http.Error(w, "host not allowed; add it to AIRSCAP_ALLOWED_HOSTS", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// SameOrigin guards requests that change something (not GET, HEAD or
// OPTIONS): the body must be JSON, which a cross-site form cannot send
// without a CORS preflight that AirScap never answers, and a browser's
// Origin (or Referer) must point at this same host.
func SameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if safeMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "application/json" {
			http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, "cross-site request", http.StatusForbidden)
			return
		}
		src := r.Header.Get("Origin")
		if src == "null" { // sandboxed frame or local file: never this page
			http.Error(w, "cross-origin request", http.StatusForbidden)
			return
		}
		if src == "" {
			src = r.Header.Get("Referer")
		}
		if src != "" {
			u, err := url.Parse(src)
			if err != nil || !strings.EqualFold(u.Host, r.Host) {
				http.Error(w, "cross-origin request", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// MaxBody limits request bodies to n bytes.
func MaxBody(n int64, next http.Handler) http.Handler {
	return http.MaxBytesHandler(next, n)
}
