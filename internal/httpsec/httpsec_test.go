package httpsec

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

var ok = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })

func do(h http.Handler, r *http.Request) int {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Code
}

func TestAuth(t *testing.T) {
	a := Auth{User: "admin", Password: "s3cret", Token: "tok"}
	h := a.Middleware(ok)
	cases := []struct {
		name string
		set  func(r *http.Request)
		want int
	}{
		{"none", func(r *http.Request) {}, 401},
		{"basic ok", func(r *http.Request) { r.SetBasicAuth("admin", "s3cret") }, 204},
		{"basic wrong password", func(r *http.Request) { r.SetBasicAuth("admin", "x") }, 401},
		{"basic wrong user", func(r *http.Request) { r.SetBasicAuth("root", "s3cret") }, 401},
		{"bearer ok", func(r *http.Request) { r.Header.Set("Authorization", "Bearer tok") }, 204},
		{"bearer wrong", func(r *http.Request) { r.Header.Set("Authorization", "Bearer nope") }, 401},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/ui/", nil)
		c.set(r)
		if got := do(h, r); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/ui/", nil))
	if !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Basic") {
		t.Error("no Basic challenge")
	}

	// Without credentials configured: closed, unless explicitly disabled.
	if got := do(Auth{}.Middleware(ok), httptest.NewRequest("GET", "/", nil)); got != 503 {
		t.Errorf("unconfigured: %d, want 503", got)
	}
	if got := do(Auth{Disabled: true}.Middleware(ok), httptest.NewRequest("GET", "/", nil)); got != 204 {
		t.Errorf("disabled: %d, want 204", got)
	}
	// Token only: Basic is not accepted, even with an empty password.
	r := httptest.NewRequest("GET", "/", nil)
	r.SetBasicAuth("", "")
	if got := do(Auth{Token: "tok"}.Middleware(ok), r); got != 401 {
		t.Errorf("token-only with empty basic: %d, want 401", got)
	}
}

func TestHostAllowed(t *testing.T) {
	for host, want := range map[string]bool{
		"192.168.1.10:8080":   true,
		"[fe80::1]:8080":      true,
		"localhost:8080":      true,
		"nas.local":           true,
		"NAS.local.":          true,
		"evil.example.com":    false,
		"evil.example.com:80": false,
		"scan.home.arpa":      true, // listed below
		"":                    false,
		"192.168.1.10.nip.io": false,
		"localhost.evil.com":  false,
	} {
		if got := HostAllowed(host, []string{"scan.home.arpa"}); got != want {
			t.Errorf("%q: %v, want %v", host, got, want)
		}
	}
	h := HostCheck(nil, ok)
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "attacker.example"
	if got := do(h, r); got != http.StatusMisdirectedRequest {
		t.Errorf("rebinding host: %d", got)
	}
}

func TestSameOrigin(t *testing.T) {
	h := SameOrigin(ok)
	req := func(method, ct, origin, referer, fetchSite string) *http.Request {
		r := httptest.NewRequest(method, "http://192.168.1.10:8080/ui/api/settings", strings.NewReader("{}"))
		r.Host = "192.168.1.10:8080"
		if ct != "" {
			r.Header.Set("Content-Type", ct)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if referer != "" {
			r.Header.Set("Referer", referer)
		}
		if fetchSite != "" {
			r.Header.Set("Sec-Fetch-Site", fetchSite)
		}
		return r
	}
	cases := []struct {
		name string
		r    *http.Request
		want int
	}{
		{"GET passes", req("GET", "", "http://evil.example", "", ""), 204},
		{"same origin json", req("PUT", "application/json", "http://192.168.1.10:8080", "", "same-origin"), 204},
		{"json with charset", req("POST", "application/json; charset=utf-8", "", "", ""), 204},
		{"form post", req("POST", "application/x-www-form-urlencoded", "", "", ""), 415},
		{"text/plain", req("POST", "text/plain", "", "", ""), 415},
		{"no content type", req("POST", "", "", "", ""), 415},
		{"other origin", req("PUT", "application/json", "http://evil.example", "", ""), 403},
		{"other port", req("PUT", "application/json", "http://192.168.1.10:9999", "", ""), 403},
		{"null origin", req("PUT", "application/json", "null", "", ""), 403},
		{"cross-site fetch", req("PUT", "application/json", "", "", "cross-site"), 403},
		{"referer other host", req("PUT", "application/json", "", "http://evil.example/x", ""), 403},
		{"referer same host", req("PUT", "application/json", "", "http://192.168.1.10:8080/ui/", ""), 204},
	}
	for _, c := range cases {
		if got := do(h, c.r); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}
