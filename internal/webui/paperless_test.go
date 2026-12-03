package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mzyy94/airscap/internal/config"
)

func TestTestPaperless(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path != "/api/documents/":
			http.NotFound(w, r)
		case r.Header.Get("Authorization") != "Token good":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.Header().Set("X-Version", "2.18.0")
			w.Write([]byte(`{"count": 3, "results": [{"id": 1}]}`))
		}
	}))
	defer srv.Close()

	notPaperless := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html>router login</html>`))
	}))
	defer notPaperless.Close()

	ctx := context.Background()
	client := NoRedirectClient(2 * time.Second)

	redirector := httptest.NewServer(http.RedirectHandler(srv.URL+"/api/documents/", http.StatusFound))
	defer redirector.Close()

	tests := []struct {
		name, url, token, code string
		ok                     bool
	}{
		{"valid", srv.URL, "good", "ok", true},
		{"trailing slash", srv.URL + "/", "good", "ok", true},
		{"bad token", srv.URL, "bad", "unauthorized", false},
		{"wrong path", srv.URL + "/paperless", "good", "not_paperless", false},
		{"other web server", notPaperless.URL, "good", "not_paperless", false},
		{"no scheme", "paperless.lan:8000", "good", "invalid_url", false},
		{"unreachable", "http://127.0.0.1:1", "good", "unreachable", false},
		{"redirect not followed", redirector.URL, "good", "redirect", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := testPaperless(ctx, client, tc.url, tc.token)
			if got.Code != tc.code || got.OK != tc.ok {
				t.Fatalf("got %+v, want code %q ok %v", got, tc.code, tc.ok)
			}
			if tc.ok && got.Version != "2.18.0" {
				t.Errorf("version = %q", got.Version)
			}
		})
	}
}

func TestSameBaseURL(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"http://paperless.lan:8000", "http://paperless.lan:8000/", true},
		{" HTTP://Paperless.LAN:8000 ", "http://paperless.lan:8000", true},
		{"http://paperless.lan:8000", "https://paperless.lan:8000", false},
		{"http://paperless.lan:8000", "http://paperless.lan:8001", false},
		{"http://evil.example", "http://paperless.lan:8000", false},
		{"http://paperless.lan:8000@evil.example", "http://paperless.lan:8000", false},
		{"http://user@paperless.lan:8000", "http://user@paperless.lan:8000", false},
		{"", "", false},
	}
	for _, c := range cases {
		if got := sameBaseURL(c.a, c.b); got != c.want {
			t.Errorf("sameBaseURL(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

// The saved token must never be sent to an address other than the saved one.
func TestPaperlessTestKeepsTokenAtSavedAddress(t *testing.T) {
	var gotAuth []string
	record := func(w http.ResponseWriter, r *http.Request) {
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		w.Write([]byte(`{"count": 0}`))
	}
	saved := httptest.NewServer(http.HandlerFunc(record))
	defer saved.Close()
	other := httptest.NewServer(http.HandlerFunc(record))
	defer other.Close()

	store := config.NewMemoryStore()
	s := store.Get()
	s.PaperlessURL, s.PaperlessToken = saved.URL, "secret"
	if err := store.Update(s); err != nil {
		t.Fatal(err)
	}
	h := &handler{settings: store}
	try := func(url string) string {
		body, _ := json.Marshal(map[string]string{"url": url})
		rec := httptest.NewRecorder()
		h.handlePaperlessTest(rec, httptest.NewRequest(http.MethodPost, "/api/paperless/test", bytes.NewReader(body)))
		var res paperlessTestResult
		json.NewDecoder(rec.Body).Decode(&res)
		return res.Code
	}
	if code := try(other.URL); code != "token_required" {
		t.Errorf("other address: code %q", code)
	}
	if code := try(saved.URL + "/"); code != "ok" {
		t.Errorf("saved address: code %q", code)
	}
	if len(gotAuth) != 1 || gotAuth[0] != "Token secret" {
		t.Errorf("Authorization headers sent: %q", gotAuth)
	}
}
