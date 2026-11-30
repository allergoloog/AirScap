package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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
	client := &http.Client{Timeout: 2 * time.Second}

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
