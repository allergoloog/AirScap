package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateKeepsSecretsWhenEmpty(t *testing.T) {
	s := NewMemoryStore()
	if err := s.Update(Settings{FTPPassword: "ftp-secret", PaperlessToken: "token-secret"}); err != nil {
		t.Fatal(err)
	}
	// The web UI sends secrets back empty; they must survive.
	if err := s.Update(Settings{SaveType: "paperless"}); err != nil {
		t.Fatal(err)
	}
	got := s.Get()
	if got.FTPPassword != "ftp-secret" || got.PaperlessToken != "token-secret" {
		t.Fatalf("secrets not kept: %+v", got)
	}
	if got.SaveType != "paperless" {
		t.Fatalf("other fields not updated: %+v", got)
	}
	// A new value replaces the stored one.
	if err := s.Update(Settings{PaperlessToken: "new-token"}); err != nil {
		t.Fatal(err)
	}
	if got := s.Get().PaperlessToken; got != "new-token" {
		t.Fatalf("token = %q, want new-token", got)
	}
}

func TestPublicHidesSecrets(t *testing.T) {
	p := Settings{FTPPassword: "ftp-secret", PaperlessToken: "token-secret", PaperlessURL: "http://p"}.Public()
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	js := string(data)
	if strings.Contains(js, "ftp-secret") || strings.Contains(js, "token-secret") {
		t.Fatalf("secret leaked: %s", js)
	}
	for _, want := range []string{`"ftpPasswordSet":true`, `"paperlessTokenSet":true`, `"paperlessUrl":"http://p"`} {
		if !strings.Contains(js, want) {
			t.Errorf("missing %s in %s", want, js)
		}
	}
	empty, _ := json.Marshal(Settings{}.Public())
	if !strings.Contains(string(empty), `"paperlessTokenSet":false`) {
		t.Errorf("unset token not reported: %s", empty)
	}
}

func TestSettingsFileIsPrivate(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(Settings{PaperlessToken: "x"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("settings.json mode = %o, want 600", perm)
	}
	// Reload from disk keeps the token.
	s2, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Get().PaperlessToken != "x" {
		t.Fatal("token not persisted")
	}
}
