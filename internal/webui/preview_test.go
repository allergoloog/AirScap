package webui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/mzyy94/airscap/internal/config"
	"github.com/mzyy94/airscap/internal/scanner"
	"github.com/mzyy94/airscap/internal/vens"
)

func TestSendPreview(t *testing.T) {
	dir := t.TempDir()
	store := config.NewMemoryStore()
	s := store.Get()
	s.SaveType, s.SavePath, s.Format = "local", dir, "image/jpeg"
	if err := store.Update(s); err != nil {
		t.Fatal(err)
	}
	h := &handler{settings: store, scanStatus: &scanner.ScanJobStatus{}, scanGuard: scanner.NewScanGuard(time.Minute)}
	h.preview = &keptPreview{id: "abc", pages: []vens.Page{{JPEG: []byte{0xff, 0xd8, 0xff}}}, at: time.Now()}

	send := func(id string) int {
		body, _ := json.Marshal(map[string]string{"previewId": id})
		rec := httptest.NewRecorder()
		h.handleSendPreview(rec, httptest.NewRequest(http.MethodPost, "/api/scan/preview/send", bytes.NewReader(body)))
		return rec.Code
	}
	if code := send("other"); code != http.StatusGone {
		t.Errorf("wrong id: status %d", code)
	}
	if code := send("abc"); code != http.StatusOK {
		t.Fatalf("send: status %d", code)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("files = %v, want 1", entries)
	}
	if code := send("abc"); code != http.StatusGone {
		t.Errorf("second send: status %d, want 410", code)
	}
}
