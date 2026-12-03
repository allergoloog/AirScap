package webui

import (
	"bytes"
	"encoding/json"
	"errors"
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

func TestPreviewResult(t *testing.T) {
	h := &handler{}
	get := func(id string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodGet, "/api/scan/preview/"+id, nil)
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		h.handlePreviewResult(rec, req)
		var body map[string]any
		json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body
	}
	if code, _ := get("x"); code != http.StatusNotFound {
		t.Errorf("no job: status %d, want 404", code)
	}

	job := &previewJob{id: "abc"}
	h.job = job
	if code, _ := get("abc"); code != http.StatusAccepted {
		t.Errorf("running: status %d, want 202", code)
	}
	if code, _ := get("other"); code != http.StatusNotFound {
		t.Errorf("other id: status %d, want 404", code)
	}

	pages := []vens.Page{{JPEG: []byte{0xff, 0xd8, 0xff}}}
	h.finishPreview(job, previewPages(pages), pages, vens.ScanConfig{}, nil)
	code, body := get("abc")
	if code != http.StatusOK || body["previewId"] != "abc" {
		t.Errorf("done: status %d, body %v", code, body)
	}
	if p, _ := body["pages"].([]any); len(p) != 1 {
		t.Errorf("pages = %v, want 1", body["pages"])
	}
	if h.preview == nil || h.preview.id != "abc" {
		t.Errorf("finished preview not kept for sending")
	}

	failed := &previewJob{id: "bad"}
	h.job = failed
	h.finishPreview(failed, nil, nil, vens.ScanConfig{}, errors.New("paper jam"))
	if code, body := get("bad"); code != http.StatusInternalServerError || body["error"] != "paper jam" {
		t.Errorf("failed: status %d, body %v", code, body)
	}
}
