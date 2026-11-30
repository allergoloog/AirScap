package scanner

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mzyy94/airscap/internal/vens"
)

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path, err := writeFileAtomic(dir, "scan.pdf", []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(dir, "scan.pdf") {
		t.Fatalf("path = %q", path)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "data" {
		t.Fatalf("content = %q, err = %v", got, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temporary file left behind: %v", entries)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0644 {
		t.Fatalf("mode = %o, want 644", info.Mode().Perm())
	}
}

func TestKeepUnsent(t *testing.T) {
	old := FallbackDir
	t.Cleanup(func() { FallbackDir = old })

	files := []outputFile{{Name: "a.pdf", Data: []byte("A")}, {Name: "b.pdf", Data: []byte("B")}}
	deliveryErr := errors.New("upload failed")

	FallbackDir = ""
	if err := keepUnsent(files, deliveryErr); err != deliveryErr {
		t.Fatalf("without fallback dir: err = %v", err)
	}

	FallbackDir = t.TempDir()
	err := keepUnsent(files, deliveryErr)
	if !errors.Is(err, deliveryErr) {
		t.Fatalf("error does not wrap delivery error: %v", err)
	}
	unsent := filepath.Join(FallbackDir, "unsent")
	if !strings.Contains(err.Error(), unsent) {
		t.Fatalf("error does not mention %s: %v", unsent, err)
	}
	for _, f := range files {
		got, err := os.ReadFile(filepath.Join(unsent, f.Name))
		if err != nil || string(got) != string(f.Data) {
			t.Fatalf("%s: content = %q, err = %v", f.Name, got, err)
		}
	}
}

func TestBuildOutputsImages(t *testing.T) {
	pages := []vens.Page{{JPEG: []byte{1}}, {JPEG: []byte{2}}}
	now := time.Date(2026, 11, 30, 9, 5, 7, 0, time.UTC)

	cfg := vens.DefaultScanConfig()
	cfg.ColorMode = vens.ColorColor
	files, err := buildOutputs(pages, cfg, "image/jpeg", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0].Name != "scan_20261130_090507_001.jpg" || files[1].Name != "scan_20261130_090507_002.jpg" {
		t.Fatalf("unexpected files: %+v", files)
	}

	cfg.ColorMode = vens.ColorBW
	files, err = buildOutputs(pages, cfg, "image/tiff", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(files[0].Name, ".tiff") {
		t.Fatalf("B&W page should be TIFF: %s", files[0].Name)
	}
}
