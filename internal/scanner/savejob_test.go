package scanner

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mzyy94/airscap/internal/config"
	"github.com/mzyy94/airscap/internal/vens"
)

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path, err := writeFileAtomic(dir, "scan.pdf", []byte("data"), 0o644)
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
		if st, _ := os.Stat(filepath.Join(unsent, f.Name)); st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %o, want 600", f.Name, st.Mode().Perm())
		}
	}
	if st, _ := os.Stat(unsent); st.Mode().Perm() != 0o700 {
		t.Errorf("unsent folder: mode %o, want 700", st.Mode().Perm())
	}
}

func TestDeliverLocalRefusesPathOutsideRoots(t *testing.T) {
	oldRoots, oldFallback := config.SaveRoots, FallbackDir
	t.Cleanup(func() { config.SaveRoots, FallbackDir = oldRoots, oldFallback })
	root, outside := t.TempDir(), t.TempDir()
	config.SaveRoots = []string{root}
	FallbackDir = t.TempDir()

	files := []outputFile{{Name: "a.pdf", Data: []byte("A")}}
	if err := deliverLocal(files, outside); !errors.Is(err, config.ErrSavePath) {
		t.Fatalf("outside root: err = %v", err)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Error("file written outside the save roots")
	}
	if _, err := os.Stat(filepath.Join(FallbackDir, "unsent", "a.pdf")); err != nil {
		t.Errorf("refused scan not kept: %v", err)
	}
	if err := deliverLocal(files, filepath.Join(root, "inbox")); err != nil {
		t.Fatalf("inside root: %v", err)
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

func TestDeliverPages(t *testing.T) {
	pages := []vens.Page{{JPEG: []byte{0xff, 0xd8, 0xff, 1}}, {JPEG: []byte{0xff, 0xd8, 0xff, 2}}}
	dir := t.TempDir()
	s := config.Settings{SaveType: "local", SavePath: dir, Format: "image/jpeg"}
	if err := DeliverPages(pages, vens.ScanConfig{}, s, nil); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Fatalf("files = %v, want 2", entries)
	}

	for _, s := range []config.Settings{{SaveType: "none"}, {SaveType: "paperless"}, {SaveType: "local"}} {
		if err := DeliverPages(pages, vens.ScanConfig{}, s, nil); !errors.Is(err, ErrNoDestination) {
			t.Errorf("%+v: err = %v, want ErrNoDestination", s, err)
		}
	}
}
