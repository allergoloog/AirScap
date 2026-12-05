package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Made-up details; no real serial numbers or addresses in the repo.
var testCache = scannerCache{IP: "192.0.2.10", Serial: "iX500-TEST0001234", Name: "ScanSnap iX500"}

func TestScannerCacheRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if err := saveScannerCache(dir, testCache); err != nil {
		t.Fatal(err)
	}
	got, ok := loadScannerCache(dir, testCache.IP)
	if !ok || got != testCache {
		t.Fatalf("load = %+v, %v; want %+v", got, ok, testCache)
	}
	fi, err := os.Stat(filepath.Join(dir, scannerCacheFile))
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("file mode = %o, want 600", perm)
	}
	if leftovers, _ := filepath.Glob(filepath.Join(dir, ".scanner-*")); len(leftovers) > 0 {
		t.Errorf("temporary files left: %v", leftovers)
	}
}

func TestScannerCacheNotUsed(t *testing.T) {
	dir := t.TempDir()
	if _, ok := loadScannerCache(dir, testCache.IP); ok {
		t.Error("missing file should not load")
	}
	if err := saveScannerCache(dir, testCache); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadScannerCache(dir, "192.0.2.99"); ok {
		t.Error("details for another IP should not load")
	}
	if _, ok := loadScannerCache(dir, ""); ok {
		t.Error("no IP (broadcast discovery) should not load")
	}
	if _, ok := loadScannerCache("", testCache.IP); ok {
		t.Error("no data directory should not load")
	}
	if err := os.WriteFile(filepath.Join(dir, scannerCacheFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadScannerCache(dir, testCache.IP); ok {
		t.Error("a damaged file should not load")
	}
}

func TestSaveScannerCacheSkipsIncomplete(t *testing.T) {
	dir := t.TempDir()
	if err := saveScannerCache(dir, scannerCache{IP: testCache.IP}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, scannerCacheFile)); !os.IsNotExist(err) {
		t.Error("details without a serial should not be saved")
	}
}

func TestWatchSavedSerial(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the 5 s check")
	}
	t.Run("same scanner", func(t *testing.T) {
		dir := t.TempDir()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		changed := false
		watchSavedSerial(ctx, func() string { return testCache.Serial }, dir, testCache, func() { changed = true })
		if changed {
			t.Error("the same serial should not count as a change")
		}
		if ctx.Err() != nil {
			t.Error("the watcher should stop once the serial matches")
		}
	})
	t.Run("other scanner", func(t *testing.T) {
		dir := t.TempDir()
		if err := saveScannerCache(dir, testCache); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		changed := false
		const other = "iX1500-TEST0005678"
		watchSavedSerial(ctx, func() string { return other }, dir, testCache, func() { changed = true })
		if !changed {
			t.Fatal("another serial should count as a change")
		}
		got, ok := loadScannerCache(dir, testCache.IP)
		if !ok || got.Serial != other {
			t.Errorf("saved serial = %q, want %q", got.Serial, other)
		}
	})
}
