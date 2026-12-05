package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// scannerCacheFile keeps what AirScap learnt from the last successful
// discovery, so that a restart while the scanner is switched off does not
// have to wait for it: the web UI and the healthcheck come up at once and
// the reconnect loop connects as soon as the scanner is switched on.
const scannerCacheFile = "scanner.json"

// scannerCache is the content of scannerCacheFile. The serial number is
// what the default scanner password is derived from, so the file is only
// readable by its owner.
type scannerCache struct {
	IP     string `json:"ip"`
	Serial string `json:"serial"`
	Name   string `json:"name,omitempty"`
}

// loadScannerCache returns the saved scanner details if they belong to the
// scanner at ip. Another IP, a missing file or an unreadable file all mean
// "not saved": AirScap then waits for the scanner as before.
func loadScannerCache(dataDir, ip string) (scannerCache, bool) {
	if dataDir == "" || ip == "" {
		return scannerCache{}, false
	}
	data, err := os.ReadFile(filepath.Join(dataDir, scannerCacheFile))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Warn("cannot read the saved scanner details", "err", err)
		}
		return scannerCache{}, false
	}
	var c scannerCache
	if err := json.Unmarshal(data, &c); err != nil {
		slog.Warn("ignoring the saved scanner details", "err", err)
		return scannerCache{}, false
	}
	if c.IP != ip || strings.TrimSpace(c.Serial) == "" {
		return scannerCache{}, false
	}
	return c, true
}

// saveScannerCache writes the scanner details to the data directory
// (atomically, owner-only). Without a data directory nothing is saved.
func saveScannerCache(dataDir string, c scannerCache) error {
	if dataDir == "" || c.IP == "" || strings.TrimSpace(c.Serial) == "" {
		return nil
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dataDir, ".scanner-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dataDir, scannerCacheFile))
}

// watchSavedSerial waits until the scanner has been reached once and checks
// that it is still the scanner whose saved serial the password came from.
// If another scanner now answers at the same IP, the new details are saved
// and changed is called: the identity was made from the old serial, so
// AirScap has to start again to pair with the new scanner.
func watchSavedSerial(ctx context.Context, serial func() string, dataDir string, saved scannerCache, changed func()) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		got := strings.TrimSpace(serial())
		if got == "" {
			continue // not reached yet
		}
		if got == strings.TrimSpace(saved.Serial) {
			return
		}
		slog.Warn("another scanner answers at the saved IP address; saving its details and starting again", "ip", saved.IP)
		if err := saveScannerCache(dataDir, scannerCache{IP: saved.IP, Serial: got}); err != nil {
			// Without the old file the next start waits for the scanner
			// instead of using the wrong serial again.
			slog.Error("cannot save the new scanner details", "err", err)
			os.Remove(filepath.Join(dataDir, scannerCacheFile))
		}
		changed()
		return
	}
}
