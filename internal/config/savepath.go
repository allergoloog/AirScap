package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SaveRoots are the directories a save path must lie in. main sets them from
// AIRSCAP_SAVE_ROOTS, or to /scans and the data directory. Empty means no
// restriction (tests, memory store).
var SaveRoots []string

// ErrSavePath is wrapped by every save path rejection.
var ErrSavePath = errors.New("save path not allowed")

// CheckSavePath reports whether path may be used as the folder for saved
// scans: an absolute path inside one of SaveRoots, without "..", and without
// symbolic links below the root (a link could point anywhere). An empty path
// is allowed: it means no folder is set.
func CheckSavePath(path string) error { return checkSavePath(path, SaveRoots) }

func checkSavePath(path string, roots []string) error {
	if path == "" || len(roots) == 0 {
		return nil
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%w: %q is not an absolute path", ErrSavePath, path)
	}
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == ".." {
			return fmt.Errorf("%w: %q contains ..", ErrSavePath, path)
		}
	}
	clean := filepath.Clean(path)
	for _, root := range roots {
		root = filepath.Clean(root)
		rel, err := filepath.Rel(root, clean)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		// Inside this root; no component below it may be a symbolic link.
		cur := root
		if rel != "." {
			for _, part := range strings.Split(rel, string(filepath.Separator)) {
				cur = filepath.Join(cur, part)
				st, err := os.Lstat(cur)
				if errors.Is(err, os.ErrNotExist) {
					break // the rest is created later as plain folders
				}
				if err != nil {
					return fmt.Errorf("%w: %v", ErrSavePath, err)
				}
				if st.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("%w: %s is a symbolic link", ErrSavePath, cur)
				}
				if !st.IsDir() {
					return fmt.Errorf("%w: %s is not a folder", ErrSavePath, cur)
				}
			}
		}
		return nil
	}
	return fmt.Errorf("%w: %q is outside %s", ErrSavePath, path, strings.Join(roots, ", "))
}
