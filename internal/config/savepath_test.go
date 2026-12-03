package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckSavePath(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	os.Mkdir(filepath.Join(root, "inbox"), 0o755)
	os.Symlink(outside, filepath.Join(root, "link"))
	os.WriteFile(filepath.Join(root, "file"), nil, 0o600)
	roots := []string{root}

	ok := []string{"", root, root + "/", filepath.Join(root, "inbox"), filepath.Join(root, "new", "sub")}
	for _, p := range ok {
		if err := checkSavePath(p, roots); err != nil {
			t.Errorf("%q rejected: %v", p, err)
		}
	}
	bad := []string{
		"relative/path",
		root + "/../etc",
		root + "/inbox/../../etc",
		outside,
		"/etc",
		root + "x", // shares a prefix, but is another folder
		filepath.Join(root, "link"),
		filepath.Join(root, "link", "deeper"),
		filepath.Join(root, "file"),
	}
	for _, p := range bad {
		if err := checkSavePath(p, roots); !errors.Is(err, ErrSavePath) {
			t.Errorf("%q accepted (err %v)", p, err)
		}
	}
	if err := checkSavePath("/anywhere", nil); err != nil {
		t.Errorf("no roots should not restrict: %v", err)
	}
}
