package httpsec

import (
	"os"
	"path/filepath"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoadAuth(t *testing.T) {
	a, gen, err := LoadAuth(env(map[string]string{"AIRSCAP_UI_PASSWORD": "pw"}), t.TempDir())
	if err != nil || gen != "" || a.User != "admin" || a.Password != "pw" {
		t.Errorf("explicit password: %+v %q %v", a, gen, err)
	}

	f := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(f, []byte("from-file\n"), 0o600)
	a, _, err = LoadAuth(env(map[string]string{"AIRSCAP_UI_PASSWORD_FILE": f, "AIRSCAP_UI_USER": "richard"}), "")
	if err != nil || a.Password != "from-file" || a.User != "richard" {
		t.Errorf("password file: %+v %v", a, err)
	}
	if _, _, err := LoadAuth(env(map[string]string{"AIRSCAP_UI_TOKEN_FILE": "/does/not/exist"}), ""); err == nil {
		t.Error("missing token file accepted")
	}

	a, _, _ = LoadAuth(env(map[string]string{"AIRSCAP_UI_AUTH": "none"}), "")
	if !a.Disabled {
		t.Error("AIRSCAP_UI_AUTH=none did not disable")
	}

	// Nothing set: generated once, kept with mode 0600, reused next time.
	dir := t.TempDir()
	a1, gen, err := LoadAuth(env(nil), dir)
	if err != nil || gen == "" || len(a1.Password) < 20 {
		t.Fatalf("generate: %+v %q %v", a1, gen, err)
	}
	if st, _ := os.Stat(gen); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
	a2, gen2, _ := LoadAuth(env(nil), dir)
	if gen2 != "" || a2.Password != a1.Password {
		t.Error("generated password not reused")
	}

	// Nothing set and no data directory: unconfigured, so the UI stays closed.
	a, _, _ = LoadAuth(env(nil), "")
	if a.Configured() {
		t.Error("no credentials and no data dir should stay unconfigured")
	}
}
