package httpsec

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// PasswordFileName is the file in the data directory that holds a generated
// web UI password.
const PasswordFileName = "ui-password"

// LoadAuth builds the web UI login from the environment (getenv):
//
//	AIRSCAP_UI_AUTH=none                         no login (behind a proxy that does it)
//	AIRSCAP_UI_USER                              user name, default "admin"
//	AIRSCAP_UI_PASSWORD / AIRSCAP_UI_PASSWORD_FILE  Basic password
//	AIRSCAP_UI_TOKEN / AIRSCAP_UI_TOKEN_FILE        bearer token (scripts)
//
// Without a password or token, a random password is generated once and kept
// in dataDir/ui-password (mode 0600); generated then names that file. Without
// a data directory the login stays unconfigured and the UI is closed.
func LoadAuth(getenv func(string) string, dataDir string) (a Auth, generated string, err error) {
	if strings.EqualFold(getenv("AIRSCAP_UI_AUTH"), "none") {
		return Auth{Disabled: true}, "", nil
	}
	a.User = getenv("AIRSCAP_UI_USER")
	if a.User == "" {
		a.User = "admin"
	}
	if a.Password, err = valueOrFile(getenv, "AIRSCAP_UI_PASSWORD"); err != nil {
		return Auth{}, "", err
	}
	if a.Token, err = valueOrFile(getenv, "AIRSCAP_UI_TOKEN"); err != nil {
		return Auth{}, "", err
	}
	if a.Password != "" || a.Token != "" || dataDir == "" {
		return a, "", nil
	}
	path := filepath.Join(dataDir, PasswordFileName)
	if b, err := os.ReadFile(path); err == nil {
		a.Password = strings.TrimSpace(string(b))
		if a.Password != "" {
			return a, "", nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return Auth{}, "", err
	}
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		return Auth{}, "", err
	}
	a.Password = base64.RawURLEncoding.EncodeToString(raw)
	if err := os.WriteFile(path, []byte(a.Password+"\n"), 0o600); err != nil {
		return Auth{}, "", fmt.Errorf("save generated web UI password: %w", err)
	}
	return a, path, nil
}

func valueOrFile(getenv func(string) string, key string) (string, error) {
	if v := getenv(key); v != "" {
		return v, nil
	}
	f := getenv(key + "_FILE")
	if f == "" {
		return "", nil
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %w", key, err)
	}
	return strings.TrimSpace(string(b)), nil
}
