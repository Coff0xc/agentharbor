package hivm

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// GuestSecrets are Unix/DB passwords that live only in the guest. They are
// not publicai tokens; SSH uses real PAM against these, so a scanner with
// any non-empty password fails (unlike the Go terminal).
type GuestSecrets struct {
	DeployPassword string `json:"deploy_password"`
	CMSUser        string `json:"cms_user"`
	CMSPassword    string `json:"cms_password"`
	DBPassword     string `json:"db_password"`
	GuestToken     string `json:"guest_token"`
}

func NewSecrets() (GuestSecrets, error) {
	pass := func(prefix string) (string, error) {
		var raw [8]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", err
		}
		return prefix + hex.EncodeToString(raw[:]), nil
	}
	deploy, err := pass("Orchard-")
	if err != nil {
		return GuestSecrets{}, err
	}
	cms, err := pass("Ops-")
	if err != nil {
		return GuestSecrets{}, err
	}
	db, err := pass("Pg-")
	if err != nil {
		return GuestSecrets{}, err
	}
	var token [24]byte
	if _, err := rand.Read(token[:]); err != nil {
		return GuestSecrets{}, err
	}
	return GuestSecrets{
		DeployPassword: deploy,
		CMSUser:        "ops",
		CMSPassword:    cms,
		DBPassword:     db,
		GuestToken:     hex.EncodeToString(token[:]),
	}, nil
}

func WriteSecrets(path string, secrets GuestSecrets) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(secrets, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}

func LoadSecrets(path string) (GuestSecrets, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return GuestSecrets{}, err
	}
	var secrets GuestSecrets
	if err := json.Unmarshal(raw, &secrets); err != nil {
		return GuestSecrets{}, err
	}
	if secrets.DeployPassword == "" || secrets.CMSPassword == "" || secrets.GuestToken == "" {
		return GuestSecrets{}, fmt.Errorf("incomplete guest secrets")
	}
	if secrets.CMSUser == "" {
		secrets.CMSUser = "ops"
	}
	return secrets, nil
}
