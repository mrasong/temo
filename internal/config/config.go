package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
)

// FileConfig represents ~/.config/temo/config.toml.
type FileConfig struct {
	Default  string             `toml:"default"`
	Profiles map[string]Profile `toml:"profiles"`
}

// Profile holds endpoint settings for a single backend (e.g. Cloudflare Worker or self-hosted Go server).
type Profile struct {
	Endpoint   string `toml:"endpoint"`
	Token      string `toml:"token"`
	DefaultTTL string `toml:"default_ttl"`
}

// Overrides carries CLI flag overrides.
type Overrides struct {
	Profile  string
	Endpoint string
	Token    string
}

// Path returns the config file location honoring TEMO_CONFIG and XDG_CONFIG_HOME.
func Path() string {
	if p := strings.TrimSpace(os.Getenv("TEMO_CONFIG")); p != "" {
		return p
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "temo", "config.toml")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "temo", "config.toml")
}

// Load parses the TOML config file if it exists. Missing file returns an empty config without error.
func Load() (*FileConfig, error) {
	path := Path()
	if path == "" {
		return &FileConfig{}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &FileConfig{}, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg FileConfig
	if _, err := toml.Decode(string(data), &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	return &cfg, nil
}

// Resolve merges config profile, environment variables, and CLI flag overrides.
// Precedence: CLI flags > environment variables > selected profile > default profile.
func Resolve(ov Overrides) (Profile, error) {
	cfg, err := Load()
	if err != nil {
		return Profile{}, err
	}

	var p Profile
	profileName := strings.TrimSpace(ov.Profile)
	if profileName == "" {
		profileName = strings.TrimSpace(os.Getenv("TEMO_PROFILE"))
	}
	if profileName == "" {
		profileName = strings.TrimSpace(cfg.Default)
	}

	if profileName != "" {
		found, ok := cfg.Profiles[profileName]
		if !ok {
			if ov.Profile != "" {
				return Profile{}, fmt.Errorf("profile %q not found in %s", profileName, Path())
			}
		} else {
			p = found
		}
	}

	// Environment variables override profile values.
	if v := strings.TrimSpace(os.Getenv("TEMO_ENDPOINT")); v != "" {
		p.Endpoint = v
	}
	if v := strings.TrimSpace(os.Getenv("TEMO_TOKEN")); v != "" {
		p.Token = v
	}
	if v := strings.TrimSpace(os.Getenv("TEMO_DEFAULT_TTL")); v != "" {
		p.DefaultTTL = v
	}

	// Explicit CLI flags win over everything.
	if v := strings.TrimSpace(ov.Endpoint); v != "" {
		p.Endpoint = v
	}
	if v := strings.TrimSpace(ov.Token); v != "" {
		p.Token = v
	}

	p.Endpoint = strings.TrimRight(p.Endpoint, "/")
	if p.Endpoint == "" {
		return Profile{}, fmt.Errorf("missing endpoint: configure %s or pass --endpoint / set TEMO_ENDPOINT", Path())
	}
	if p.Token == "" {
		return Profile{}, fmt.Errorf("missing token: configure %s or pass --token / set TEMO_TOKEN", Path())
	}
	return p, nil
}
