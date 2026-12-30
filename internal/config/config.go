package config

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/viper"

	"github.com/mrasong/temo/internal/protocol"
)

// FileConfig represents ~/.config/temo/config.{toml,yaml,yml,ini,json}.
type FileConfig struct {
	Default  string             `mapstructure:"default"`
	Profiles map[string]Profile `mapstructure:"profiles"`
}

// Profile holds endpoint settings for a single backend (Cloudflare Worker or self-hosted Go server).
type Profile struct {
	Endpoint       string             `mapstructure:"endpoint"`
	PrivateKey     string             `mapstructure:"private_key"`
	PrivateKeyFile string             `mapstructure:"private_key_file"`
	DefaultTTL     string             `mapstructure:"default_ttl"`
	SigningKey     ed25519.PrivateKey `mapstructure:"-"`
}

// Overrides carries CLI flag overrides.
type Overrides struct {
	Profile        string
	Endpoint       string
	PrivateKey     string
	PrivateKeyFile string
}

var defaultConfigFilenames = []string{
	"config.toml",
	"config.yaml",
	"config.yml",
	"config.ini",
	"config.json",
}

// Path returns the client config file location honoring TEMO_CONFIG and XDG_CONFIG_HOME.
// When TEMO_CONFIG is unset, it checks config.{toml,yaml,yml,ini,json} in order.
func Path() string {
	if p := strings.TrimSpace(os.Getenv("TEMO_CONFIG")); p != "" {
		return p
	}
	var baseDir string
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		baseDir = filepath.Join(xdg, "temo")
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		baseDir = filepath.Join(home, ".config", "temo")
	}
	for _, name := range defaultConfigFilenames {
		candidate := filepath.Join(baseDir, name)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return filepath.Join(baseDir, "config.toml")
}

// Load parses the client config file via Viper (supports TOML, YAML, INI, JSON) if it exists.
// Missing file returns an empty config without error.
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

	expanded := protocol.ExpandEnvPlaceholders(string(data), os.LookupEnv)
	v := viper.NewWithOptions(viper.KeyDelimiter("::"))
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(path)), ".")
	if ext == "" {
		ext = "toml"
	}
	if ext == "ini" {
		iniMap, err := protocol.ParseINI(expanded)
		if err != nil {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
		if err := v.MergeConfigMap(iniMap); err != nil {
			return nil, fmt.Errorf("merge config %s: %w", path, err)
		}
	} else {
		v.SetConfigType(ext)
		if err := v.ReadConfig(bytes.NewBufferString(expanded)); err != nil {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
	}

	var cfg FileConfig
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("decode config %s: %w", path, err)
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
		// Viper lowercases map keys during unmarshaling.
		found, ok := cfg.Profiles[strings.ToLower(profileName)]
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
	if v := strings.TrimSpace(os.Getenv("TEMO_PRIVATE_KEY")); v != "" {
		p.PrivateKey = v
		p.PrivateKeyFile = ""
	} else if v := strings.TrimSpace(os.Getenv("TEMO_PRIVATE_KEY_FILE")); v != "" {
		p.PrivateKeyFile = v
		p.PrivateKey = ""
	}
	if v := strings.TrimSpace(os.Getenv("TEMO_DEFAULT_TTL")); v != "" {
		p.DefaultTTL = v
	}

	// Explicit CLI flags win over everything.
	if v := strings.TrimSpace(ov.Endpoint); v != "" {
		p.Endpoint = v
	}
	if v := strings.TrimSpace(ov.PrivateKey); v != "" {
		p.PrivateKey = v
		p.PrivateKeyFile = ""
	} else if v := strings.TrimSpace(ov.PrivateKeyFile); v != "" {
		p.PrivateKeyFile = v
		p.PrivateKey = ""
	}

	p.Endpoint = strings.TrimRight(p.Endpoint, "/")
	if p.Endpoint == "" {
		return Profile{}, fmt.Errorf("missing endpoint: configure %s or pass --endpoint / set TEMO_ENDPOINT", Path())
	}

	rawKey := strings.TrimSpace(p.PrivateKey)
	if rawKey == "" && strings.TrimSpace(p.PrivateKeyFile) != "" {
		keyPath, err := ExpandHomePath(strings.TrimSpace(p.PrivateKeyFile))
		if err != nil {
			return Profile{}, err
		}
		keyBytes, err := os.ReadFile(keyPath)
		if err != nil {
			return Profile{}, fmt.Errorf("read private key file %s: %w", keyPath, err)
		}
		rawKey = strings.TrimSpace(string(keyBytes))
	}
	if rawKey == "" {
		return Profile{}, fmt.Errorf("missing private key: configure private_key / private_key_file in %s or pass --private-key / set TEMO_PRIVATE_KEY", Path())
	}

	signingKey, err := protocol.ParsePrivateKey(rawKey)
	if err != nil {
		return Profile{}, fmt.Errorf("invalid private key: %w", err)
	}
	p.SigningKey = signingKey
	return p, nil
}

// ExpandHomePath expands a leading "~" or "~/" prefix to the user's home directory.
func ExpandHomePath(path string) (string, error) {
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		if path == "~" {
			return home, nil
		}
		return filepath.Join(home, path[2:]), nil
	}
	return path, nil
}
