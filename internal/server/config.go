package server

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/viper"

	"github.com/mrasong/temo/internal/protocol"
)

// Config represents the flat server configuration loaded from YAML / TOML / INI / JSON.
type Config struct {
	Addr            string            `mapstructure:"addr"`
	Data            string            `mapstructure:"data"`
	DefaultTTL      string            `mapstructure:"default_ttl"`
	MaxTTL          string            `mapstructure:"max_ttl"`
	CleanupInterval string            `mapstructure:"cleanup_interval"`
	MaxBodyBytes    int64             `mapstructure:"max_body_bytes"`
	PKs             map[string]string `mapstructure:"pks"`
	Admins          []string          `mapstructure:"admins"`
}

// ConfigOverrides carries explicitly supplied CLI flag overrides.
type ConfigOverrides struct {
	Addr            string
	HasAddr         bool
	Data            string
	HasData         bool
	DefaultTTL      string
	HasDefaultTTL   bool
	MaxTTL          string
	HasMaxTTL       bool
	CleanupInterval string
	HasCleanup      bool
	MaxBodyBytes    int64
	HasMaxBodyBytes bool
	PublicKeys      string
	HasPublicKeys   bool
	Admins          string
	HasAdmins       bool
}

// LoadConfig loads server configuration via Viper with precedence:
// CLI flags > environment variables > config file (with ${env.NAME:-default} expansion) > defaults.
func LoadConfig(path string, ov ConfigOverrides) (Config, error) {
	v := viper.NewWithOptions(viper.KeyDelimiter("::"))
	v.SetDefault("addr", "127.0.0.1:5021")
	v.SetDefault("data", "./data")
	v.SetDefault("default_ttl", "3d")
	v.SetDefault("max_ttl", "30d")
	v.SetDefault("cleanup_interval", "1h")
	v.SetDefault("max_body_bytes", int64(0))

	cfgPath := strings.TrimSpace(path)
	if cfgPath == "" {
		cfgPath = strings.TrimSpace(os.Getenv("TEMO_SERVER_CONFIG"))
	}
	if cfgPath != "" {
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			return Config{}, fmt.Errorf("read server config %s: %w", cfgPath, err)
		}
		expanded := protocol.ExpandEnvPlaceholders(string(data), os.LookupEnv)
		ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(cfgPath)), ".")
		if ext == "" {
			ext = "yaml"
		}
		if ext == "ini" {
			iniMap, err := protocol.ParseINI(expanded)
			if err != nil {
				return Config{}, fmt.Errorf("parse server config %s: %w", cfgPath, err)
			}
			if err := v.MergeConfigMap(iniMap); err != nil {
				return Config{}, fmt.Errorf("merge server config %s: %w", cfgPath, err)
			}
		} else {
			v.SetConfigType(ext)
			if err := v.ReadConfig(bytes.NewBufferString(expanded)); err != nil {
				return Config{}, fmt.Errorf("parse server config %s: %w", cfgPath, err)
			}
		}
	}

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode server config: %w", err)
	}
	if cfg.PKs == nil {
		cfg.PKs = make(map[string]string)
	}
	cfg.Admins = protocol.NormalizeAdmins(cfg.Admins...)

	// Environment variable overrides.
	if val := strings.TrimSpace(os.Getenv("TEMO_ADDR")); val != "" {
		cfg.Addr = val
	}
	if val := strings.TrimSpace(os.Getenv("TEMO_DATA")); val != "" {
		cfg.Data = val
	}
	if val := strings.TrimSpace(os.Getenv("TEMO_DEFAULT_TTL")); val != "" {
		cfg.DefaultTTL = val
	}
	if val := strings.TrimSpace(os.Getenv("TEMO_MAX_TTL")); val != "" {
		cfg.MaxTTL = val
	}
	if val := strings.TrimSpace(os.Getenv("TEMO_CLEANUP_INTERVAL")); val != "" {
		cfg.CleanupInterval = val
	}
	if val := strings.TrimSpace(os.Getenv("TEMO_MAX_BODY_BYTES")); val != "" {
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("invalid TEMO_MAX_BODY_BYTES %q: %w", val, err)
		}
		cfg.MaxBodyBytes = n
	}
	if val := strings.TrimSpace(os.Getenv("TEMO_PUBLIC_KEYS")); val != "" {
		parsed, err := protocol.ParsePublicKeysString(val)
		if err != nil {
			return Config{}, fmt.Errorf("invalid TEMO_PUBLIC_KEYS: %w", err)
		}
		cfg.PKs = parsed
	}
	if val := strings.TrimSpace(os.Getenv("TEMO_ADMINS")); val != "" {
		cfg.Admins = protocol.NormalizeAdmins(val)
	}

	// Explicit CLI flag overrides win over everything.
	if ov.HasAddr {
		cfg.Addr = ov.Addr
	}
	if ov.HasData {
		cfg.Data = ov.Data
	}
	if ov.HasDefaultTTL {
		cfg.DefaultTTL = ov.DefaultTTL
	}
	if ov.HasMaxTTL {
		cfg.MaxTTL = ov.MaxTTL
	}
	if ov.HasCleanup {
		cfg.CleanupInterval = ov.CleanupInterval
	}
	if ov.HasMaxBodyBytes {
		cfg.MaxBodyBytes = ov.MaxBodyBytes
	}
	if ov.HasPublicKeys {
		parsed, err := protocol.ParsePublicKeysString(ov.PublicKeys)
		if err != nil {
			return Config{}, fmt.Errorf("invalid --public-keys: %w", err)
		}
		cfg.PKs = parsed
	}
	if ov.HasAdmins {
		cfg.Admins = protocol.NormalizeAdmins(ov.Admins)
	}

	return cfg, nil
}
