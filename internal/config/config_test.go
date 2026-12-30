package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mrasong/temo/internal/protocol"
)

func TestPathAutoDiscoveryAndPrecedence(t *testing.T) {
	xdg := t.TempDir()
	cfgDir := filepath.Join(xdg, "temo")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEMO_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", xdg)

	// None exists -> default config.toml path
	if got := Path(); got != filepath.Join(cfgDir, "config.toml") {
		t.Fatalf("Path() with no files = %q, want config.toml", got)
	}

	// Only config.yaml exists -> discovered automatically
	yamlPath := filepath.Join(cfgDir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte("default: cf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Path(); got != yamlPath {
		t.Fatalf("Path() with only config.yaml = %q, want %q", got, yamlPath)
	}

	// config.toml takes precedence over config.yaml
	tomlPath := filepath.Join(cfgDir, "config.toml")
	if err := os.WriteFile(tomlPath, []byte("default = \"cf\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Path(); got != tomlPath {
		t.Fatalf("Path() with both toml and yaml = %q, want %q", got, tomlPath)
	}

	// TEMO_CONFIG overrides auto-discovery
	customPath := filepath.Join(xdg, "custom.ini")
	t.Setenv("TEMO_CONFIG", customPath)
	if got := Path(); got != customPath {
		t.Fatalf("Path() with TEMO_CONFIG = %q, want %q", got, customPath)
	}
}

func TestResolveYAMLWithPrivateKeyFileAndEnvExpansion(t *testing.T) {
	priv, _, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	xdg := t.TempDir()
	cfgDir := filepath.Join(xdg, "temo")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(cfgDir, "id.key")
	if err := os.WriteFile(keyPath, []byte(protocol.FormatPrivateKey(priv)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	yamlPath := filepath.Join(cfgDir, "config.yaml")
	yamlContent := `default: home
profiles:
  home:
    endpoint: "http://127.0.0.1:${env.TEMO_TEST_PORT:-5021}"
    private_key_file: "` + keyPath + `"
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEMO_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("TEMO_TEST_PORT", "6060")

	prof, err := Resolve(Overrides{})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if prof.Endpoint != "http://127.0.0.1:6060" {
		t.Fatalf("Endpoint = %q, want http://127.0.0.1:6060", prof.Endpoint)
	}
	if protocol.FormatPrivateKey(prof.SigningKey) != protocol.FormatPrivateKey(priv) {
		t.Fatalf("SigningKey mismatch")
	}
}

func TestEnvPrivateKeyFileOverridesInlinePrivateKey(t *testing.T) {
	priv1, _, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	priv2, _, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	xdg := t.TempDir()
	cfgDir := filepath.Join(xdg, "temo")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	overrideKeyPath := filepath.Join(cfgDir, "override.key")
	if err := os.WriteFile(overrideKeyPath, []byte(protocol.FormatPrivateKey(priv2)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tomlPath := filepath.Join(cfgDir, "config.toml")
	content := "default = \"cf\"\n[profiles.cf]\nendpoint = \"https://t.example.com\"\nprivate_key = \"" + protocol.FormatPrivateKey(priv1) + "\"\n"
	if err := os.WriteFile(tomlPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEMO_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("TEMO_PRIVATE_KEY", "")
	t.Setenv("TEMO_PRIVATE_KEY_FILE", overrideKeyPath)

	prof, err := Resolve(Overrides{})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if protocol.FormatPrivateKey(prof.SigningKey) != protocol.FormatPrivateKey(priv2) {
		t.Fatalf("expected TEMO_PRIVATE_KEY_FILE to override profile private_key")
	}
}
