package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mrasong/temo/internal/protocol"
)

func TestLoadConfigYAMLAndEnvExpansionAndDottedClientID(t *testing.T) {
	_, pub1, _ := protocol.GenerateKeyPair()
	_, pub2, _ := protocol.GenerateKeyPair()
	k1 := protocol.FormatPublicKey(pub1)
	k2 := protocol.FormatPublicKey(pub2)

	dir := t.TempDir()
	path := filepath.Join(dir, "server.yaml")
	content := `addr: "0.0.0.0:${env.TEMO_PORT:-5021}"
data: "${env.TEMO_DATA_DIR:-/data}"
default_ttl: "14d"
pks:
  alice.mbp: "` + k1 + `"
  github-ci: "` + k2 + `"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	// Default fallback when env not set
	t.Setenv("TEMO_PORT", "")
	t.Setenv("TEMO_DATA_DIR", "")
	cfg, err := LoadConfig(path, ConfigOverrides{})
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Addr != "0.0.0.0:5021" || cfg.Data != "/data" || cfg.DefaultTTL != "14d" {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
	if cfg.PKs["alice.mbp"] != k1 {
		t.Fatalf("dotted clientID lost or mutated: %+v", cfg.PKs)
	}
	if cfg.PKs["github-ci"] != k2 {
		t.Fatalf("missing github-ci key: %+v", cfg.PKs)
	}

	// Env placeholder expansion
	t.Setenv("TEMO_PORT", "7777")
	cfg2, err := LoadConfig(path, ConfigOverrides{})
	if err != nil {
		t.Fatalf("LoadConfig with env: %v", err)
	}
	if cfg2.Addr != "0.0.0.0:7777" {
		t.Fatalf("Addr = %q, want 0.0.0.0:7777", cfg2.Addr)
	}

	// Precedence: flag > env > file > default
	t.Setenv("TEMO_ADDR", "127.0.0.1:8888")
	cfg3, err := LoadConfig(path, ConfigOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg3.Addr != "127.0.0.1:8888" {
		t.Fatalf("expected TEMO_ADDR to override file, got %q", cfg3.Addr)
	}

	cfg4, err := LoadConfig(path, ConfigOverrides{Addr: "127.0.0.1:9999", HasAddr: true})
	if err != nil {
		t.Fatal(err)
	}
	if cfg4.Addr != "127.0.0.1:9999" {
		t.Fatalf("expected flag to override env, got %q", cfg4.Addr)
	}
}

func TestLoadConfigTOMLAndMissingFile(t *testing.T) {
	_, pub, _ := protocol.GenerateKeyPair()
	k := protocol.FormatPublicKey(pub)

	dir := t.TempDir()
	tomlPath := filepath.Join(dir, "server.toml")
	content := "addr = \"127.0.0.1:6000\"\n\n[pks]\n\"laptop\" = \"" + k + "\"\n"
	if err := os.WriteFile(tomlPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfig(tomlPath, ConfigOverrides{})
	if err != nil {
		t.Fatalf("LoadConfig(TOML): %v", err)
	}
	if cfg.Addr != "127.0.0.1:6000" || cfg.PKs["laptop"] != k {
		t.Fatalf("unexpected TOML cfg: %+v", cfg)
	}

	if _, err := LoadConfig(filepath.Join(dir, "missing.yaml"), ConfigOverrides{}); err == nil {
		t.Fatalf("expected error for missing config file")
	}
}

func TestLoadConfigINI(t *testing.T) {
	_, pub, _ := protocol.GenerateKeyPair()
	k := protocol.FormatPublicKey(pub)

	dir := t.TempDir()
	iniPath := filepath.Join(dir, "server.ini")
	content := "addr = 127.0.0.1:6100\nadmins = Alice/MacBook, ops\n\n[pks]\nmacbook = " + k + "\n"
	if err := os.WriteFile(iniPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfig(iniPath, ConfigOverrides{})
	if err != nil {
		t.Fatalf("LoadConfig(INI): %v", err)
	}
	if cfg.Addr != "127.0.0.1:6100" || cfg.PKs["macbook"] != k {
		t.Fatalf("unexpected INI cfg: %+v", cfg)
	}
	if len(cfg.Admins) != 2 || cfg.Admins[0] != "alice/macbook" || cfg.Admins[1] != "ops" {
		t.Fatalf("unexpected INI admins: %+v", cfg.Admins)
	}
}

func TestLoadConfigAdminsPrecedence(t *testing.T) {
	_, pub, _ := protocol.GenerateKeyPair()
	k := protocol.FormatPublicKey(pub)
	dir := t.TempDir()

	yamlPath := filepath.Join(dir, "server.yaml")
	yamlContent := "admins:\n  - Alice/MacBook\n  - ops\npks:\n  alice/macbook: \"" + k + "\"\n"
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(yamlPath, ConfigOverrides{})
	if err != nil {
		t.Fatalf("LoadConfig(YAML admins): %v", err)
	}
	if len(cfg.Admins) != 2 || cfg.Admins[0] != "alice/macbook" || cfg.Admins[1] != "ops" {
		t.Fatalf("unexpected YAML admins: %+v", cfg.Admins)
	}

	tomlPath := filepath.Join(dir, "server.toml")
	tomlContent := "admins = [\"Alice\"]\n\n[pks]\n\"alice/macbook\" = \"" + k + "\"\n"
	if err := os.WriteFile(tomlPath, []byte(tomlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	tcfg, err := LoadConfig(tomlPath, ConfigOverrides{})
	if err != nil {
		t.Fatalf("LoadConfig(TOML admins): %v", err)
	}
	if len(tcfg.Admins) != 1 || tcfg.Admins[0] != "alice" {
		t.Fatalf("unexpected TOML admins: %+v", tcfg.Admins)
	}

	t.Setenv("TEMO_ADMINS", "bob, charlie/ci")
	ecfg, err := LoadConfig(yamlPath, ConfigOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if len(ecfg.Admins) != 2 || ecfg.Admins[0] != "bob" || ecfg.Admins[1] != "charlie/ci" {
		t.Fatalf("expected TEMO_ADMINS override, got %+v", ecfg.Admins)
	}

	fcfg, err := LoadConfig(yamlPath, ConfigOverrides{Admins: "root/key", HasAdmins: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(fcfg.Admins) != 1 || fcfg.Admins[0] != "root/key" {
		t.Fatalf("expected --admins flag override, got %+v", fcfg.Admins)
	}
}
