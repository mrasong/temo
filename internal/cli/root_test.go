package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mrasong/temo/internal/protocol"
)

func openDevNull(t *testing.T) *os.File {
	t.Helper()
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestRootNoArgsInteractiveShowsHelp(t *testing.T) {
	cmd := newRootCmd()
	var out, errOut bytes.Buffer
	cmd.SetArgs([]string{})
	cmd.SetIn(openDevNull(t))
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("expected nil error for no-args interactive invocation, got: %v", err)
	}

	got := out.String()
	for _, want := range []string{
		"Usage:",
		"Available Commands:",
		"keygen",
		"ls",
		"preview",
		"rm",
		"serve",
		"update",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("help output missing %q:\n%s", want, got)
		}
	}
}

func TestRootHelpFlag(t *testing.T) {
	cmd := newRootCmd()
	var out, errOut bytes.Buffer
	cmd.SetArgs([]string{"--help"})
	cmd.SetIn(openDevNull(t))
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("expected nil error for --help, got: %v", err)
	}

	got := out.String()
	for _, want := range []string{"Usage:", "Available Commands:"} {
		if !strings.Contains(got, want) {
			t.Errorf("--help output missing %q:\n%s", want, got)
		}
	}
}

func TestRootInteractiveWithFlagsOrDashReturnsNoInputError(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{name: "md flag", args: []string{"--md"}},
		{name: "ttl flag", args: []string{"-t", "24h"}},
		{name: "persistent profile flag", args: []string{"-p", "nas"}},
		{name: "explicit stdin dash", args: []string{"-"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newRootCmd()
			var out, errOut bytes.Buffer
			cmd.SetArgs(tc.args)
			cmd.SetIn(openDevNull(t))
			cmd.SetOut(&out)
			cmd.SetErr(&errOut)

			err := cmd.Execute()
			if err == nil {
				t.Fatalf("expected error for args %v, got nil (stdout: %s)", tc.args, out.String())
			}
			if !strings.Contains(err.Error(), "no input provided") {
				t.Fatalf("expected error containing %q, got: %v", "no input provided", err)
			}
		})
	}
}

func TestRootEmptyPipeReturnsInputEmptyError(t *testing.T) {
	t.Run("buffer", func(t *testing.T) {
		cmd := newRootCmd()
		var out, errOut bytes.Buffer
		cmd.SetArgs([]string{})
		cmd.SetIn(bytes.NewBuffer(nil))
		cmd.SetOut(&out)
		cmd.SetErr(&errOut)

		err := cmd.Execute()
		if err == nil {
			t.Fatalf("expected error for empty buffer stdin, got nil (stdout: %s)", out.String())
		}
		if !strings.Contains(err.Error(), "input is empty") {
			t.Fatalf("expected error containing %q, got: %v", "input is empty", err)
		}
	})

	t.Run("closed os.Pipe", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		_ = w.Close()
		t.Cleanup(func() { _ = r.Close() })

		cmd := newRootCmd()
		var out, errOut bytes.Buffer
		cmd.SetArgs([]string{})
		cmd.SetIn(r)
		cmd.SetOut(&out)
		cmd.SetErr(&errOut)

		err = cmd.Execute()
		if err == nil {
			t.Fatalf("expected error for empty pipe stdin, got nil (stdout: %s)", out.String())
		}
		if !strings.Contains(err.Error(), "input is empty") {
			t.Fatalf("expected error containing %q, got: %v", "input is empty", err)
		}
	})
}

func TestReadInputFromPipe(t *testing.T) {
	data, filename, err := readInput(nil, bytes.NewBufferString("# hello"))
	if err != nil {
		t.Fatalf("readInput returned unexpected error: %v", err)
	}
	if filename != "" {
		t.Fatalf("expected empty filename for stdin, got %q", filename)
	}
	if string(data) != "# hello" {
		t.Fatalf("expected %q, got %q", "# hello", string(data))
	}
}

func TestKeygenOutputFileAndPermissions(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "keys", "temo.key")

	cmd := newRootCmd()
	var out, errOut bytes.Buffer
	cmd.SetArgs([]string{"keygen", "-o", keyPath})
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("keygen -o failed: %v", err)
	}
	if !strings.Contains(out.String(), "PrivateKey:") || !strings.Contains(out.String(), "PublicKey:") || !strings.Contains(out.String(), "KeyID:") {
		t.Fatalf("stdout missing PrivateKey/PublicKey/KeyID:\n%s", out.String())
	}

	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file perm = %o, want 600", perm)
	}
	data, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	saved := strings.TrimSpace(string(data))
	if len(saved) != 43 {
		t.Fatalf("unexpected key file length: %d (%q)", len(saved), saved)
	}
	if _, err := protocol.ParsePrivateKey(saved); err != nil {
		t.Fatalf("saved key file is not a valid private key: %v", err)
	}

	// Overwrite without --force must fail
	cmd2 := newRootCmd()
	cmd2.SetArgs([]string{"keygen", "-o", keyPath})
	cmd2.SetOut(&bytes.Buffer{})
	cmd2.SetErr(&bytes.Buffer{})
	if err := cmd2.Execute(); err == nil {
		t.Fatalf("expected overwrite error without --force")
	}

	// Overwrite with --force succeeds
	cmd3 := newRootCmd()
	cmd3.SetArgs([]string{"keygen", "-o", keyPath, "--force"})
	cmd3.SetOut(&bytes.Buffer{})
	cmd3.SetErr(&bytes.Buffer{})
	if err := cmd3.Execute(); err != nil {
		t.Fatalf("keygen -o --force failed: %v", err)
	}
}

func TestKeygenInputDerivesPublicKeyAndKeyID(t *testing.T) {
	priv, pub, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tsk := protocol.FormatPrivateKey(priv)
	wantPub := protocol.FormatPublicKey(pub)
	wantKID := protocol.KeyID(pub)

	keyFile := filepath.Join(t.TempDir(), "id.key")
	if err := os.WriteFile(keyFile, []byte(tsk+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		arg   string
		stdin string
	}{
		{name: "inline tsk", arg: tsk},
		{name: "key file", arg: keyFile},
		{name: "stdin dash", arg: "-", stdin: tsk + "\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newRootCmd()
			var out, errOut bytes.Buffer
			cmd.SetArgs([]string{"keygen", "-i", tc.arg})
			cmd.SetOut(&out)
			cmd.SetErr(&errOut)
			if tc.stdin != "" {
				cmd.SetIn(bytes.NewBufferString(tc.stdin))
			}

			if err := cmd.Execute(); err != nil {
				t.Fatalf("keygen -i %s failed: %v", tc.name, err)
			}
			got := out.String()
			if !strings.Contains(got, "PrivateKey: "+tsk) {
				t.Fatalf("output missing expected PrivateKey (%s):\n%s", tsk, got)
			}
			if !strings.Contains(got, wantPub) || !strings.Contains(got, wantKID) {
				t.Fatalf("output missing expected PublicKey/KeyID (%s / %s):\n%s", wantPub, wantKID, got)
			}
		})
	}

	// Mutually exclusive with --from-pem and -o
	for _, args := range [][]string{
		{"keygen", "-i", tsk, "--from-pem", keyFile},
		{"keygen", "-i", tsk, "-o", filepath.Join(t.TempDir(), "out.key")},
		{"keygen", "-i", "not-a-valid-key"},
		{"keygen", "-i", filepath.Join(t.TempDir(), "missing.key")},
	} {
		cmd := newRootCmd()
		cmd.SetArgs(args)
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		if err := cmd.Execute(); err == nil {
			t.Fatalf("expected error for mutually exclusive args %v", args)
		}
	}
}

func TestSubcommandsInteractiveWithoutFileReturnNoInputError(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{name: "preview", args: []string{"preview"}},
		{name: "update", args: []string{"update", "my-demo"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newRootCmd()
			var out, errOut bytes.Buffer
			cmd.SetArgs(tc.args)
			cmd.SetIn(openDevNull(t))
			cmd.SetOut(&out)
			cmd.SetErr(&errOut)

			err := cmd.Execute()
			if err == nil {
				t.Fatalf("expected error for args %v, got nil (stdout: %s)", tc.args, out.String())
			}
			if !strings.Contains(err.Error(), "no input provided") {
				t.Fatalf("expected error containing %q, got: %v", "no input provided", err)
			}
		})
	}
}
