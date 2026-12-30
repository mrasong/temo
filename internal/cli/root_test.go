package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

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
	privKey := protocol.FormatPrivateKey(priv)
	wantPub := protocol.FormatPublicKey(pub)
	wantKID := protocol.KeyID(pub)

	keyFile := filepath.Join(t.TempDir(), "id.key")
	if err := os.WriteFile(keyFile, []byte(privKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		arg   string
		stdin string
	}{
		{name: "inline key", arg: privKey},
		{name: "key file", arg: keyFile},
		{name: "stdin dash", arg: "-", stdin: privKey + "\n"},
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
			if !strings.Contains(got, "PrivateKey: "+privKey) {
				t.Fatalf("output missing expected PrivateKey (%s):\n%s", privKey, got)
			}
			if !strings.Contains(got, wantPub) || !strings.Contains(got, wantKID) {
				t.Fatalf("output missing expected PublicKey/KeyID (%s / %s):\n%s", wantPub, wantKID, got)
			}
		})
	}

	// Mutually exclusive with --from-pem and -o
	for _, args := range [][]string{
		{"keygen", "-i", privKey, "--from-pem", keyFile},
		{"keygen", "-i", privKey, "-o", filepath.Join(t.TempDir(), "out.key")},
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

func TestDeleteAllConfirmation(t *testing.T) {
	// --everyone without --all fails immediately.
	cmd0 := newRootCmd()
	cmd0.SetArgs([]string{"rm", "--everyone"})
	cmd0.SetOut(&bytes.Buffer{})
	cmd0.SetErr(&bytes.Buffer{})
	if err := cmd0.Execute(); err == nil || !strings.Contains(err.Error(), "--everyone requires --all") {
		t.Fatalf("expected --everyone requires --all error, got %v", err)
	}

	// Invalid page id fails locally before resolving config or calling server.
	cmdBadID := newRootCmd()
	cmdBadID.SetArgs([]string{"rm", "ab"})
	cmdBadID.SetOut(&bytes.Buffer{})
	cmdBadID.SetErr(&bytes.Buffer{})
	if err := cmdBadID.Execute(); err == nil || !strings.Contains(err.Error(), "invalid id") {
		t.Fatalf("expected invalid id error for rm ab, got %v", err)
	}

	cases := []struct {
		name       string
		args       []string
		stdin      string
		wantPrompt string
	}{
		{name: "rm all declined with n", args: []string{"rm", "--all"}, stdin: "n\n", wantPrompt: "Delete all of your pages?"},
		{name: "rm all empty EOF aborts", args: []string{"rm", "--all"}, stdin: "", wantPrompt: "Delete all of your pages?"},
		{name: "rm everyone rejects short y", args: []string{"rm", "--all", "--everyone"}, stdin: "y\n", wantPrompt: `Type "yes" to confirm`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newRootCmd()
			var out, errOut bytes.Buffer
			cmd.SetArgs(tc.args)
			cmd.SetIn(bytes.NewBufferString(tc.stdin))
			cmd.SetOut(&out)
			cmd.SetErr(&errOut)

			if err := cmd.Execute(); err != nil {
				t.Fatalf("expected clean abort, got err: %v", err)
			}
			gotErr := errOut.String()
			if !strings.Contains(gotErr, tc.wantPrompt) || !strings.Contains(gotErr, "aborted") {
				t.Fatalf("stderr = %q, want prompt %q and \"aborted\"", gotErr, tc.wantPrompt)
			}
		})
	}
}

func TestListOutputJSONAndColor(t *testing.T) {
	// Ensure --json flag is wired on `ls`.
	root := newRootCmd()
	lsCmd, _, err := root.Find([]string{"ls"})
	if err != nil || lsCmd.Flags().Lookup("json") == nil {
		t.Fatalf("expected --json flag on ls subcommand, err=%v", err)
	}

	now := time.Unix(1700000000, 0)
	endpoint := "https://t.example.com"
	pages := []protocol.PageMeta{
		{ID: "perm-page", Owner: "alice", Format: "md", Size: 2048, MaxViews: 0, Views: 3, ExpiresAt: -1},
		{ID: "soon", Owner: "bob", Format: "html", Size: 512, MaxViews: 1, Views: 0, ExpiresAt: now.Add(15 * time.Minute).Unix()},
	}

	// Empty JSON list outputs [] (never null).
	var emptyJSON bytes.Buffer
	if err := writeListOutput(&emptyJSON, nil, endpoint, false, true, false, now); err != nil {
		t.Fatalf("writeListOutput empty json: %v", err)
	}
	if strings.TrimSpace(emptyJSON.String()) != "[]" {
		t.Fatalf("empty json = %q, want []", emptyJSON.String())
	}

	// JSON output includes owner and full URL.
	var jsonBuf bytes.Buffer
	if err := writeListOutput(&jsonBuf, pages, endpoint, true, true, false, now); err != nil {
		t.Fatalf("writeListOutput json: %v", err)
	}
	var decoded []listJSONItem
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("decode json output: %v\n%s", err, jsonBuf.String())
	}
	if len(decoded) != 2 || decoded[0].ID != "perm-page" || decoded[0].Owner != "alice" || decoded[0].URL != endpoint+"/perm-page" {
		t.Fatalf("unexpected json items: %+v", decoded)
	}
	if strings.Contains(jsonBuf.String(), "\x1b[") {
		t.Fatalf("JSON output must not contain ANSI escapes")
	}

	// Plain vs colored table: stripping ANSI must yield byte-identical alignment.
	ansiRe := regexp.MustCompile(`\x1b\[[0-9;]*m`)
	for _, showOwner := range []bool{false, true} {
		var plainBuf, colorBuf bytes.Buffer
		if err := writeListOutput(&plainBuf, pages, endpoint, showOwner, false, false, now); err != nil {
			t.Fatal(err)
		}
		if err := writeListOutput(&colorBuf, pages, endpoint, showOwner, false, true, now); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(plainBuf.String(), "\x1b[") {
			t.Fatalf("plain output must not contain ANSI escapes")
		}
		if !strings.Contains(colorBuf.String(), "\x1b[") {
			t.Fatalf("colored output should contain ANSI escapes")
		}
		if got := ansiRe.ReplaceAllString(colorBuf.String(), ""); got != plainBuf.String() {
			t.Fatalf("alignment drift (showOwner=%v):\nstripped:\n%s\nplain:\n%s", showOwner, got, plainBuf.String())
		}
	}

	// useColor respects non-TTY buffers, NO_COLOR, and TERM=dumb.
	if useColor(&bytes.Buffer{}) {
		t.Fatalf("expected useColor(bytes.Buffer) == false")
	}
	t.Setenv("NO_COLOR", "1")
	if useColor(openDevNull(t)) {
		t.Fatalf("expected useColor == false when NO_COLOR is set")
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if useColor(openDevNull(t)) {
		t.Fatalf("expected useColor == false when TERM=dumb")
	}
}

func TestPreparePushRawBodyByFormat(t *testing.T) {
	priv, _, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEMO_CONFIG", filepath.Join(t.TempDir(), "nonexistent.toml"))
	t.Setenv("TEMO_ENDPOINT", "https://t.example.com")
	t.Setenv("TEMO_PRIVATE_KEY", protocol.FormatPrivateKey(priv))

	dir := t.TempDir()
	htmlFile := filepath.Join(dir, "demo.html")
	mdFile := filepath.Join(dir, "note.md")
	if err := os.WriteFile(htmlFile, []byte("<h1>hi</h1>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mdFile, []byte("# hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := newRootCmd()
	var g globalOpts
	var pHTML pushOpts
	_, optsHTML, err := preparePush(cmd, []string{htmlFile}, &g, &pHTML, true)
	if err != nil {
		t.Fatalf("preparePush(html): %v", err)
	}
	if optsHTML.Format != protocol.FormatHTML || len(optsHTML.RawBody) != 0 {
		t.Fatalf("expected HTML upload to omit RawBody, got format=%s rawLen=%d", optsHTML.Format, len(optsHTML.RawBody))
	}

	var pMD pushOpts
	_, optsMD, err := preparePush(cmd, []string{mdFile}, &g, &pMD, true)
	if err != nil {
		t.Fatalf("preparePush(md): %v", err)
	}
	if optsMD.Format != protocol.FormatMD || string(optsMD.RawBody) != "# hi\n" {
		t.Fatalf("expected Markdown upload to include RawBody, got format=%s raw=%q", optsMD.Format, string(optsMD.RawBody))
	}

	pMDNoRaw := pushOpts{noRaw: true}
	_, optsMDNoRaw, err := preparePush(cmd, []string{mdFile}, &g, &pMDNoRaw, true)
	if err != nil {
		t.Fatalf("preparePush(md --no-raw): %v", err)
	}
	if optsMDNoRaw.Format != protocol.FormatMD || len(optsMDNoRaw.RawBody) != 0 {
		t.Fatalf("expected Markdown --no-raw to omit RawBody, got format=%s rawLen=%d", optsMDNoRaw.Format, len(optsMDNoRaw.RawBody))
	}
}
