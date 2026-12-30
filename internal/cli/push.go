package cli

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mrasong/temo/internal/client"
	"github.com/mrasong/temo/internal/protocol"
	"github.com/mrasong/temo/internal/render"
)

type pushOpts struct {
	ttl      string
	burn     bool
	maxViews int64
	slug     string
	sandbox  bool
	asMD     bool
	asHTML   bool
	noRaw    bool
	noCopy   bool
}

func bindPushFlags(cmd *cobra.Command, p *pushOpts, includeSlug bool) {
	cmd.Flags().StringVarP(&p.ttl, "ttl", "t", "", "page lifetime (e.g. 10m, 24h, 3d, never/-1)")
	cmd.Flags().BoolVar(&p.burn, "burn", false, "burn after reading (max-views=1)")
	cmd.Flags().Int64Var(&p.maxViews, "max-views", 0, "delete page after N views")
	if includeSlug {
		cmd.Flags().StringVar(&p.slug, "slug", "", "custom short path (3-32 chars, [a-z0-9-])")
	}
	cmd.Flags().BoolVar(&p.sandbox, "sandbox", false, "add Content-Security-Policy: sandbox header")
	cmd.Flags().BoolVar(&p.asMD, "md", false, "treat input as Markdown")
	cmd.Flags().BoolVar(&p.asHTML, "html", false, "treat input as HTML")
	cmd.Flags().BoolVar(&p.noRaw, "no-raw", false, "do not upload raw Markdown source for /:id.raw")
	cmd.Flags().BoolVar(&p.noCopy, "no-copy", false, "do not copy the resulting URL to clipboard")
}

func preparePush(cmd *cobra.Command, args []string, g *globalOpts, p *pushOpts, allowSlug bool) (*client.Client, client.PushOptions, error) {
	if p.asMD && p.asHTML {
		return nil, client.PushOptions{}, fmt.Errorf("cannot specify both --md and --html")
	}

	input, filename, err := readInput(args, cmd.InOrStdin())
	if err != nil {
		return nil, client.PushOptions{}, err
	}
	if len(input) == 0 {
		return nil, client.PushOptions{}, fmt.Errorf("input is empty")
	}

	format, body, err := prepareContent(input, filename, p.asMD, p.asHTML)
	if err != nil {
		return nil, client.PushOptions{}, err
	}

	c, prof, err := resolveClient(g)
	if err != nil {
		return nil, client.PushOptions{}, err
	}

	ttl := p.ttl
	if ttl == "" {
		ttl = prof.DefaultTTL
	}

	maxViews := p.maxViews
	if p.burn && maxViews <= 0 {
		maxViews = 1
	}

	opts := client.PushOptions{
		Format:   format,
		Body:     body,
		TTL:      ttl,
		MaxViews: maxViews,
		Sandbox:  p.sandbox,
	}
	if allowSlug {
		opts.Slug = p.slug
	}
	if !p.noRaw && format == protocol.FormatMD {
		opts.RawBody = input
	}
	return c, opts, nil
}

func finishPushOutput(cmd *cobra.Command, resp *protocol.UpsertResponse, noCopy bool) {
	fmt.Fprintln(cmd.OutOrStdout(), resp.URL)
	if resp.RawURL != "" {
		fmt.Fprintf(cmd.ErrOrStderr(), "raw: %s\n", resp.RawURL)
	}
	if !noCopy {
		if err := copyToClipboard(resp.URL); err == nil {
			fmt.Fprintln(cmd.ErrOrStderr(), "copied to clipboard")
		}
	}
}

func runPush(cmd *cobra.Command, args []string, g *globalOpts, p *pushOpts) error {
	c, opts, err := preparePush(cmd, args, g, p, true)
	if err != nil {
		return err
	}
	resp, err := c.Push(cmd.Context(), opts)
	if err != nil {
		return err
	}
	finishPushOutput(cmd, resp, p.noCopy)
	return nil
}

func isTerminal(v any) bool {
	f, ok := v.(*os.File)
	if !ok {
		return false
	}
	stat, err := f.Stat()
	if err != nil {
		return false
	}
	return (stat.Mode() & os.ModeCharDevice) != 0
}

func isStdinInteractive(r io.Reader) bool {
	return isTerminal(r)
}

func readInput(args []string, stdin io.Reader) ([]byte, string, error) {
	if len(args) > 0 && args[0] != "-" {
		path := args[0]
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, "", fmt.Errorf("read %s: %w", path, err)
		}
		return data, path, nil
	}

	if isStdinInteractive(stdin) {
		return nil, "", fmt.Errorf("no input provided: pass a file path or pipe content via stdin")
	}

	data, err := io.ReadAll(stdin)
	if err != nil {
		return nil, "", fmt.Errorf("read stdin: %w", err)
	}
	return data, "", nil
}

func detectFormat(filename string, asMD, asHTML bool) string {
	if asMD {
		return protocol.FormatMD
	}
	if asHTML {
		return protocol.FormatHTML
	}
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".md", ".markdown", ".mdown", ".mkd":
		return protocol.FormatMD
	case ".html", ".htm", ".xhtml":
		return protocol.FormatHTML
	default:
		return protocol.FormatMD
	}
}

func prepareContent(input []byte, filename string, asMD, asHTML bool) (string, []byte, error) {
	format := detectFormat(filename, asMD, asHTML)
	if format == protocol.FormatHTML {
		return format, input, nil
	}
	fallbackTitle := "temo"
	if filename != "" {
		base := filepath.Base(filename)
		fallbackTitle = strings.TrimSuffix(base, filepath.Ext(base))
	}
	rendered, err := render.RenderMarkdown(input, fallbackTitle)
	if err != nil {
		return "", nil, err
	}
	return format, rendered, nil
}

func copyToClipboard(text string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("pbcopy")
	case "linux":
		if path, err := exec.LookPath("wl-copy"); err == nil {
			cmd = exec.Command(path)
		} else if path, err := exec.LookPath("xclip"); err == nil {
			cmd = exec.Command(path, "-selection", "clipboard")
		} else if path, err := exec.LookPath("xsel"); err == nil {
			cmd = exec.Command(path, "--clipboard", "--input")
		} else {
			return fmt.Errorf("no clipboard tool found")
		}
	default:
		return fmt.Errorf("clipboard unsupported on %s", runtime.GOOS)
	}
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run()
}
