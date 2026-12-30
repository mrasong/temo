package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/mrasong/temo/internal/protocol"
)

type listJSONItem struct {
	protocol.PageMeta
	URL string `json:"url"`
}

func useColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	return isTerminal(w)
}

func colorize(s, code string, enabled bool) string {
	if !enabled || code == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func writeListOutput(w io.Writer, pages []protocol.PageMeta, endpoint string, showOwner, asJSON, color bool, now time.Time) error {
	if asJSON {
		items := make([]listJSONItem, 0, len(pages))
		for _, pg := range pages {
			items = append(items, listJSONItem{
				PageMeta: pg,
				URL:      endpoint + "/" + pg.ID,
			})
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(items)
	}

	if len(pages) == 0 {
		_, err := fmt.Fprintln(w, "no active pages")
		return err
	}

	headers := []string{"ID", "FORMAT", "SIZE", "VIEWS", "EXPIRES IN", "URL"}
	if showOwner {
		headers = []string{"ID", "OWNER", "FORMAT", "SIZE", "VIEWS", "EXPIRES IN", "URL"}
	}

	rows := make([][]string, len(pages))
	rowColors := make([][]string, len(pages))
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = utf8.RuneCountInString(h)
	}

	for i, pg := range pages {
		views := "-"
		if pg.MaxViews > 0 {
			views = fmt.Sprintf("%d/%d", pg.Views, pg.MaxViews)
		} else if pg.Views > 0 {
			views = strconv.FormatInt(pg.Views, 10)
		}
		expires := "never"
		expiresColor := "32"
		if pg.ExpiresAt >= 0 {
			rem := time.Unix(pg.ExpiresAt, 0).Sub(now)
			expires = protocol.FormatDuration(rem)
			if rem < time.Hour {
				expiresColor = "33"
			} else {
				expiresColor = ""
			}
		}
		pageURL := endpoint + "/" + pg.ID
		if showOwner {
			rows[i] = []string{pg.ID, pg.Owner, pg.Format, protocol.FormatBytes(pg.Size), views, expires, pageURL}
			rowColors[i] = []string{"36", "35", "", "", "", expiresColor, "2"}
		} else {
			rows[i] = []string{pg.ID, pg.Format, protocol.FormatBytes(pg.Size), views, expires, pageURL}
			rowColors[i] = []string{"36", "", "", "", expiresColor, "2"}
		}
		for c, cell := range rows[i] {
			if n := utf8.RuneCountInString(cell); n > widths[c] {
				widths[c] = n
			}
		}
	}

	writeRow := func(cells []string, codes []string) error {
		var b strings.Builder
		last := len(cells) - 1
		for i, cell := range cells {
			if i > 0 {
				b.WriteString("  ")
			}
			code := ""
			if i < len(codes) {
				code = codes[i]
			}
			b.WriteString(colorize(cell, code, color))
			if i < last {
				if pad := widths[i] - utf8.RuneCountInString(cell); pad > 0 {
					b.WriteString(strings.Repeat(" ", pad))
				}
			}
		}
		b.WriteByte('\n')
		_, err := io.WriteString(w, b.String())
		return err
	}

	headerCodes := make([]string, len(headers))
	for i := range headerCodes {
		headerCodes[i] = "1"
	}
	if err := writeRow(headers, headerCodes); err != nil {
		return err
	}
	for i, row := range rows {
		if err := writeRow(row, rowColors[i]); err != nil {
			return err
		}
	}
	return nil
}

func newListCmd(g *globalOpts) *cobra.Command {
	var all bool
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List active pages",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, prof, err := resolveClient(g)
			if err != nil {
				return err
			}
			var pages []protocol.PageMeta
			if all {
				pages, err = c.ListAll(cmd.Context())
			} else {
				pages, err = c.List(cmd.Context())
			}
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			return writeListOutput(out, pages, prof.Endpoint, all, asJSON, !asJSON && useColor(out), time.Now())
		},
	}
	cmd.Flags().BoolVarP(&all, "all", "a", false, "list pages for all users (admin only)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output as JSON")
	return cmd
}

func newUpdateCmd(g *globalOpts) *cobra.Command {
	var p pushOpts
	cmd := &cobra.Command{
		Use:   "update <id> [file]",
		Short: "Overwrite an existing page in place",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := args[0]
			if !protocol.IDRegexp.MatchString(id) {
				return fmt.Errorf("invalid id %q", id)
			}
			var fileArgs []string
			if len(args) > 1 {
				fileArgs = args[1:]
			}
			c, opts, err := preparePush(cmd, fileArgs, g, &p, false)
			if err != nil {
				return err
			}
			resp, err := c.Update(cmd.Context(), id, opts)
			if err != nil {
				return err
			}
			finishPushOutput(cmd, resp, p.noCopy)
			return nil
		},
	}
	bindPushFlags(cmd, &p, false)
	return cmd
}

func newDeleteCmd(g *globalOpts) *cobra.Command {
	var all bool
	var everyone bool
	var yes bool
	cmd := &cobra.Command{
		Use:     "rm [id]",
		Aliases: []string{"delete"},
		Short:   "Immediately delete one or all pages",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if everyone && !all {
				return fmt.Errorf("--everyone requires --all")
			}
			if all {
				if len(args) > 0 {
					return fmt.Errorf("cannot pass an id when using --all")
				}
				if !yes {
					if everyone {
						fmt.Fprint(cmd.ErrOrStderr(), `Delete ALL pages for ALL users? Type "yes" to confirm: `)
					} else {
						fmt.Fprint(cmd.ErrOrStderr(), "Delete all of your pages? [y/N]: ")
					}
					line, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
					ans := strings.ToLower(strings.TrimSpace(line))
					confirmed := ans == "yes"
					if !everyone {
						confirmed = confirmed || ans == "y"
					}
					if !confirmed {
						fmt.Fprintln(cmd.ErrOrStderr(), "aborted")
						return nil
					}
				}
				c, _, err := resolveClient(g)
				if err != nil {
					return err
				}
				var resp *protocol.DeleteAllResponse
				if everyone {
					resp, err = c.DeleteAllEveryone(cmd.Context())
				} else {
					resp, err = c.DeleteAll(cmd.Context())
				}
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "deleted %d page(s)\n", resp.DeletedCount)
				return nil
			}
			if len(args) != 1 {
				return fmt.Errorf("specify a page id or pass --all")
			}
			id := args[0]
			if !protocol.IDRegexp.MatchString(id) {
				return fmt.Errorf("invalid id %q", id)
			}
			c, _, err := resolveClient(g)
			if err != nil {
				return err
			}
			resp, err := c.Delete(cmd.Context(), id)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "deleted %s\n", resp.Deleted)
			return nil
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "delete all of your pages")
	cmd.Flags().BoolVar(&everyone, "everyone", false, "delete pages for all users (admin only; requires --all)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt when using --all")
	return cmd
}
