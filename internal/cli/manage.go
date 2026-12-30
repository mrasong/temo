package cli

import (
	"fmt"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/mrasong/temo/internal/client"
	"github.com/mrasong/temo/internal/protocol"
)

func newListCmd(g *globalOpts) *cobra.Command {
	return &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List active pages",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, prof, err := resolveClient(g)
			if err != nil {
				return err
			}
			pages, err := c.List(cmd.Context())
			if err != nil {
				return err
			}
			if len(pages) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "no active pages")
				return nil
			}

			now := time.Now()
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tFORMAT\tSIZE\tVIEWS\tEXPIRES IN\tURL")
			for _, pg := range pages {
				views := "-"
				if pg.MaxViews > 0 {
					views = fmt.Sprintf("%d/%d", pg.Views, pg.MaxViews)
				} else if pg.Views > 0 {
					views = strconv.FormatInt(pg.Views, 10)
				}
				expires := "never"
				if pg.ExpiresAt >= 0 {
					rem := time.Unix(pg.ExpiresAt, 0).Sub(now)
					expires = protocol.FormatDuration(rem)
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s/%s\n",
					pg.ID,
					pg.Format,
					protocol.FormatBytes(pg.Size),
					views,
					expires,
					prof.Endpoint,
					pg.ID,
				)
			}
			return tw.Flush()
		},
	}
}

func newUpdateCmd(g *globalOpts) *cobra.Command {
	var p pushOpts
	cmd := &cobra.Command{
		Use:   "update <id> [file]",
		Short: "Overwrite an existing page in place",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if p.asMD && p.asHTML {
				return fmt.Errorf("cannot specify both --md and --html")
			}
			id := args[0]
			if !protocol.IDRegexp.MatchString(id) {
				return fmt.Errorf("invalid id %q", id)
			}
			var fileArgs []string
			if len(args) > 1 {
				fileArgs = args[1:]
			}
			input, filename, err := readInput(fileArgs, cmd.InOrStdin())
			if err != nil {
				return err
			}
			if len(input) == 0 {
				return fmt.Errorf("input is empty")
			}
			format, body, err := prepareContent(input, filename, p.asMD, p.asHTML)
			if err != nil {
				return err
			}
			c, prof, err := resolveClient(g)
			if err != nil {
				return err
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
			if !p.noRaw {
				opts.RawBody = input
			}
			resp, err := c.Update(cmd.Context(), id, opts)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), resp.URL)
			if !p.noCopy {
				if err := copyToClipboard(resp.URL); err == nil {
					fmt.Fprintln(cmd.ErrOrStderr(), "copied to clipboard")
				}
			}
			return nil
		},
	}
	bindPushFlags(cmd, &p, false)
	return cmd
}

func newDeleteCmd(g *globalOpts) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:     "rm [id]",
		Aliases: []string{"delete"},
		Short:   "Immediately delete one or all pages",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, _, err := resolveClient(g)
			if err != nil {
				return err
			}
			if all {
				if len(args) > 0 {
					return fmt.Errorf("cannot pass an id when using --all")
				}
				resp, err := c.DeleteAll(cmd.Context())
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "deleted %d page(s)\n", resp.DeletedCount)
				return nil
			}
			if len(args) != 1 {
				return fmt.Errorf("specify a page id or pass --all")
			}
			resp, err := c.Delete(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "deleted %s\n", resp.Deleted)
			return nil
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "delete all pages")
	return cmd
}
