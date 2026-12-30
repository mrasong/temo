package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/mrasong/temo/internal/client"
	"github.com/mrasong/temo/internal/config"
)

// Version is set at build time via -ldflags "-X github.com/mrasong/temo/internal/cli.Version=...".
var Version = "dev"

type globalOpts struct {
	profile  string
	endpoint string
	token    string
}

// Execute runs the root `temo` command.
func Execute() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var g globalOpts
	var p pushOpts

	root := &cobra.Command{
		Use:           "temo [file]",
		Short:         "Publish temporary HTML and Markdown pages with true deletion",
		Long:          "temo publishes temporary HTML and Markdown pages to Cloudflare Workers + D1 (free tier) or a self-hosted Go server (`temo serve`).",
		Version:       Version,
		Args:          cobra.MaximumNArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && cmd.Flags().NFlag() == 0 && isStdinInteractive(cmd.InOrStdin()) {
				return cmd.Help()
			}
			return runPush(cmd, args, &g, &p)
		},
	}

	root.PersistentFlags().StringVarP(&g.profile, "profile", "p", "", "backend profile name from config.toml")
	root.PersistentFlags().StringVar(&g.endpoint, "endpoint", "", "backend endpoint URL (overrides config/env)")
	root.PersistentFlags().StringVar(&g.token, "token", "", "bearer token (overrides config/env)")

	bindPushFlags(root, &p, true)

	root.AddCommand(
		newListCmd(&g),
		newUpdateCmd(&g),
		newDeleteCmd(&g),
		newPreviewCmd(),
		newServeCmd(),
	)

	return root
}

func resolveClient(g *globalOpts) (*client.Client, config.Profile, error) {
	prof, err := config.Resolve(config.Overrides{
		Profile:  g.profile,
		Endpoint: g.endpoint,
		Token:    g.token,
	})
	if err != nil {
		return nil, config.Profile{}, err
	}
	return client.New(prof.Endpoint, prof.Token), prof, nil
}
