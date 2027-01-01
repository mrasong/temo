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
	profile        string
	endpoint       string
	privateKey     string
	privateKeyFile string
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
		Short:         "Publish temporary HTML, Markdown, JSON, and plain-text pages with true deletion",
		Long:          "temo publishes temporary HTML, Markdown, JSON, and plain-text pages to Cloudflare Workers + D1 (free tier) or a self-hosted Go server (`temo serve`).",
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

	root.PersistentFlags().StringVarP(&g.profile, "profile", "p", "", "backend profile name from config file")
	root.PersistentFlags().StringVar(&g.endpoint, "endpoint", "", "backend endpoint URL (overrides config/env)")
	root.PersistentFlags().StringVar(&g.privateKey, "private-key", "", "Ed25519 private key (43-char base64url; overrides config/env)")
	root.PersistentFlags().StringVar(&g.privateKeyFile, "private-key-file", "", "path to Ed25519 private key file (overrides config/env)")

	bindPushFlags(root, &p, true)

	root.AddCommand(
		newKeygenCmd(),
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
		Profile:        g.profile,
		Endpoint:       g.endpoint,
		PrivateKey:     g.privateKey,
		PrivateKeyFile: g.privateKeyFile,
	})
	if err != nil {
		return nil, config.Profile{}, err
	}
	return client.New(prof.Endpoint, prof.SigningKey), prof, nil
}
