package cli

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mrasong/temo/internal/config"
	"github.com/mrasong/temo/internal/protocol"
)

func newKeygenCmd() *cobra.Command {
	var (
		fromPEM string
		output  string
		force   bool
	)

	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate an Ed25519 key pair (or convert an OpenSSL Ed25519 PEM)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			errOut := cmd.ErrOrStderr()
			var priv ed25519.PrivateKey
			var pub ed25519.PublicKey

			if strings.TrimSpace(fromPEM) != "" {
				pemPath, err := config.ExpandHomePath(strings.TrimSpace(fromPEM))
				if err != nil {
					return err
				}
				data, err := os.ReadFile(pemPath)
				if err != nil {
					return fmt.Errorf("read %s: %w", pemPath, err)
				}
				content := strings.TrimSpace(string(data))
				if strings.Contains(content, "BEGIN PUBLIC KEY") {
					if strings.TrimSpace(output) != "" {
						return fmt.Errorf("--output cannot be used when --from-pem points to a public key")
					}
					var parseErr error
					pub, parseErr = protocol.ParsePublicKeyPEM(content)
					if parseErr != nil {
						return parseErr
					}
					fmt.Fprintf(out, "PublicKey:  %s\n", protocol.FormatPublicKey(pub))
					fmt.Fprintf(out, "KeyID:      %s\n", protocol.KeyID(pub))
					return nil
				}
				var parseErr error
				priv, parseErr = protocol.ParsePrivateKeyPEM(content)
				if parseErr != nil {
					return parseErr
				}
				pub = priv.Public().(ed25519.PublicKey)
			} else {
				var genErr error
				priv, pub, genErr = protocol.GenerateKeyPair()
				if genErr != nil {
					return fmt.Errorf("generate key pair: %w", genErr)
				}
			}

			if strings.TrimSpace(output) != "" {
				outPath, err := config.ExpandHomePath(strings.TrimSpace(output))
				if err != nil {
					return err
				}
				if !force {
					if _, err := os.Stat(outPath); err == nil {
						return fmt.Errorf("output file %s already exists (pass --force to overwrite)", outPath)
					}
				}
				if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
					return fmt.Errorf("create directory for %s: %w", outPath, err)
				}
				if err := os.WriteFile(outPath, []byte(protocol.FormatPrivateKey(priv)+"\n"), 0o600); err != nil {
					return fmt.Errorf("write private key %s: %w", outPath, err)
				}
				fmt.Fprintf(errOut, "saved private key to %s (0600)\n", outPath)
			} else {
				fmt.Fprintf(out, "PrivateKey: %s\n", protocol.FormatPrivateKey(priv))
			}

			fmt.Fprintf(out, "PublicKey:  %s\n", protocol.FormatPublicKey(pub))
			fmt.Fprintf(out, "KeyID:      %s\n", protocol.KeyID(pub))
			return nil
		},
	}

	cmd.Flags().StringVar(&fromPEM, "from-pem", "", "convert an OpenSSL Ed25519 private or public PEM file")
	cmd.Flags().StringVarP(&output, "output", "o", "", "write private key to file (0600) instead of printing to stdout")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing file when using --output")
	return cmd
}
