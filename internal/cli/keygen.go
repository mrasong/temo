package cli

import (
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mrasong/temo/internal/config"
	"github.com/mrasong/temo/internal/protocol"
)

func newKeygenCmd() *cobra.Command {
	var (
		input   string
		fromPEM string
		output  string
		force   bool
	)

	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate an Ed25519 key pair (or derive PublicKey / convert OpenSSL PEM)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			errOut := cmd.ErrOrStderr()
			var priv ed25519.PrivateKey
			var pub ed25519.PublicKey

			inVal := strings.TrimSpace(input)
			if inVal != "" {
				if strings.TrimSpace(fromPEM) != "" || strings.TrimSpace(output) != "" {
					return fmt.Errorf("--input cannot be combined with --from-pem or --output")
				}
				var rawKey string
				switch {
				case inVal == "-":
					data, err := io.ReadAll(cmd.InOrStdin())
					if err != nil {
						return fmt.Errorf("read stdin: %w", err)
					}
					rawKey = strings.TrimSpace(string(data))
				default:
					keyPath, err := config.ExpandHomePath(inVal)
					if err != nil {
						return err
					}
					if info, statErr := os.Stat(keyPath); statErr == nil && !info.IsDir() {
						data, err := os.ReadFile(keyPath)
						if err != nil {
							return fmt.Errorf("read %s: %w", keyPath, err)
						}
						rawKey = strings.TrimSpace(string(data))
					} else if strings.ContainsAny(inVal, "/\\") || strings.HasPrefix(inVal, "~") {
						return fmt.Errorf("read %s: %w", keyPath, statErr)
					} else {
						rawKey = inVal
					}
				}
				parsedPriv, err := protocol.ParsePrivateKey(rawKey)
				if err != nil {
					return err
				}
				pub = parsedPriv.Public().(ed25519.PublicKey)
				fmt.Fprintf(out, "PrivateKey: %s\n", protocol.FormatPrivateKey(parsedPriv))
				fmt.Fprintf(out, "PublicKey:  %s\n", protocol.FormatPublicKey(pub))
				fmt.Fprintf(out, "KeyID:      %s\n", protocol.KeyID(pub))
				return nil
			}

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
			}

			fmt.Fprintf(out, "PrivateKey: %s\n", protocol.FormatPrivateKey(priv))
			fmt.Fprintf(out, "PublicKey:  %s\n", protocol.FormatPublicKey(pub))
			fmt.Fprintf(out, "KeyID:      %s\n", protocol.KeyID(pub))
			return nil
		},
	}

	cmd.Flags().StringVarP(&input, "input", "i", "", "derive PublicKey and KeyID from an existing private key (base64url string, file path, or '-' for stdin)")
	cmd.Flags().StringVar(&fromPEM, "from-pem", "", "convert an OpenSSL Ed25519 private or public PEM file")
	cmd.Flags().StringVarP(&output, "output", "o", "", "also write private key to file (0600)")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing file when using --output")
	return cmd
}
