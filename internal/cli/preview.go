package cli

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/mrasong/temo/internal/protocol"
)

func newPreviewCmd() *cobra.Command {
	var asMD bool
	var asHTML bool
	var asTXT bool
	var asJSON bool
	var addr string

	cmd := &cobra.Command{
		Use:   "preview [file]",
		Short: "Preview rendered HTML/Markdown/JSON/text locally on a temporary HTTP server",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateFormatFlags(asMD, asHTML, asTXT, asJSON); err != nil {
				return err
			}
			input, filename, err := readInput(args, cmd.InOrStdin())
			if err != nil {
				return err
			}
			if len(input) == 0 {
				return fmt.Errorf("input is empty")
			}
			if isBinaryInput(input) {
				return fmt.Errorf("binary files are not supported (temo only supports text files)")
			}
			format, body, err := prepareContent(input, filename, asMD, asHTML, asTXT, asJSON)
			if err != nil {
				return err
			}

			ln, err := net.Listen("tcp", addr)
			if err != nil {
				return fmt.Errorf("listen %s: %w", addr, err)
			}

			mux := http.NewServeMux()
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Cache-Control", protocol.CacheControlValue)
				if r.URL.Path == "/raw" {
					w.Header().Set("Content-Type", "text/plain; charset=utf-8")
					w.Header().Set("X-Content-Type-Options", "nosniff")
					_, _ = w.Write(input)
					return
				}
				switch format {
				case protocol.FormatTXT:
					w.Header().Set("Content-Type", "text/plain; charset=utf-8")
					w.Header().Set("X-Content-Type-Options", "nosniff")
				case protocol.FormatJSON:
					w.Header().Set("Content-Type", "application/json; charset=utf-8")
					w.Header().Set("X-Content-Type-Options", "nosniff")
				default:
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
				}
				_, _ = w.Write(body)
			})

			srv := &http.Server{Handler: mux}
			url := "http://" + ln.Addr().String()
			fmt.Fprintf(cmd.OutOrStdout(), "previewing at %s (ctrl+c to stop)\n", url)

			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			errCh := make(chan error, 1)
			go func() {
				if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
					errCh <- err
				}
			}()

			select {
			case err := <-errCh:
				return err
			case <-ctx.Done():
				shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				return srv.Shutdown(shutCtx)
			}
		},
	}

	cmd.Flags().BoolVar(&asMD, "md", false, "treat input as Markdown")
	cmd.Flags().BoolVar(&asHTML, "html", false, "treat input as HTML")
	cmd.Flags().BoolVar(&asTXT, "txt", false, "treat input as plain text")
	cmd.Flags().BoolVar(&asJSON, "json", false, "treat input as JSON")
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:0", "listen address for local preview")
	return cmd
}
