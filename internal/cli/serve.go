package cli

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/mrasong/temo/internal/protocol"
	"github.com/mrasong/temo/internal/server"
)

func newServeCmd() *cobra.Command {
	var (
		addr            string
		dataDir         string
		token           string
		defaultTTLStr   string
		maxTTLStr       string
		cleanupInterval string
		maxBodyBytes    int64
	)

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the self-hosted HTTP server backed by SQLite",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if token == "" {
				token = os.Getenv("TEMO_TOKEN")
			}
			if token == "" {
				return fmt.Errorf("missing server token: pass --token or set TEMO_TOKEN")
			}

			defaultTTL := protocol.ParseTTL(defaultTTLStr, protocol.DefaultTTL)
			maxTTL := protocol.ParseTTL(maxTTLStr, protocol.MaxTTL)
			cleanup := protocol.ParseTTL(cleanupInterval, time.Hour)

			store, err := server.OpenStore(dataDir)
			if err != nil {
				return err
			}
			defer store.Close()

			logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
			handler := server.New(store, server.Options{
				Token:        token,
				DefaultTTL:   defaultTTL,
				MaxTTL:       maxTTL,
				MaxBodyBytes: maxBodyBytes,
				Logger:       logger,
			})

			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			handler.StartCleanupLoop(ctx, cleanup)

			srv := &http.Server{
				Addr:              addr,
				Handler:           handler,
				ReadHeaderTimeout: 10 * time.Second,
			}

			logger.Info("temo server listening",
				"addr", addr,
				"data", dataDir,
				"default_ttl", defaultTTL.String(),
				"max_ttl", maxTTL.String(),
			)

			errCh := make(chan error, 1)
			go func() {
				if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					errCh <- err
				}
			}()

			select {
			case err := <-errCh:
				return err
			case <-ctx.Done():
				logger.Info("shutting down")
				shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				return srv.Shutdown(shutCtx)
			}
		},
	}

	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:8080", "listen address")
	cmd.Flags().StringVar(&dataDir, "data", "./data", "directory for SQLite database (temo.db)")
	cmd.Flags().StringVar(&token, "token", "", "bearer token for management API (or TEMO_TOKEN env)")
	cmd.Flags().StringVar(&defaultTTLStr, "default-ttl", "7d", "default TTL when not specified by client")
	cmd.Flags().StringVar(&maxTTLStr, "max-ttl", "30d", "maximum allowed TTL")
	cmd.Flags().StringVar(&cleanupInterval, "cleanup-interval", "1h", "background cleanup interval for expired pages")
	cmd.Flags().Int64Var(&maxBodyBytes, "max-body-bytes", 0, "maximum request body size in bytes (0 = 50MB default)")
	return cmd
}
