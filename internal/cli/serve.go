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
		configPath      string
		addr            string
		dataDir         string
		publicKeys      string
		admins          string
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
			flags := cmd.Flags()
			overrides := server.ConfigOverrides{
				Addr:            addr,
				HasAddr:         flags.Changed("addr"),
				Data:            dataDir,
				HasData:         flags.Changed("data"),
				DefaultTTL:      defaultTTLStr,
				HasDefaultTTL:   flags.Changed("default-ttl"),
				MaxTTL:          maxTTLStr,
				HasMaxTTL:       flags.Changed("max-ttl"),
				CleanupInterval: cleanupInterval,
				HasCleanup:      flags.Changed("cleanup-interval"),
				MaxBodyBytes:    maxBodyBytes,
				HasMaxBodyBytes: flags.Changed("max-body-bytes"),
				PublicKeys:      publicKeys,
				HasPublicKeys:   flags.Changed("public-keys"),
				Admins:          admins,
				HasAdmins:       flags.Changed("admins"),
			}

			cfg, err := server.LoadConfig(configPath, overrides)
			if err != nil {
				return err
			}

			kr, err := protocol.NewKeyRing(cfg.PKs, cfg.Admins...)
			if err != nil {
				return err
			}

			defaultTTL := protocol.ParseTTL(cfg.DefaultTTL, protocol.DefaultTTL)
			maxTTL := protocol.ParseTTL(cfg.MaxTTL, protocol.MaxTTL)
			if defaultTTL == protocol.NeverTTL && maxTTL != protocol.NeverTTL {
				return fmt.Errorf("invalid TTL configuration: default_ttl cannot be never when max_ttl is %s", protocol.FormatTTL(maxTTL))
			}
			cleanup := protocol.ParseTTL(cfg.CleanupInterval, time.Hour)
			if cleanup <= 0 {
				cleanup = time.Hour
			}

			store, err := server.OpenStore(cfg.Data)
			if err != nil {
				return err
			}
			defer store.Close()

			logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
			handler := server.New(store, server.Options{
				KeyRing:      kr,
				DefaultTTL:   defaultTTL,
				MaxTTL:       maxTTL,
				MaxBodyBytes: cfg.MaxBodyBytes,
				Logger:       logger,
			})

			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			handler.StartCleanupLoop(ctx, cleanup)
			startReloadLoop(ctx, configPath, overrides, handler, logger)

			srv := &http.Server{
				Addr:              cfg.Addr,
				Handler:           handler,
				ReadHeaderTimeout: 10 * time.Second,
			}

			logger.Info("temo server listening",
				"addr", cfg.Addr,
				"data", cfg.Data,
				"keys", kr.Len(),
				"admins", len(cfg.Admins),
				"default_ttl", protocol.FormatTTL(defaultTTL),
				"max_ttl", protocol.FormatTTL(maxTTL),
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

	cmd.Flags().StringVarP(&configPath, "config", "c", "", "server config file (YAML/TOML/INI/JSON; or TEMO_SERVER_CONFIG env)")
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:5021", "listen address")
	cmd.Flags().StringVar(&dataDir, "data", "./data", "directory for SQLite database (temo.db)")
	cmd.Flags().StringVar(&publicKeys, "public-keys", "", "authorized Ed25519 public keys (JSON map or id:<pubkey>,...; or TEMO_PUBLIC_KEYS env)")
	cmd.Flags().StringVar(&admins, "admins", "", "comma-separated admin owners or client IDs (or TEMO_ADMINS env)")
	cmd.Flags().StringVar(&defaultTTLStr, "default-ttl", "3d", "default TTL when not specified by client (e.g. 24h, 3d, never/-1)")
	cmd.Flags().StringVar(&maxTTLStr, "max-ttl", "30d", "maximum allowed TTL (set never/-1 to allow permanent pages)")
	cmd.Flags().StringVar(&cleanupInterval, "cleanup-interval", "1h", "background cleanup interval for expired pages")
	cmd.Flags().Int64Var(&maxBodyBytes, "max-body-bytes", 0, "maximum request body size in bytes (0 = 50MB default)")
	return cmd
}
